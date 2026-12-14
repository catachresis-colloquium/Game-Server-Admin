// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>
//
// Issue #111 CLI integration: parse `gsa fleet status|logs` and render the
// bounded dispatcher's structured per-instance results as JSON. Only the
// typed ReadOnlyAction surface is reachable; destructive verbs are rejected
// at parse time, before any registry or backend call.
const std = @import("std");
const fleet = @import("fleet_dispatch.zig");

pub const SshHost = struct { key: []const u8, host: []const u8 };

pub const Options = struct {
    action: fleet.ReadOnlyAction,
    directory: []const u8,
    instance_ids: []const []const u8,
    local_host: ?[]const u8 = null,
    ssh_hosts: []const SshHost = &.{},
    global_limit: u8 = 4,
    per_host_limit: ?u8 = null,
    timeout_ms: u32 = 10000,
};

pub const ParseError = error{
    Usage,
    DestructiveActionNotAuthorised,
    DuplicateInstanceId,
    DuplicateHostKey,
    InvalidLimit,
    OutOfMemory,
};

/// args excludes the leading "fleet" token: [status|logs, options...].
/// Returned slices borrow `args` except instance_ids/ssh_hosts arrays,
/// which the caller frees.
pub fn parse(a: std.mem.Allocator, args: []const []const u8) ParseError!Options {
    if (args.len == 0) return error.Usage;
    const action: fleet.ReadOnlyAction = if (std.mem.eql(u8, args[0], "status"))
        .Status
    else if (std.mem.eql(u8, args[0], "logs"))
        .Logs
    else if (std.mem.eql(u8, args[0], "start") or std.mem.eql(u8, args[0], "stop") or
        std.mem.eql(u8, args[0], "restart") or std.mem.eql(u8, args[0], "update") or
        std.mem.eql(u8, args[0], "backup"))
        return error.DestructiveActionNotAuthorised
    else
        return error.Usage;

    var ids: std.ArrayList([]const u8) = .empty;
    errdefer ids.deinit(a);
    var ssh: std.ArrayList(SshHost) = .empty;
    errdefer ssh.deinit(a);
    var directory: ?[]const u8 = null;
    var local_host: ?[]const u8 = null;
    var global_limit: u8 = 4;
    var per_host_limit: ?u8 = null;
    var timeout_ms: u32 = 10000;

    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        if (i + 1 >= args.len) return error.Usage;
        const flag = args[i];
        const value = args[i + 1];
        if (std.mem.eql(u8, flag, "--directory")) {
            if (directory != null) return error.Usage;
            directory = value;
        } else if (std.mem.eql(u8, flag, "--id")) {
            for (ids.items) |existing| if (std.mem.eql(u8, existing, value)) return error.DuplicateInstanceId;
            try ids.append(a, value);
        } else if (std.mem.eql(u8, flag, "--local-host")) {
            if (local_host != null) return error.DuplicateHostKey;
            local_host = value;
        } else if (std.mem.eql(u8, flag, "--ssh-host")) {
            const eq = std.mem.indexOfScalar(u8, value, '=') orelse return error.Usage;
            if (eq == 0 or eq + 1 >= value.len) return error.Usage;
            const key = value[0..eq];
            if (local_host != null and std.mem.eql(u8, local_host.?, key)) return error.DuplicateHostKey;
            for (ssh.items) |existing| if (std.mem.eql(u8, existing.key, key)) return error.DuplicateHostKey;
            try ssh.append(a, .{ .key = key, .host = value[eq + 1 ..] });
        } else if (std.mem.eql(u8, flag, "--global-limit")) {
            global_limit = std.fmt.parseInt(u8, value, 10) catch return error.InvalidLimit;
            if (global_limit == 0 or global_limit > 32) return error.InvalidLimit;
        } else if (std.mem.eql(u8, flag, "--per-host-limit")) {
            const parsed = std.fmt.parseInt(u8, value, 10) catch return error.InvalidLimit;
            if (parsed == 0 or parsed > 8) return error.InvalidLimit;
            per_host_limit = parsed;
        } else if (std.mem.eql(u8, flag, "--timeout-ms")) {
            timeout_ms = std.fmt.parseInt(u32, value, 10) catch return error.InvalidLimit;
            if (timeout_ms == 0 or timeout_ms > 300000) return error.InvalidLimit;
        } else return error.Usage;
    }
    if (directory == null or ids.items.len == 0 or ids.items.len > 256) return error.Usage;
    if (local_host == null and ssh.items.len == 0) return error.Usage;
    return .{
        .action = action,
        .directory = directory.?,
        .instance_ids = try ids.toOwnedSlice(a),
        .local_host = local_host,
        .ssh_hosts = try ssh.toOwnedSlice(a),
        .global_limit = global_limit,
        .per_host_limit = per_host_limit,
        .timeout_ms = timeout_ms,
    };
}

/// Resolve an opaque inventory host key to explicit access. Unmapped keys
/// fail closed; the key itself is never treated as an SSH destination.
pub fn resolveAccess(options: Options, host_key: []const u8) !fleet.Access {
    if (options.local_host) |local| if (std.mem.eql(u8, local, host_key)) return .local;
    for (options.ssh_hosts) |entry| if (std.mem.eql(u8, entry.key, host_key)) return .{ .ssh = entry.host };
    return error.HostAccessUnavailable;
}

const RenderedResult = struct {
    instance_id: []const u8,
    host: []const u8,
    action: []const u8,
    success: bool,
    status: []const u8,
    failure: []const u8,
    exit_code: ?i32,
    output: []const u8,
    error_output: []const u8,
};

/// Structured batch JSON: one entry per requested instance, request order,
/// failures attributed to their instance without erasing successes.
pub fn renderBatch(a: std.mem.Allocator, batch: *const fleet.Batch) ![]u8 {
    const rendered = try a.alloc(RenderedResult, batch.results.len);
    defer a.free(rendered);
    for (batch.results, 0..) |result, n| {
        rendered[n] = .{
            .instance_id = result.instance_id,
            .host = result.host,
            .action = @tagName(result.action),
            .success = result.execution.success,
            .status = @tagName(result.execution.status),
            .failure = @tagName(result.execution.failure),
            .exit_code = result.execution.exit_code,
            .output = result.execution.output,
            .error_output = result.execution.error_output,
        };
    }
    return std.json.Stringify.valueAlloc(a, .{ .results = rendered }, .{ .whitespace = .indent_2 });
}

test "fleet cli: parse explicit ids, host mapping and limits" {
    const a = std.testing.allocator;
    const options = try parse(a, &.{
        "status",          "--directory",                   "instances",
        "--id",            "minecraft-survival",            "--id",
        "barotrauma-main", "--local-host",                  "wizardly-hellman",
        "--ssh-host",      "game-host-2=game2.example.org", "--global-limit",
        "2",               "--per-host-limit",              "1",
        "--timeout-ms",    "5000",
    });
    defer a.free(options.instance_ids);
    defer a.free(options.ssh_hosts);
    try std.testing.expectEqual(fleet.ReadOnlyAction.Status, options.action);
    try std.testing.expectEqual(@as(usize, 2), options.instance_ids.len);
    try std.testing.expectEqual(@as(u8, 2), options.global_limit);
    try std.testing.expect((try resolveAccess(options, "wizardly-hellman")) == .local);
    try std.testing.expectEqualStrings("game2.example.org", (try resolveAccess(options, "game-host-2")).ssh);
    // Negative control: unmapped inventory key never becomes a destination.
    try std.testing.expectError(error.HostAccessUnavailable, resolveAccess(options, "unmapped-key"));
}

test "fleet cli: destructive verbs, duplicates and missing targets refuse" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.DestructiveActionNotAuthorised, parse(a, &.{
        "stop", "--directory", "instances", "--id", "x", "--local-host", "h",
    }));
    try std.testing.expectError(error.DuplicateInstanceId, parse(a, &.{
        "logs", "--directory", "instances", "--id", "x", "--id", "x", "--local-host", "h",
    }));
    try std.testing.expectError(error.Usage, parse(a, &.{
        "status", "--directory", "instances", "--local-host", "h",
    }));
    try std.testing.expectError(error.InvalidLimit, parse(a, &.{
        "status", "--directory", "instances", "--id", "x", "--local-host", "h", "--global-limit", "0",
    }));
}
