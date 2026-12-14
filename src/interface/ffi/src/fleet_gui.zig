// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>
//
// Issue #111 GUI integration: the Gossamer fleet panel's IPC payload is
// parsed and validated here, then run through the same bounded read-only
// dispatcher as the CLI (`fleet_cli` options + `dispatchReadOnly`). Only
// the typed ReadOnlyAction surface is reachable: destructive verbs refuse
// at parse time, before any registry or backend call, exactly as on the
// CLI. Explicit instance IDs only; opaque inventory host keys must be
// mapped by the operator to local access or an SSH destination, and an
// unmapped key fails closed (never becomes a destination itself).
const std = @import("std");
const fleet = @import("fleet_dispatch.zig");
const fleet_cli = @import("fleet_cli.zig");
const deployment_registry = @import("deployment_registry.zig");
const deployment_loader = @import("deployment_instance_loader.zig");

pub const Request = struct {
    action: []const u8,
    directory: []const u8,
    instance_ids: []const []const u8,
    local_host: ?[]const u8 = null,
    ssh_hosts: []const fleet_cli.SshHost = &.{},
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

/// Validate a GUI request into the shared CLI options shape. The returned
/// options borrow the request's slices; no allocation is retained.
pub fn validate(request: Request) ParseError!fleet_cli.Options {
    const action: fleet.ReadOnlyAction = if (std.mem.eql(u8, request.action, "status"))
        .Status
    else if (std.mem.eql(u8, request.action, "logs"))
        .Logs
    else if (std.mem.eql(u8, request.action, "start") or std.mem.eql(u8, request.action, "stop") or
        std.mem.eql(u8, request.action, "restart") or std.mem.eql(u8, request.action, "update") or
        std.mem.eql(u8, request.action, "backup"))
        return error.DestructiveActionNotAuthorised
    else
        return error.Usage;

    if (request.directory.len == 0) return error.Usage;
    if (request.instance_ids.len == 0 or request.instance_ids.len > 256) return error.Usage;
    for (request.instance_ids, 0..) |id, i| {
        if (id.len == 0) return error.Usage;
        for (request.instance_ids[0..i]) |existing|
            if (std.mem.eql(u8, existing, id)) return error.DuplicateInstanceId;
    }
    if (request.local_host == null and request.ssh_hosts.len == 0) return error.Usage;
    if (request.local_host) |local| if (local.len == 0) return error.Usage;
    for (request.ssh_hosts, 0..) |entry, i| {
        if (entry.key.len == 0 or entry.host.len == 0) return error.Usage;
        if (request.local_host) |local|
            if (std.mem.eql(u8, local, entry.key)) return error.DuplicateHostKey;
        for (request.ssh_hosts[0..i]) |existing|
            if (std.mem.eql(u8, existing.key, entry.key)) return error.DuplicateHostKey;
    }
    if (request.global_limit == 0 or request.global_limit > 32) return error.InvalidLimit;
    if (request.per_host_limit) |limit| if (limit == 0 or limit > 8) return error.InvalidLimit;
    if (request.timeout_ms == 0 or request.timeout_ms > 300000) return error.InvalidLimit;

    return .{
        .action = action,
        .directory = request.directory,
        .instance_ids = request.instance_ids,
        .local_host = request.local_host,
        .ssh_hosts = request.ssh_hosts,
        .global_limit = request.global_limit,
        .per_host_limit = request.per_host_limit,
        .timeout_ms = request.timeout_ms,
    };
}

/// Parse the panel's JSON payload. Exact key set only: unknown fields
/// refuse rather than being silently ignored.
pub fn parseJson(a: std.mem.Allocator, payload: []const u8) !fleet_cli.Options {
    const parsed = try std.json.parseFromSlice(Request, a, payload, .{ .ignore_unknown_fields = false });
    // Options borrow the parsed slices; the caller keeps the arena alive
    // for the dispatch. Leak the parse tree into the caller's allocator
    // deliberately: runJson uses an arena freed after rendering.
    return validate(parsed.value);
}

/// Run one validated read-only fleet request and render the structured
/// per-instance JSON batch (request order, failures attributed).
pub fn run(a: std.mem.Allocator, options: fleet_cli.Options) ![]u8 {
    var registry = deployment_registry.Registry.init(a);
    defer registry.deinit();
    _ = try deployment_loader.loadDirectory(a, &registry, options.directory);

    // Same thread-local policy handover as the CLI: resolve_host runs
    // synchronously during preflight on the calling thread, so the typed
    // options need no unchecked cast through the *anyopaque context.
    const Policy = struct {
        threadlocal var current_options: ?fleet_cli.Options = null;
        fn resolve(_: *anyopaque, host_key: []const u8) !fleet.Access {
            const current = current_options orelse return error.HostAccessUnavailable;
            return fleet_cli.resolveAccess(current, host_key);
        }
        fn authorize(_: *anyopaque, _: *const deployment_registry.Instance, action: fleet.Action) bool {
            return fleet.isReadOnly(action);
        }
        fn gameSafe(_: *anyopaque, _: *const deployment_registry.Instance, action: fleet.Action) bool {
            return fleet.isReadOnly(action);
        }
    };
    Policy.current_options = options;
    defer Policy.current_options = null;
    var policy = Policy{};
    var production = fleet.Production{
        .context = &policy,
        .resolve_host = Policy.resolve,
        .authorize = Policy.authorize,
        .game_safe = Policy.gameSafe,
    };
    var batch = try fleet.dispatchReadOnly(a, &registry, .{
        .instance_ids = options.instance_ids,
        .action = options.action,
        .global_limit = options.global_limit,
        .per_host_limit = options.per_host_limit,
        .timeout_ms = options.timeout_ms,
    }, production.backend());
    defer batch.deinit();
    return fleet_cli.renderBatch(a, &batch);
}

/// Full GUI entry: JSON payload in, JSON batch out. Any refusal is an
/// error; the FFI wrapper renders it as a fail-closed error document and
/// no action is attempted.
pub fn runJson(a: std.mem.Allocator, payload: []const u8) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const options = try parseJson(arena.allocator(), payload);
    return run(a, options);
}

threadlocal var result_buf: [64 * 1024]u8 = undefined;

/// C ABI for the Gossamer Bridge (`fleet_readonly` IPC command).
/// Returns a NUL-terminated JSON document in thread-local storage:
/// either the structured batch or {"ok":false,"error":"<name>"}.
/// Valid until the next call on the same thread.
pub export fn gossamer_gsa_fleet_readonly(payload: [*:0]const u8) callconv(.c) [*:0]const u8 {
    const a = std.heap.c_allocator;
    const json = runJson(a, std.mem.span(payload)) catch |failure| {
        const written = std.fmt.bufPrint(&result_buf, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(failure)}) catch
            "{\"ok\":false,\"error\":\"ResultTooLarge\"}";
        result_buf[written.len] = 0;
        return result_buf[0..written.len :0].ptr;
    };
    defer a.free(json);
    if (json.len >= result_buf.len) {
        const written = "{\"ok\":false,\"error\":\"ResultTooLarge\"}";
        @memcpy(result_buf[0..written.len], written);
        result_buf[written.len] = 0;
        return result_buf[0..written.len :0].ptr;
    }
    @memcpy(result_buf[0..json.len], json);
    result_buf[json.len] = 0;
    return result_buf[0..json.len :0].ptr;
}

test "fleet gui: validate explicit ids, host mapping and limits" {
    const options = try validate(.{
        .action = "status",
        .directory = "instances",
        .instance_ids = &.{ "minecraft-survival", "barotrauma-main" },
        .local_host = "wizardly-hellman",
        .ssh_hosts = &.{.{ .key = "game-host-2", .host = "game2.example.org" }},
        .global_limit = 2,
        .per_host_limit = 1,
        .timeout_ms = 5000,
    });
    try std.testing.expectEqual(fleet.ReadOnlyAction.Status, options.action);
    try std.testing.expect((try fleet_cli.resolveAccess(options, "wizardly-hellman")) == .local);
    // Negative control: unmapped inventory key never becomes a destination.
    try std.testing.expectError(error.HostAccessUnavailable, fleet_cli.resolveAccess(options, "unmapped-key"));
}

test "fleet gui: destructive verbs, duplicates, unknown fields and bad limits refuse" {
    try std.testing.expectError(error.DestructiveActionNotAuthorised, validate(.{
        .action = "stop",
        .directory = "instances",
        .instance_ids = &.{"x"},
        .local_host = "h",
    }));
    try std.testing.expectError(error.DuplicateInstanceId, validate(.{
        .action = "logs",
        .directory = "instances",
        .instance_ids = &.{ "x", "x" },
        .local_host = "h",
    }));
    try std.testing.expectError(error.Usage, validate(.{
        .action = "status",
        .directory = "instances",
        .instance_ids = &.{},
        .local_host = "h",
    }));
    try std.testing.expectError(error.InvalidLimit, validate(.{
        .action = "status",
        .directory = "instances",
        .instance_ids = &.{"x"},
        .local_host = "h",
        .global_limit = 0,
    }));
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    try std.testing.expectError(error.UnknownField, parseJson(arena.allocator(),
        \\{"action":"status","directory":"instances","instance_ids":["x"],"local_host":"h","force":true}
    ));
    const options = try parseJson(arena.allocator(),
        \\{"action":"logs","directory":"instances","instance_ids":["x"],"ssh_hosts":[{"key":"k","host":"h.example.org"}]}
    );
    try std.testing.expectEqual(fleet.ReadOnlyAction.Logs, options.action);
}
