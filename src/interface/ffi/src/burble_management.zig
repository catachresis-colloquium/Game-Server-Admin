// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>
//
// Issue #125 stage 4 consumer for the Burble read-only management contract
// `burble-management-v1` (metadatastician/burble #333, PR #334: private
// mTLS-only GET /management/v1/status, fail-closed fingerprint allowlist).
//
// This module is the consumer conformance seam: exact-shape parsing of the
// status document, mapping onto the stage 1-3 UNKNOWN/measured dimensions,
// and a probe over an injected transport. It performs no network I/O itself
// and claims no live evidence: until PR #334 lands and a securely hosted
// Burble is probed over the private mTLS endpoint, every result here is
// fixture/mock evidence only. HTTP 200 alone is never health; unmeasured
// dimensions stay UNKNOWN and never aggregate as ready.
const std = @import("std");
const fixture = @import("burble_relay_fixture.zig");

pub const CONTRACT = "burble-management-v1";
pub const PATH = "/management/v1/status";
pub const SUPPORTED_PROTOCOL = "0.8";
pub const SUPPORTED_BINARY_FORMAT = "msgpack-v1";
pub const SUPPORTED_TIER = "private-journal-v1";

pub const Declared = struct {
    protocol: []const u8 = SUPPORTED_PROTOCOL,
    binary_format: []const u8 = SUPPORTED_BINARY_FORMAT,
    tier: []const u8 = SUPPORTED_TIER,
};

/// One dimension as published: measured boolean or the string "unknown".
const Dimension = union(enum) {
    measured: bool,
    unknown,

    pub fn jsonParse(a: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !Dimension {
        _ = a;
        _ = options;
        const token = try source.next();
        return switch (token) {
            .true => .{ .measured = true },
            .false => .{ .measured = false },
            .string => |s| if (std.mem.eql(u8, s, "unknown")) .unknown else error.UnexpectedToken,
            else => error.UnexpectedToken,
        };
    }
};

const Document = struct {
    contract: []const u8,
    supported: struct {
        protocol: []const u8,
        binary_format: []const u8,
        tier: []const u8,
    },
    transport_reachable: Dimension,
    version_compatible: Dimension,
    admission_ready: Dimension,
    durable_journal_writable: Dimension,
    replay_ready: Dimension,
    journal_configured: bool,
    journal_active: bool,
};

pub const Status = struct {
    dimensions: fixture.ReadOnlyStatus,
    journal_configured: bool,
    journal_active: bool,

    pub fn ready(self: Status) bool {
        return self.dimensions.ready();
    }
};

fn measurement(dimension: Dimension) fixture.Measurement {
    return switch (dimension) {
        .unknown => .unknown,
        .measured => |value| if (value) .measured_ok else .measured_failed,
    };
}

/// Parse one management-v1 document. Exact key set only: unknown fields
/// (including any session/per-player data) refuse, as do a wrong contract
/// name or unsupported-version declarations that do not match the values
/// this consumer was built against.
pub fn parseDocument(a: std.mem.Allocator, bytes: []const u8) !Status {
    const parsed = try std.json.parseFromSlice(Document, a, bytes, .{ .ignore_unknown_fields = false });
    defer parsed.deinit();
    const doc = parsed.value;
    if (!std.mem.eql(u8, doc.contract, CONTRACT)) return error.UnsupportedContract;
    if (!std.mem.eql(u8, doc.supported.protocol, SUPPORTED_PROTOCOL) or
        !std.mem.eql(u8, doc.supported.binary_format, SUPPORTED_BINARY_FORMAT) or
        !std.mem.eql(u8, doc.supported.tier, SUPPORTED_TIER))
        return error.UnsupportedVersion;
    return .{
        .dimensions = .{
            .transport_reachable = measurement(doc.transport_reachable),
            .version_compatible = measurement(doc.version_compatible),
            .admission_ready = measurement(doc.admission_ready),
            .journal_writable = measurement(doc.durable_journal_writable),
            .replay_ready = measurement(doc.replay_ready),
        },
        .journal_configured = doc.journal_configured,
        .journal_active = doc.journal_active,
    };
}

/// Query path declaring this consumer's exact versions, so the server can
/// answer version_compatible by exact match instead of "unknown".
pub fn requestPath(a: std.mem.Allocator, declared: Declared) ![]u8 {
    inline for (.{ declared.protocol, declared.binary_format, declared.tier }) |value| {
        if (value.len == 0 or value.len > 64) return error.InvalidDeclaredVersion;
        for (value) |c| if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '-' and c != '_')
            return error.InvalidDeclaredVersion;
    }
    return std.fmt.allocPrint(a, "{s}?protocol={s}&binary_format={s}&tier={s}", .{
        PATH, declared.protocol, declared.binary_format, declared.tier,
    });
}

/// Transport seam for the private mTLS endpoint. Implementations must
/// present the allowlisted client certificate; this module never falls
/// back to a public endpoint or unauthenticated request. The context is
/// comptime-typed so implementations need no unchecked pointer cast to
/// recover their state.
pub fn Transport(comptime Context: type) type {
    return struct {
        context: *Context,
        /// Returns HTTP status and body (caller frees body). Errors are
        /// transport failures, reported as all-UNKNOWN, never as ready.
        get: *const fn (*Context, std.mem.Allocator, []const u8) anyerror!Response,
        pub const Response = struct { status: u16, body: []u8 };
    };
}

pub const ProbeResult = struct {
    status: Status,
    /// True only for a 200 document that parsed under the exact contract.
    measured: bool,
};

/// Fail-closed probe: non-200 (including 403 allowlist refusal), transport
/// error or unparseable body all yield every dimension UNKNOWN.
pub fn probe(a: std.mem.Allocator, transport: anytype, declared: Declared) !ProbeResult {
    const path = try requestPath(a, declared);
    defer a.free(path);
    const response = transport.get(transport.context, a, path) catch
        return .{ .status = unmeasured(), .measured = false };
    defer a.free(response.body);
    if (response.status != 200) return .{ .status = unmeasured(), .measured = false };
    const status = parseDocument(a, response.body) catch
        return .{ .status = unmeasured(), .measured = false };
    return .{ .status = status, .measured = true };
}

fn unmeasured() Status {
    return .{ .dimensions = fixture.unmeasuredStatus(), .journal_configured = false, .journal_active = false };
}

const FIXTURE_PATH = "fixtures/burble-relay/management-status.v1.fixture.json";

test "burble management v1: fixture document maps dimensions, unknown stays unknown" {
    const a = std.testing.allocator;
    const bytes = try std.fs.cwd().readFileAlloc(a, FIXTURE_PATH, 1024 * 1024);
    defer a.free(bytes);
    const status = try parseDocument(a, bytes);
    try std.testing.expectEqual(fixture.Measurement.measured_ok, status.dimensions.transport_reachable);
    try std.testing.expectEqual(fixture.Measurement.measured_ok, status.dimensions.version_compatible);
    try std.testing.expectEqual(fixture.Measurement.measured_ok, status.dimensions.admission_ready);
    // Journal dimensions are "unknown" in the fixture: not ready, honestly.
    try std.testing.expectEqual(fixture.Measurement.unknown, status.dimensions.journal_writable);
    try std.testing.expectEqual(fixture.Measurement.unknown, status.dimensions.replay_ready);
    try std.testing.expect(!status.ready());
    try std.testing.expect(status.journal_configured and !status.journal_active);
}

test "burble management v1: wrong contract, extra data and bad dimensions refuse" {
    const a = std.testing.allocator;
    const base =
        \\{"contract":"burble-management-v1","supported":{"protocol":"0.8","binary_format":"msgpack-v1","tier":"private-journal-v1"},"transport_reachable":true,"version_compatible":true,"admission_ready":true,"durable_journal_writable":true,"replay_ready":true,"journal_configured":true,"journal_active":true}
    ;
    const ok = try parseDocument(a, base);
    try std.testing.expect(ok.ready());
    // Negative controls: session data, wrong contract, invented dimension.
    try std.testing.expectError(error.UnknownField, parseDocument(a,
        \\{"contract":"burble-management-v1","supported":{"protocol":"0.8","binary_format":"msgpack-v1","tier":"private-journal-v1"},"transport_reachable":true,"version_compatible":true,"admission_ready":true,"durable_journal_writable":true,"replay_ready":true,"journal_configured":true,"journal_active":true,"sessions":[]}
    ));
    try std.testing.expectError(error.UnsupportedContract, parseDocument(a,
        \\{"contract":"burble-management-v2","supported":{"protocol":"0.8","binary_format":"msgpack-v1","tier":"private-journal-v1"},"transport_reachable":true,"version_compatible":true,"admission_ready":true,"durable_journal_writable":true,"replay_ready":true,"journal_configured":true,"journal_active":true}
    ));
    try std.testing.expectError(error.UnexpectedToken, parseDocument(a,
        \\{"contract":"burble-management-v1","supported":{"protocol":"0.8","binary_format":"msgpack-v1","tier":"private-journal-v1"},"transport_reachable":"probably","version_compatible":true,"admission_ready":true,"durable_journal_writable":true,"replay_ready":true,"journal_configured":true,"journal_active":true}
    ));
}

test "burble management v1: probe fails closed on 403, transport error and garbage" {
    const a = std.testing.allocator;
    const Mock = struct {
        status: u16,
        body: []const u8,
        fail: bool = false,
        seen_path_buf: [256]u8 = undefined,
        seen_path_len: usize = 0,
        fn get(self: *@This(), alloc: std.mem.Allocator, path: []const u8) !Transport(@This()).Response {
            @memcpy(self.seen_path_buf[0..path.len], path);
            self.seen_path_len = path.len;
            if (self.fail) return error.ConnectionRefused;
            return .{ .status = self.status, .body = try alloc.dupe(u8, self.body) };
        }
    };
    var forbidden = Mock{ .status = 403, .body = "{\"error\":\"forbidden\"}" };
    const refused = try probe(a, .{ .context = &forbidden, .get = Mock.get }, .{});
    try std.testing.expect(!refused.measured and !refused.status.ready());
    try std.testing.expectEqual(fixture.Measurement.unknown, refused.status.dimensions.transport_reachable);
    try std.testing.expect(std.mem.startsWith(u8, forbidden.seen_path_buf[0..forbidden.seen_path_len], PATH ++ "?protocol=0.8"));

    var down = Mock{ .status = 0, .body = "", .fail = true };
    const unreachable_result = try probe(a, .{ .context = &down, .get = Mock.get }, .{});
    try std.testing.expect(!unreachable_result.measured and !unreachable_result.status.ready());

    var garbage = Mock{ .status = 200, .body = "ok" };
    const unparsed = try probe(a, .{ .context = &garbage, .get = Mock.get }, .{});
    // HTTP 200 with no contract document is not health evidence.
    try std.testing.expect(!unparsed.measured and !unparsed.status.ready());
}
