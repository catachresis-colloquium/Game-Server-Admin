// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>
//
// Issue #125 stage 4: real private-mTLS transport for the Burble
// management-v1 consumer seam (burble_management.zig).
//
// Zig 0.15 std.crypto.tls.Client has no client-certificate support, so
// the transport presents the allowlisted client certificate through the
// system curl binary, invoked as an argv array via bounded_process
// (no shell, hard timeout, bounded output). This is a real mTLS
// transport, not a mock: curl verifies the server against the operator
// CA bundle and presents --cert/--key; the Burble side fail-closes on
// the peer-certificate fingerprint allowlist.
//
// Fail-closed rules: https only, no userinfo, no public-endpoint
// fallback, cert/key/CA files must exist, redirects are not followed,
// and every failure (config, transport, non-200, unparseable body)
// yields every dimension UNKNOWN via burble_management.probe. No live
// evidence is claimed by this module: a measured result exists only
// when an operator runs it against a securely hosted Burble (IDApTIK
// #211 evidence) and records that run.
const std = @import("std");
const management = @import("burble_management.zig");
const bounded = @import("bounded_process.zig");

pub const Config = struct {
    /// Private mTLS endpoint origin, e.g. "https://burble.internal:8443".
    /// Origin only: no path, query, fragment or userinfo.
    origin: []const u8,
    cert_path: []const u8,
    key_path: []const u8,
    ca_path: []const u8,
    timeout_ms: u32 = 10000,
    curl_path: []const u8 = "curl",
};

pub const ConfigError = error{
    NotHttps,
    InvalidOrigin,
    MissingCredentialFile,
    InvalidTimeout,
};

pub fn validate(config: Config) ConfigError!void {
    if (!std.mem.startsWith(u8, config.origin, "https://")) return error.NotHttps;
    const authority = config.origin["https://".len..];
    if (authority.len == 0 or authority.len > 255) return error.InvalidOrigin;
    for (authority) |c| {
        if (c == '/' or c == '?' or c == '#' or c == '@' or c == ' ' or c == '\t')
            return error.InvalidOrigin;
    }
    if (config.timeout_ms == 0 or config.timeout_ms > 300000) return error.InvalidTimeout;
    for ([_][]const u8{ config.cert_path, config.key_path, config.ca_path }) |path| {
        if (path.len == 0) return error.MissingCredentialFile;
        std.fs.cwd().access(path, .{}) catch return error.MissingCredentialFile;
    }
}

/// Build the curl argv for one GET. Pure and separately testable: the
/// URL is a single argv element, credentials are file paths (never
/// secret material), and --fail is deliberately absent so a 403
/// allowlist refusal returns its status for UNKNOWN mapping instead of
/// collapsing into a transport error. The status code is appended after
/// a newline marker for exact parsing.
pub fn buildArgv(
    a: std.mem.Allocator,
    config: Config,
    path: []const u8,
) ![]const []const u8 {
    const url = try std.fmt.allocPrint(a, "{s}{s}", .{ config.origin, path });
    const max_time = try std.fmt.allocPrint(a, "{d}", .{(config.timeout_ms + 999) / 1000});
    return a.dupe([]const u8, &.{
        config.curl_path,
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--cert",
        config.cert_path,
        "--key",
        config.key_path,
        "--cacert",
        config.ca_path,
        "--max-time",
        max_time,
        "--max-filesize",
        "65536",
        "--write-out",
        "\n%{http_code}",
        "--request",
        "GET",
        url,
    });
}

/// Split curl stdout into body + trailing status code. Anything that
/// does not parse exactly is a transport failure (UNKNOWN upstream).
pub fn splitResponse(a: std.mem.Allocator, stdout: []const u8) !management.Transport(void).Response {
    const marker = std.mem.lastIndexOfScalar(u8, stdout, '\n') orelse return error.BadResponse;
    const code = std.fmt.parseInt(u16, stdout[marker + 1 ..], 10) catch return error.BadResponse;
    return .{ .status = code, .body = try a.dupe(u8, stdout[0..marker]) };
}

pub const Transport = struct {
    config: Config,
    cancel: bounded.Cancel = .{},

    fn get(self: *Transport, a: std.mem.Allocator, path: []const u8) !management.Transport(Transport).Response {
        try validate(self.config);
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const argv = try buildArgv(arena.allocator(), self.config, path);
        const result = try bounded.run(a, argv, false, self.config.timeout_ms, &self.cancel);
        defer a.free(result.output);
        defer a.free(result.error_output);
        if (!result.success) return error.TransportFailed;
        return splitResponse(a, result.output);
    }

    pub fn transport(self: *Transport) management.Transport(Transport) {
        return .{ .context = self, .get = Transport.get };
    }
};

/// Probe once over real mTLS and render the dimensions as JSON.
/// `measured` is true only for a 200 exact-contract document; every
/// other outcome renders all dimensions "unknown" and ready=false.
pub fn probeJson(a: std.mem.Allocator, config: Config, declared: management.Declared) ![]u8 {
    var transport = Transport{ .config = config };
    const result = try management.probe(a, transport.transport(), declared);
    return renderProbe(a, result);
}

pub fn renderProbe(a: std.mem.Allocator, result: management.ProbeResult) ![]u8 {
    const dims = result.status.dimensions;
    return std.fmt.allocPrint(a,
        \\{{"contract":"{s}","measured":{s},"ready":{s},"transport_reachable":"{s}","version_compatible":"{s}","admission_ready":"{s}","durable_journal_writable":"{s}","replay_ready":"{s}","journal_configured":{s},"journal_active":{s}}}
    , .{
        management.CONTRACT,
        if (result.measured) "true" else "false",
        if (result.status.ready()) "true" else "false",
        @tagName(dims.transport_reachable),
        @tagName(dims.version_compatible),
        @tagName(dims.admission_ready),
        @tagName(dims.journal_writable),
        @tagName(dims.replay_ready),
        if (result.status.journal_configured) "true" else "false",
        if (result.status.journal_active) "true" else "false",
    });
}

test "burble mtls: config validation fails closed" {
    // Fixture files stand in for credential files (existence only).
    const fixture = "fixtures/burble-relay/management-status.v1.fixture.json";
    try validate(.{
        .origin = "https://burble.internal:8443",
        .cert_path = fixture,
        .key_path = fixture,
        .ca_path = fixture,
    });
    try std.testing.expectError(error.NotHttps, validate(.{
        .origin = "http://burble.internal:8443",
        .cert_path = fixture,
        .key_path = fixture,
        .ca_path = fixture,
    }));
    try std.testing.expectError(error.InvalidOrigin, validate(.{
        .origin = "https://user@burble.internal/management",
        .cert_path = fixture,
        .key_path = fixture,
        .ca_path = fixture,
    }));
    try std.testing.expectError(error.MissingCredentialFile, validate(.{
        .origin = "https://burble.internal:8443",
        .cert_path = "fixtures/burble-relay/does-not-exist.pem",
        .key_path = fixture,
        .ca_path = fixture,
    }));
    try std.testing.expectError(error.InvalidTimeout, validate(.{
        .origin = "https://burble.internal:8443",
        .cert_path = fixture,
        .key_path = fixture,
        .ca_path = fixture,
        .timeout_ms = 0,
    }));
}

test "burble mtls: argv is shell-free, https-pinned and presents client cert" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const argv = try buildArgv(arena.allocator(), .{
        .origin = "https://burble.internal:8443",
        .cert_path = "/etc/gsa/client.pem",
        .key_path = "/etc/gsa/client.key",
        .ca_path = "/etc/gsa/ca.pem",
        .timeout_ms = 5000,
    }, "/management/v1/status?protocol=0.8");
    try std.testing.expectEqualStrings("curl", argv[0]);
    var saw_cert = false;
    var saw_proto = false;
    for (argv, 0..) |arg, i| {
        if (std.mem.eql(u8, arg, "--cert")) {
            saw_cert = true;
            try std.testing.expectEqualStrings("/etc/gsa/client.pem", argv[i + 1]);
        }
        if (std.mem.eql(u8, arg, "--proto")) {
            saw_proto = true;
            try std.testing.expectEqualStrings("=https", argv[i + 1]);
        }
        // No shell metacharacters are interpreted: argv is exec'd directly.
        try std.testing.expect(!std.mem.eql(u8, arg, "-k"));
        try std.testing.expect(!std.mem.eql(u8, arg, "--insecure"));
        try std.testing.expect(!std.mem.eql(u8, arg, "-L"));
    }
    try std.testing.expect(saw_cert and saw_proto);
    try std.testing.expectEqualStrings(
        "https://burble.internal:8443/management/v1/status?protocol=0.8",
        argv[argv.len - 1],
    );
}

test "burble mtls: response split and unknown rendering" {
    const a = std.testing.allocator;
    const response = try splitResponse(a, "{\"ok\":true}\n403");
    defer a.free(response.body);
    try std.testing.expectEqual(@as(u16, 403), response.status);
    try std.testing.expectEqualStrings("{\"ok\":true}", response.body);
    try std.testing.expectError(error.BadResponse, splitResponse(a, "garbage"));

    // Unmeasured probe renders every dimension unknown, never ready.
    const fixture = @import("burble_relay_fixture.zig");
    const json = try renderProbe(a, .{
        .status = .{
            .dimensions = fixture.unmeasuredStatus(),
            .journal_configured = false,
            .journal_active = false,
        },
        .measured = false,
    });
    defer a.free(json);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"measured\":false") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"ready\":false") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"transport_reachable\":\"unknown\"") != null);
}
