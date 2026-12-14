// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>
//
// Issue #125 stages 1-3 seam: fixture-only Burble relay profile/instance
// exercised through the existing generic validators and registry, plus the
// fail-closed UNKNOWN status used until a live read-only Burble management
// contract exists (stage 4, gated on Burble #254 and IDApTIK #211).
// This module performs no network I/O, no process control and no probing.
// A fixture, a loopback address or an HTTP 200 is never health evidence.
const std = @import("std");
const profile_contract = @import("profile_contract.zig");
const instance_contract = @import("deployment_instance_contract.zig");
const loader = @import("deployment_instance_loader.zig");
const registry = @import("deployment_registry.zig");

pub const PROFILE_ID = "burble-relay";
pub const INSTANCE_ID = "burble-relay-loopback-fixture";
pub const OPERATOR_ID = "fixture-operator-01";

/// One measured dimension of a future read-only probe. `unknown` is the only
/// honest value without authenticated evidence from a published contract;
/// it must never be rendered or aggregated as healthy/ready.
pub const Measurement = enum { unknown, measured_ok, measured_failed };

pub const ReadOnlyStatus = struct {
    transport_reachable: Measurement = .unknown,
    version_compatible: Measurement = .unknown,
    admission_ready: Measurement = .unknown,
    journal_writable: Measurement = .unknown,
    replay_ready: Measurement = .unknown,

    /// True only when every dimension was actually measured OK. Any
    /// UNKNOWN dimension makes the whole status not-ready (fail closed).
    pub fn ready(self: ReadOnlyStatus) bool {
        inline for (std.meta.fields(ReadOnlyStatus)) |field| {
            if (@field(self, field.name) != .measured_ok) return false;
        }
        return true;
    }
};

/// Status for an instance with no live contract: everything UNKNOWN.
/// Deliberately takes no host/port/URL, so it cannot probe by accident.
pub fn unmeasuredStatus() ReadOnlyStatus {
    return .{};
}

/// Gate for any future live adapter. Until Burble publishes a read-only
/// management contract and a secure host profile, callers must fail closed
/// instead of inventing a probe or inferring health.
pub fn requireLiveContract(contract_published: bool) !void {
    if (!contract_published) return error.LiveContractUnavailable;
}

const PROFILE_PATH = "fixtures/burble-relay/profile.v0.1.json";
const CONFIG_PATH = "fixtures/burble-relay/config.sample.fixture.json";
const INSTANCE_PATH = "fixtures/burble-relay/instance.v0.1.json";

fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.fs.cwd().readFileAlloc(allocator, path, 1024 * 1024);
}

test "burble-relay stage 1-2: profile and sample config validate as fixture-only" {
    const allocator = std.testing.allocator;
    const profile_json = try readFixture(allocator, PROFILE_PATH);
    defer allocator.free(profile_json);
    var profile = try profile_contract.parseProfile(allocator, profile_json);
    defer profile.deinit();
    const config_json = try readFixture(allocator, CONFIG_PATH);
    defer allocator.free(config_json);
    try profile_contract.validateFixtureConfiguration(allocator, &profile, config_json);
    // Negative controls: non-loopback bind and a raw secret value refuse.
    try std.testing.expectError(error.InvalidValue, profile_contract.validateConfiguration(
        allocator,
        &profile,
        "{\"bind_address\":\"0.0.0.0\",\"port\":18080,\"operator_id\":\"fixture-operator-01\"}",
    ));
    try std.testing.expectError(error.InvalidValue, profile_contract.validateConfiguration(
        allocator,
        &profile,
        "{\"bind_address\":\"127.0.0.1\",\"port\":18080,\"operator_id\":\"fixture-operator-01\",\"admission_ticket_ref\":\"raw-secret\"}",
    ));
    try std.testing.expectError(error.UnknownConfigurationField, profile_contract.validateConfiguration(
        allocator,
        &profile,
        "{\"bind_address\":\"127.0.0.1\",\"port\":18080,\"operator_id\":\"fixture-operator-01\",\"lifecycle\":true}",
    ));
}

test "burble-relay stage 1-2: synthetic loopback instance validates, no live control" {
    const allocator = std.testing.allocator;
    const instance_json = try readFixture(allocator, INSTANCE_PATH);
    defer allocator.free(instance_json);
    const parsed = try instance_contract.parseInstance(allocator, instance_json);
    defer parsed.deinit();
    const instance = parsed.value;
    try std.testing.expectEqualStrings(INSTANCE_ID, instance.id);
    try std.testing.expectEqualStrings(PROFILE_ID, instance.profile_id);
    try std.testing.expectEqualStrings("127.0.0.1", instance.host);
    // Profile, deployment, operator and (absent) session identities differ.
    try std.testing.expect(!std.mem.eql(u8, instance.id, instance.profile_id));
    try std.testing.expect(!std.mem.eql(u8, OPERATOR_ID, instance.id));
    try std.testing.expect(!std.mem.eql(u8, OPERATOR_ID, instance.profile_id));
    const caps = instance.capabilities;
    try std.testing.expect(!caps.probe.enabled and !caps.config.enabled and !caps.logs.enabled);
    try std.testing.expect(!caps.lifecycle.start and !caps.lifecycle.stop);
    try std.testing.expect(!caps.lifecycle.restart and !caps.lifecycle.update);
    try std.testing.expect(!caps.backup.enabled);
    // Negative control: an inline secret field is rejected by the validator.
    const poisoned = try std.mem.replaceOwned(u8, allocator, instance_json, "\"host\": \"127.0.0.1\"", "\"host\": \"127.0.0.1\", \"secret\": \"inline\"");
    defer allocator.free(poisoned);
    try std.testing.expectError(error.UnknownField, instance_contract.parseInstance(allocator, poisoned));
}

test "burble-relay stage 3: generic registry resolves exact ID only, refuses ambiguity" {
    const allocator = std.testing.allocator;
    const instance_json = try readFixture(allocator, INSTANCE_PATH);
    defer allocator.free(instance_json);
    const minecraft_json = try readFixture(allocator, "fixtures/deployment-instances/valid/minecraft-survival.json");
    defer allocator.free(minecraft_json);

    var reg = registry.Registry.init(allocator);
    defer reg.deinit();
    try loader.loadDocument(allocator, &reg, INSTANCE_ID, instance_json);
    try loader.loadDocument(allocator, &reg, "minecraft-survival", minecraft_json);
    // Duplicate registration and ID/profile mismatch refuse; no upsert.
    try std.testing.expectError(error.DuplicateInstanceId, loader.loadDocument(allocator, &reg, INSTANCE_ID, instance_json));
    try std.testing.expectError(error.InstanceIdMismatch, loader.loadDocument(allocator, &reg, PROFILE_ID, instance_json));

    var view = try reg.snapshot(allocator);
    defer view.deinit();
    const resolved = try view.lookup(INSTANCE_ID);
    try std.testing.expectEqualStrings("127.0.0.1", resolved.host);
    try std.testing.expectEqualStrings(PROFILE_ID, resolved.profile_id);
    try std.testing.expectEqualStrings("burble-relay-fixture-process", resolved.runtime.identity);
    // Never fall back: profile ID is not an instance ID, unknown refuses,
    // and unqualified legacy selection across profiles is ambiguous.
    try std.testing.expectError(error.UnknownInstance, view.lookup(PROFILE_ID));
    try std.testing.expectError(error.UnknownInstance, view.lookup("burble-relay-missing"));
    try std.testing.expectError(error.AmbiguousInstance, view.resolveLegacy(null));
    // No observation exists for a fixture: evidence is absent, not healthy.
    try std.testing.expect((try view.evidence(INSTANCE_ID)) == null);
}

test "burble-relay stage 4 gate: unmeasured status is UNKNOWN and never ready" {
    const status = unmeasuredStatus();
    try std.testing.expectEqual(Measurement.unknown, status.transport_reachable);
    try std.testing.expectEqual(Measurement.unknown, status.version_compatible);
    try std.testing.expectEqual(Measurement.unknown, status.admission_ready);
    try std.testing.expectEqual(Measurement.unknown, status.journal_writable);
    try std.testing.expectEqual(Measurement.unknown, status.replay_ready);
    try std.testing.expect(!status.ready());
    var partial = unmeasuredStatus();
    partial.transport_reachable = .measured_ok;
    try std.testing.expect(!partial.ready());
    try std.testing.expectError(error.LiveContractUnavailable, requireLiveContract(false));
    try requireLiveContract(true);
}
