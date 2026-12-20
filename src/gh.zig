//! `keyring gh export <dir>` and `keyring gh import [<dir-or-file>]` — sync
//! GitHub CLI (`gh`) credentials between OS keyrings and headless machines.
//!
//! Why this exists:
//! GitHub enforces a 10-token cap per user per OAuth application (`GitHub CLI`).
//! Running `gh auth login` independently on each VM mints a fresh `gho_...`
//! OAuth token and silently revokes the oldest token once the cap is exceeded,
//! breaking `gh` on other machines (`The token in keyring is invalid`).
//!
//! How `gh` (`cli/cli`) stores credentials:
//! - Config directory resolution (`cli/go-gh`):
//!   1. `$GH_CONFIG_DIR`
//!   2. `$XDG_CONFIG_HOME/gh`
//!   3. `%AppData%\GitHub CLI` (Windows)
//!   4. `~/.config/gh`
//! - Keyring entries via `zalando/go-keyring`:
//!   - Service name: `gh:<hostname>` (e.g. `gh:github.com`)
//!   - Per-user account: `<username>` (e.g. `alice`)
//!   - Active-user mirror account: `""` (empty username, written by
//!     `AuthConfig.setActiveCredential` in `cli/cli`)
//!   - On macOS, `zalando/go-keyring` prefixes stored values with
//!     `go-keyring-base64:` + standard Base64 and invokes `/usr/bin/security`
//!     so `/usr/bin/security` owns the Keychain item ACL.
//!   - On Windows, `zalando/go-keyring` uses GenericCredential with
//!     `TargetName = "gh:<hostname>:<username>"` and raw UTF-8 bytes.
//!   - On Linux, `zalando/go-keyring` uses Secret Service (`service` and
//!     `username` attributes) with raw UTF-8 bytes.
const std = @import("std");
const builtin = @import("builtin");
const keyring_zig = @import("keyring_zig");
const ado = @import("ado.zig");
const msal_cache = @import("msal_cache.zig");
const keychain = @import("keychain.zig");
const wincred = @import("wincred.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const hosts_filename = "hosts.yml";
pub const refreshable_service_prefix = "gh:_refreshable:";
pub const refreshable_token_key = "refreshable_oauth_token";
pub const refresh_expiry_leeway_seconds: i64 = 10 * 60;
pub const lock_timeout_refresh_leeway_seconds: i64 = 2 * 60;
pub const refresh_lock_filename = "refresh.lock";
pub const refresh_lock_timeout_ms: u64 = 60_000;
const base64_prefix = "go-keyring-base64:";
const hex_prefix = "go-keyring-encoded:";

pub const SecretError = error{
    EntryNotFound,
    NoStorageAccess,
    Locked,
    StorageFailure,
    OutOfMemory,
};

pub const SecretStore = struct {
    get: *const fn (gpa: Allocator, service: []const u8, account: []const u8) SecretError![]u8,
    set: *const fn (gpa: Allocator, service: []const u8, account: []const u8, value: []const u8) SecretError!void,
    delete: *const fn (gpa: Allocator, service: []const u8, account: []const u8) SecretError!void,
};

const live_secret_store: SecretStore = .{
    .get = liveSecretGet,
    .set = liveSecretSet,
    .delete = liveSecretDelete,
};

pub const RefreshPolicy = enum {
    auto,
    none,
};

pub const RefreshStatus = enum {
    unnecessary,
    done,
    inapplicable,
    expired,
    failed,
};

pub const RefreshLockOutcome = enum {
    acquired,
    timed_out,
    unavailable,
};

/// Test-only overrides so unit tests never touch the real user config, state dir, or OS keyring.
var secret_store_override: ?SecretStore = null;
var gh_config_dir_override: ?[]const u8 = null;
var gh_state_dir_override: ?[]const u8 = null;
var now_seconds_override: ?*const fn () i64 = null;
var refresh_lock_override: ?*const fn (lock_path: []const u8) RefreshLockOutcome = null;

pub fn setTestOverrides(store: ?SecretStore, config_dir: ?[]const u8) void {
    secret_store_override = store;
    gh_config_dir_override = config_dir;
    if (store == null and config_dir == null) {
        gh_state_dir_override = null;
        now_seconds_override = null;
        refresh_lock_override = null;
    }
}

pub fn setRefreshTestOverrides(
    state_dir: ?[]const u8,
    now_fn: ?*const fn () i64,
    lock_fn: ?*const fn (lock_path: []const u8) RefreshLockOutcome,
) void {
    gh_state_dir_override = state_dir;
    now_seconds_override = now_fn;
    refresh_lock_override = lock_fn;
}

pub fn setHttpTransportTestOverride(transport: ?HttpTransport) void {
    http_transport_override = transport;
}

fn nowUtcSeconds() i64 {
    if (now_seconds_override) |f| return f();
    const io = Io.Threaded.global_single_threaded.io();
    return Io.Clock.real.now(io).toSeconds();
}

fn activeSecretStore() SecretStore {
    return secret_store_override orelse live_secret_store;
}

pub fn isStorageDisabled() bool {
    return secret_store_override == null and keyring_zig.currentBackend() == .null_backend;
}

fn hasYamlControlChars(s: []const u8) bool {
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return true;
    }
    return false;
}

fn pathsReferToSameTarget(
    gpa: Allocator,
    src_dir: []const u8,
    src_file: []const u8,
    dst_dir: []const u8,
    dst_file: []const u8,
) bool {
    const io = Io.Threaded.global_single_threaded.io();
    const real_src_file = Io.Dir.cwd().realPathFileAlloc(io, src_file, gpa) catch null;
    const real_dst_file = Io.Dir.cwd().realPathFileAlloc(io, dst_file, gpa) catch null;
    if (real_src_file != null and real_dst_file != null) {
        if (samePathStrings(real_src_file.?, real_dst_file.?)) return true;
    }

    const real_src_dir = Io.Dir.cwd().realPathFileAlloc(io, src_dir, gpa) catch
        (std.fs.path.resolve(gpa, &.{src_dir}) catch null);
    const real_dst_dir = Io.Dir.cwd().realPathFileAlloc(io, dst_dir, gpa) catch
        (std.fs.path.resolve(gpa, &.{dst_dir}) catch null);
    if (real_src_dir != null and real_dst_dir != null) {
        if (samePathStrings(real_src_dir.?, real_dst_dir.?)) return true;
    }
    return false;
}

fn samePathStrings(a: []const u8, b: []const u8) bool {
    return if (builtin.os.tag == .windows)
        std.ascii.eqlIgnoreCase(a, b)
    else
        std.mem.eql(u8, a, b);
}

fn zeroHostsSecrets(hosts: []HostConfig) void {
    for (hosts) |*h| {
        if (h.oauth_token) |tok| std.crypto.secureZero(u8, @constCast(tok));
        for (h.users.items) |*u| {
            if (u.oauth_token) |tok| std.crypto.secureZero(u8, @constCast(tok));
            if (u.refreshable_oauth_token) |rec| {
                std.crypto.secureZero(u8, @constCast(rec.access_token));
                std.crypto.secureZero(u8, @constCast(rec.refresh_token));
            }
        }
    }
}

pub const KeyValue = struct {
    key: []const u8,
    value: []const u8,
};

pub const RefreshableTokenRecord = struct {
    access_token: []const u8,
    refresh_token: []const u8,
    expires_in: ?i64 = null,
    refresh_token_expires_in: ?i64 = null,
    expires_at: ?i64 = null,
    refresh_token_expires_at: ?i64 = null,

    pub fn isValid(self: RefreshableTokenRecord) bool {
        return self.access_token.len > 0 and
            self.refresh_token.len > 0 and
            !hasYamlControlChars(self.access_token) and
            !hasYamlControlChars(self.refresh_token);
    }

    pub fn dupe(self: RefreshableTokenRecord, gpa: Allocator) Allocator.Error!RefreshableTokenRecord {
        const at = try gpa.dupe(u8, self.access_token);
        errdefer {
            std.crypto.secureZero(u8, at);
            gpa.free(at);
        }
        const rt = try gpa.dupe(u8, self.refresh_token);
        return .{
            .access_token = at,
            .refresh_token = rt,
            .expires_in = self.expires_in,
            .refresh_token_expires_in = self.refresh_token_expires_in,
            .expires_at = self.expires_at,
            .refresh_token_expires_at = self.refresh_token_expires_at,
        };
    }

    pub fn deinit(self: *const RefreshableTokenRecord, gpa: Allocator) void {
        std.crypto.secureZero(u8, @constCast(self.access_token));
        gpa.free(self.access_token);
        std.crypto.secureZero(u8, @constCast(self.refresh_token));
        gpa.free(self.refresh_token);
    }

    pub fn needsRefresh(self: RefreshableTokenRecord, now_sec: i64) bool {
        return self.expiresWithin(now_sec, refresh_expiry_leeway_seconds);
    }

    pub fn expiresWithin(self: RefreshableTokenRecord, now_sec: i64, leeway_sec: i64) bool {
        const exp = self.expires_at orelse return true;
        return now_sec >= exp -| leeway_sec;
    }
};

pub const UserConfig = struct {
    username: []const u8,
    oauth_token: ?[]const u8 = null,
    refreshable_oauth_token: ?RefreshableTokenRecord = null,
};

pub const HostConfig = struct {
    hostname: []const u8,
    git_protocol: ?[]const u8 = null,
    active_user: ?[]const u8 = null,
    oauth_token: ?[]const u8 = null,
    users: std.ArrayListUnmanaged(UserConfig) = .empty,
    extra_fields: std.ArrayListUnmanaged(KeyValue) = .empty,

    pub fn findUserIndex(self: *const HostConfig, username: []const u8) ?usize {
        for (self.users.items, 0..) |u, idx| {
            if (std.mem.eql(u8, u.username, username)) return idx;
        }
        return null;
    }

    pub fn upsertUser(self: *HostConfig, gpa: Allocator, username: []const u8, oauth_token: ?[]const u8) !void {
        if (self.findUserIndex(username)) |idx| {
            if (oauth_token) |tok| {
                self.users.items[idx].oauth_token = try gpa.dupe(u8, tok);
                self.users.items[idx].refreshable_oauth_token = null;
            }
            return;
        }
        try self.users.append(gpa, .{
            .username = try gpa.dupe(u8, username),
            .oauth_token = if (oauth_token) |tok| try gpa.dupe(u8, tok) else null,
        });
    }

    pub fn upsertRefreshableUser(
        self: *HostConfig,
        gpa: Allocator,
        username: []const u8,
        record: RefreshableTokenRecord,
    ) !void {
        const duped = try record.dupe(gpa);
        if (self.findUserIndex(username)) |idx| {
            self.users.items[idx].oauth_token = null;
            self.users.items[idx].refreshable_oauth_token = duped;
            return;
        }
        try self.users.append(gpa, .{
            .username = try gpa.dupe(u8, username),
            .oauth_token = null,
            .refreshable_oauth_token = duped,
        });
    }
};

pub const FormatMode = enum {
    /// Emit plaintext `oauth_token` entries under each user and at host level
    /// for the active user (for `keyring gh export` / headless machines).
    plaintext,
    /// Omit `oauth_token` entries so `gh` reads tokens from the OS keyring.
    keyring,
};

/// Parse CLI arguments for `keyring gh export [--include-refresh-tokens] <dir>`.
pub fn parseExportArgs(args: []const []const u8) ?ExportOptions {
    var dir: ?[]const u8 = null;
    var include_refresh_tokens = false;

    for (args) |arg| {
        if (std.mem.eql(u8, arg, "--include-refresh-tokens")) {
            include_refresh_tokens = true;
        } else if (arg.len == 0 or arg[0] == '-') {
            return null;
        } else if (dir == null) {
            dir = arg;
        } else {
            return null;
        }
    }
    return .{
        .dir = dir orelse return null,
        .include_refresh_tokens = include_refresh_tokens,
    };
}

/// Run `keyring gh export <dir>` with default options (access-token-only for
/// refreshable accounts).
pub fn runExport(
    gpa: Allocator,
    dest_dir_path: []const u8,
    stdout: *Io.Writer,
    stderr: *Io.Writer,
) !u8 {
    return runExportWithOptions(gpa, .{ .dir = dest_dir_path }, stdout, stderr);
}

/// Run `keyring gh export [--include-refresh-tokens] <dir>`.
pub fn runExportWithOptions(
    gpa: Allocator,
    opts: ExportOptions,
    stdout: *Io.Writer,
    stderr: *Io.Writer,
) !u8 {
    const dest_dir_path = opts.dir;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    if (isStorageDisabled()) {
        try stderr.writeAll("keyring: gh export: no storage access to OS keyring\n");
        try stderr.flush();
        return 4;
    }

    const config_dir = resolveGhConfigDir(a) orelse {
        try stderr.writeAll("keyring: gh export: could not resolve gh config directory (HOME not set)\n");
        try stderr.flush();
        return 1;
    };

    const hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });
    const out_path = try std.fs.path.join(a, &.{ dest_dir_path, hosts_filename });
    if (pathsReferToSameTarget(a, config_dir, hosts_path, dest_dir_path, out_path)) {
        try stderr.print(
            "keyring: gh export: refusing to overwrite active GitHub CLI config at {s}; choose a separate export directory\n",
            .{hosts_path},
        );
        try stderr.flush();
        return 2;
    }

    const content = readFileIfExists(a, hosts_path) orelse {
        try stderr.print(
            "keyring: gh export: no GitHub CLI config found at {s} (run 'gh auth login' first)\n",
            .{hosts_path},
        );
        try stderr.flush();
        return 3;
    };
    defer std.crypto.secureZero(u8, content);

    const hosts = try parseHostsYaml(a, content);
    defer zeroHostsSecrets(hosts.items);
    if (hosts.items.len == 0) {
        try stderr.print("keyring: gh export: no hosts configured in {s}\n", .{hosts_path});
        try stderr.flush();
        return 3;
    }

    const ExportSummaryTag = enum { none, static, access_only, refreshable };
    const UserExportMeta = struct {
        tag: ExportSummaryTag = .none,
        expires_at: ?i64 = null,
    };

    var meta_per_host = try a.alloc([]UserExportMeta, hosts.items.len);
    for (hosts.items, 0..) |host, h_idx| {
        meta_per_host[h_idx] = try a.alloc(UserExportMeta, host.users.items.len);
        @memset(meta_per_host[h_idx], .{});
    }

    const store = activeSecretStore();
    var exported_hosts: usize = 0;
    var exported_users: usize = 0;
    var missing_users: usize = 0;
    var omitted_refresh_tokens: usize = 0;
    var exported_refresh_tokens: usize = 0;
    var saw_locked = false;
    var saw_no_access = false;

    for (hosts.items, 0..) |*host, h_idx| {
        const canonical = normalizeHostnameAlloc(a, host.hostname) catch host.hostname;
        const service = try keyringServiceName(a, host.hostname);
        const ref_service = try refreshableKeyringServiceName(a, host.hostname);
        var host_had_token = false;

        for (host.users.items, 0..) |*user, u_idx| {
            const is_active = if (host.active_user) |active|
                std.mem.eql(u8, active, user.username)
            else
                false;

            // 1. Check non-expiring keyring entry first (`gh:<host>` / `<user>`).
            var non_expiring_keyring_tok: ?[]u8 = null;
            var keyring_locked = false;
            if (store.get(a, service, user.username)) |tok| {
                if (tok.len > 0) non_expiring_keyring_tok = tok;
            } else |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Locked => {
                    saw_locked = true;
                    keyring_locked = true;
                },
                error.NoStorageAccess => saw_no_access = true,
                else => {},
            }

            if (non_expiring_keyring_tok) |tok| {
                user.oauth_token = tok;
                user.refreshable_oauth_token = null;
                if (is_active) host.oauth_token = tok;
                meta_per_host[h_idx][u_idx] = .{ .tag = .static };
                exported_users += 1;
                host_had_token = true;
                continue;
            }

            // 2. Check refreshable credential (`gh:_refreshable:<host>` / `<user>`, then YAML).
            var loaded_ref: ?LoadedRefreshable = null;
            if (!keyring_locked) {
                if (store.get(a, ref_service, user.username)) |raw| {
                    defer std.crypto.secureZero(u8, raw);
                    if (parseRefreshableJson(a, raw)) |rec| {
                        loaded_ref = .{ .record = rec, .from_keyring = true };
                    } else |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.InvalidRefreshableRecord => {
                            try stderr.print(
                                "keyring: gh export: warning: skipped {s} ({s}): invalid refreshable record in keyring\n",
                                .{ user.username, host.hostname },
                            );
                            user.oauth_token = null;
                            user.refreshable_oauth_token = null;
                            if (is_active) host.oauth_token = null;
                            missing_users += 1;
                            continue;
                        },
                    }
                } else |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.Locked => {
                        saw_locked = true;
                        keyring_locked = true;
                    },
                    error.NoStorageAccess => saw_no_access = true,
                    else => {},
                }
            }
            if (loaded_ref == null and !keyring_locked) {
                if (user.refreshable_oauth_token) |yaml_rec| {
                    loaded_ref = .{
                        .record = try yaml_rec.dupe(a),
                        .from_keyring = false,
                    };
                }
            }

            if (loaded_ref) |ref_item| {
                const effective = refreshCredentialForUser(
                    a,
                    store,
                    canonical,
                    user.username,
                    ref_item.record,
                    ref_item.from_keyring,
                    true,
                ) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.Locked => {
                        saw_locked = true;
                        user.oauth_token = null;
                        user.refreshable_oauth_token = null;
                        if (is_active) host.oauth_token = null;
                        missing_users += 1;
                        continue;
                    },
                    error.RefreshTokenExpired => {
                        try stderr.print(
                            "keyring: gh export: warning: skipped {s} ({s}): refresh token expired; run 'keyring gh login -h {s}' or 'gh auth login -h {s}' to re-authenticate\n",
                            .{ user.username, host.hostname, host.hostname, host.hostname },
                        );
                        user.oauth_token = null;
                        user.refreshable_oauth_token = null;
                        if (is_active) host.oauth_token = null;
                        missing_users += 1;
                        continue;
                    },
                    else => blk: {
                        if (ref_item.record.expires_at) |exp| {
                            if (nowUtcSeconds() < exp) {
                                try stderr.print(
                                    "keyring: gh export: warning: could not refresh {s} ({s}) ({s}); exporting existing access token\n",
                                    .{ user.username, host.hostname, @errorName(err) },
                                );
                                break :blk RefreshResult{
                                    .record = ref_item.record,
                                    .from_keyring = ref_item.from_keyring,
                                    .status = .failed,
                                };
                            }
                        }
                        try stderr.print(
                            "keyring: gh export: warning: skipped {s} ({s}): token refresh failed ({s})\n",
                            .{ user.username, host.hostname, @errorName(err) },
                        );
                        user.oauth_token = null;
                        user.refreshable_oauth_token = null;
                        if (is_active) host.oauth_token = null;
                        missing_users += 1;
                        continue;
                    },
                };

                if (opts.include_refresh_tokens) {
                    if (effective.record.access_token.ptr != ref_item.record.access_token.ptr) {
                        std.crypto.secureZero(u8, @constCast(ref_item.record.access_token));
                        std.crypto.secureZero(u8, @constCast(ref_item.record.refresh_token));
                    }
                    user.refreshable_oauth_token = effective.record;
                    user.oauth_token = null;
                    if (is_active) host.oauth_token = null;
                    meta_per_host[h_idx][u_idx] = .{
                        .tag = .refreshable,
                        .expires_at = effective.record.expires_at,
                    };
                    exported_refresh_tokens += 1;
                } else {
                    const exported_at = try a.dupe(u8, effective.record.access_token);
                    std.crypto.secureZero(u8, @constCast(ref_item.record.access_token));
                    std.crypto.secureZero(u8, @constCast(ref_item.record.refresh_token));
                    std.crypto.secureZero(u8, @constCast(effective.record.access_token));
                    std.crypto.secureZero(u8, @constCast(effective.record.refresh_token));
                    user.oauth_token = exported_at;
                    user.refreshable_oauth_token = null;
                    if (is_active) host.oauth_token = user.oauth_token;
                    meta_per_host[h_idx][u_idx] = .{
                        .tag = .access_only,
                        .expires_at = effective.record.expires_at,
                    };
                    omitted_refresh_tokens += 1;
                }
                exported_users += 1;
                host_had_token = true;
                continue;
            }

            // 3. Fallback to active mirror slot or plaintext `oauth_token`.
            if (keyring_locked) {
                missing_users += 1;
                continue;
            }
            if (resolveUserToken(a, store, service, user.username, is_active, user.oauth_token, host.oauth_token)) |tok| {
                user.oauth_token = tok;
                user.refreshable_oauth_token = null;
                if (is_active) {
                    host.oauth_token = tok;
                }
                meta_per_host[h_idx][u_idx] = .{ .tag = .static };
                exported_users += 1;
                host_had_token = true;
            } else |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Locked => {
                    saw_locked = true;
                    missing_users += 1;
                },
                error.NoStorageAccess => {
                    saw_no_access = true;
                    missing_users += 1;
                },
                else => {
                    missing_users += 1;
                },
            }
        }

        // Ensure host.oauth_token reflects the active user's resolved non-refreshable token.
        if (host.active_user) |active| {
            if (host.findUserIndex(active)) |idx| {
                if (host.users.items[idx].refreshable_oauth_token != null) {
                    host.oauth_token = null;
                } else if (host.users.items[idx].oauth_token) |tok| {
                    host.oauth_token = tok;
                }
            }
        }

        if (host_had_token) exported_hosts += 1;
    }

    if (exported_users == 0) {
        if (saw_locked) {
            try stderr.writeAll("keyring: gh export: keyring is locked (run 'keyring unlock' first)\n");
            try stderr.flush();
            return 1;
        }
        if (saw_no_access) {
            try stderr.writeAll("keyring: gh export: no storage access to OS keyring\n");
            try stderr.flush();
            return 4;
        }
        try stderr.print(
            "keyring: gh export: no GitHub tokens found in keyring or {s}\n",
            .{hosts_path},
        );
        try stderr.flush();
        return 3;
    }

    const rendered = formatHostsYaml(a, hosts.items, .plaintext) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            try stderr.print("keyring: gh export: invalid hosts configuration: {s}\n", .{@errorName(err)});
            try stderr.flush();
            return 1;
        },
    };
    defer std.crypto.secureZero(u8, rendered);
    writePrivateFile(dest_dir_path, hosts_filename, rendered) catch |err| {
        try stderr.print("keyring: gh export: failed to write {s}: {s}\n", .{ out_path, @errorName(err) });
        try stderr.flush();
        return 4;
    };

    try stdout.print("Exported GitHub CLI credentials to {s}:\n", .{dest_dir_path});
    for (hosts.items, 0..) |host, h_idx| {
        for (host.users.items, 0..) |user, u_idx| {
            const meta = meta_per_host[h_idx][u_idx];
            if (meta.tag == .none) continue;
            const active_suffix = if (host.active_user != null and std.mem.eql(u8, host.active_user.?, user.username))
                " (active)"
            else
                "";
            switch (meta.tag) {
                .static => try stdout.print("  {s}: {s}{s}\n", .{ host.hostname, user.username, active_suffix }),
                .access_only => {
                    if (meta.expires_at) |exp| {
                        var iso_buf: [32]u8 = undefined;
                        try stdout.print(
                            "  {s}: {s}{s} (access token only, expires {s})\n",
                            .{ host.hostname, user.username, active_suffix, formatRfc3339Utc(exp, &iso_buf) },
                        );
                    } else {
                        try stdout.print(
                            "  {s}: {s}{s} (access token only)\n",
                            .{ host.hostname, user.username, active_suffix },
                        );
                    }
                },
                .refreshable => {
                    if (meta.expires_at) |exp| {
                        var iso_buf: [32]u8 = undefined;
                        try stdout.print(
                            "  {s}: {s}{s} (refreshable, expires {s})\n",
                            .{ host.hostname, user.username, active_suffix, formatRfc3339Utc(exp, &iso_buf) },
                        );
                    } else {
                        try stdout.print(
                            "  {s}: {s}{s} (refreshable)\n",
                            .{ host.hostname, user.username, active_suffix },
                        );
                    }
                },
                .none => {},
            }
        }
    }
    if (omitted_refresh_tokens > 0) {
        try stderr.print(
            "keyring: gh export: note: exported short-lived access token(s) only for {d} refreshable account(s) to preserve single-use refresh tokens on this machine; pass --include-refresh-tokens for full migration\n",
            .{omitted_refresh_tokens},
        );
        try stderr.flush();
    }
    if (exported_refresh_tokens > 0) {
        try stderr.print(
            "keyring: gh export: warning: exported single-use rotating refresh token(s) for {d} account(s); the first machine to refresh will invalidate the other machine's refresh token\n",
            .{exported_refresh_tokens},
        );
        try stderr.flush();
    }
    if (missing_users > 0) {
        try stderr.print(
            "keyring: gh export: warning: skipped {d} account(s) with no usable token\n",
            .{missing_users},
        );
        try stderr.flush();
    }
    try stdout.print(
        "\nCopy to a headless machine:\n  scp {s} <host>:~/.config/gh/hosts.yml\n" ++
            "Or import into another machine's keyring:\n  keyring gh import {s}\n",
        .{ out_path, dest_dir_path },
    );
    try stdout.flush();
    return 0;
}

/// Run `keyring gh import [<dir-or-file>]`.
///
/// When `source_arg` is:
/// - `null`: reads local `<gh_config_dir>/hosts.yml` (migrating plaintext
///   `oauth_token` and `refreshable_oauth_token` entries into the OS keyring in place).
/// - `"-"`: reads `hosts.yml` content from `stdin`.
/// - a directory path (or path containing `hosts.yml`): reads `<dir>/hosts.yml`.
/// - a file path: reads that file directly.
pub fn runImport(
    gpa: Allocator,
    source_arg: ?[]const u8,
    stdin: *Io.Reader,
    stdout: *Io.Writer,
    stderr: *Io.Writer,
) !u8 {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const config_dir = resolveGhConfigDir(a) orelse {
        try stderr.writeAll("keyring: gh import: could not resolve gh config directory (HOME not set)\n");
        try stderr.flush();
        return 1;
    };
    const local_hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });

    if (isStorageDisabled()) {
        try stderr.writeAll("keyring: gh import: no storage access to OS keyring\n");
        try stderr.flush();
        return 4;
    }

    const source_content = try loadImportSource(a, source_arg, local_hosts_path, stdin, stderr) orelse {
        return 3;
    };
    defer std.crypto.secureZero(u8, source_content);

    const imported_hosts = try parseHostsYaml(a, source_content);
    defer zeroHostsSecrets(imported_hosts.items);
    if (imported_hosts.items.len == 0) {
        try stderr.writeAll("keyring: gh import: no hosts found in input\n");
        try stderr.flush();
        return 3;
    }

    var lock = acquireRefreshLock(gpa);
    defer lock.release();

    const store = activeSecretStore();
    var imported_users: usize = 0;

    for (imported_hosts.items) |host| {
        const service = try keyringServiceName(a, host.hostname);
        const ref_service = try refreshableKeyringServiceName(a, host.hostname);
        for (host.users.items) |user| {
            const is_active = if (host.active_user) |active|
                std.mem.eql(u8, active, user.username)
            else
                false;

            if (user.refreshable_oauth_token) |rec| {
                const json = formatRefreshableJson(a, rec) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidRefreshableRecord => {
                        try stderr.print(
                            "keyring: gh import: invalid refreshable token for {s} ({s})\n",
                            .{ user.username, host.hostname },
                        );
                        try stderr.flush();
                        return 1;
                    },
                };
                defer std.crypto.secureZero(u8, json);
                store.set(a, ref_service, user.username, json) catch |err| {
                    try stderr.print(
                        "keyring: gh import: failed to store refreshable token for {s} ({s}) in keyring: {s}\n",
                        .{ user.username, host.hostname, @errorName(err) },
                    );
                    try stderr.flush();
                    return switch (err) {
                        error.NoStorageAccess => 4,
                        else => 1,
                    };
                };
                // Purge legacy non-expiring slots so they cannot shadow the refreshable entry.
                store.delete(a, service, user.username) catch {};
                if (is_active) {
                    store.delete(a, service, "") catch {};
                }
                imported_users += 1;
                continue;
            }

            const token = user.oauth_token orelse continue;
            store.set(a, service, user.username, token) catch |err| {
                try stderr.print(
                    "keyring: gh import: failed to store token for {s} ({s}) in keyring: {s}\n",
                    .{ user.username, host.hostname, @errorName(err) },
                );
                try stderr.flush();
                return switch (err) {
                    error.NoStorageAccess => 4,
                    else => 1,
                };
            };
            // Purge any stale refreshable entry for this user so both forms cannot coexist.
            store.delete(a, ref_service, user.username) catch {};
            imported_users += 1;

            if (is_active) {
                store.set(a, service, "", token) catch |err| {
                    try stderr.print(
                        "keyring: gh import: failed to store active token for {s} in keyring: {s}\n",
                        .{ host.hostname, @errorName(err) },
                    );
                    try stderr.flush();
                    return switch (err) {
                        error.NoStorageAccess => 4,
                        else => 1,
                    };
                };
            }
        }
    }

    if (imported_users == 0) {
        try stderr.writeAll("keyring: gh import: no oauth_token or refreshable_oauth_token entries found to import\n");
        try stderr.flush();
        return 3;
    }

    // Load existing local hosts.yml (if present) and merge imported hosts/users.
    var merged_hosts = if (readFileIfExists(a, local_hosts_path)) |existing_yaml| blk: {
        defer std.crypto.secureZero(u8, existing_yaml);
        break :blk try parseHostsYaml(a, existing_yaml);
    } else std.ArrayListUnmanaged(HostConfig).empty;

    try mergeHosts(a, &merged_hosts, imported_hosts.items);

    const rendered = formatHostsYaml(a, merged_hosts.items, .keyring) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            try stderr.print("keyring: gh import: invalid hosts configuration: {s}\n", .{@errorName(err)});
            try stderr.flush();
            return 1;
        },
    };
    defer std.crypto.secureZero(u8, rendered);
    writePrivateFile(config_dir, hosts_filename, rendered) catch |err| {
        try stderr.print("keyring: gh import: failed to write {s}: {s}\n", .{ local_hosts_path, @errorName(err) });
        try stderr.flush();
        return 4;
    };

    try stdout.print("Imported {d} GitHub CLI account(s) into keyring and updated {s}:\n", .{
        imported_users,
        local_hosts_path,
    });
    for (imported_hosts.items) |host| {
        for (host.users.items) |user| {
            if (user.refreshable_oauth_token != null or user.oauth_token != null) {
                const active_suffix = if (host.active_user != null and std.mem.eql(u8, host.active_user.?, user.username))
                    " (active)"
                else
                    "";
                const ref_suffix = if (user.refreshable_oauth_token != null) " (refreshable)" else "";
                try stdout.print("  {s}: {s}{s}{s}\n", .{ host.hostname, user.username, active_suffix, ref_suffix });
            }
        }
    }
    try stdout.flush();
    return 0;
}

fn loadImportSource(
    gpa: Allocator,
    source_arg: ?[]const u8,
    local_hosts_path: []const u8,
    stdin: *Io.Reader,
    stderr: *Io.Writer,
) !?[]u8 {
    const arg = source_arg orelse {
        if (readFileIfExists(gpa, local_hosts_path)) |content| return content;
        try stderr.print("keyring: gh import: file not found: {s}\n", .{local_hosts_path});
        try stderr.flush();
        return null;
    };

    if (std.mem.eql(u8, arg, "-")) {
        return try readBoundedImportStdin(gpa, stdin, 4 * 1024 * 1024, stderr);
    }

    // Check if `arg/hosts.yml` exists (directory argument).
    const candidate_in_dir = try std.fs.path.join(gpa, &.{ arg, hosts_filename });
    if (readFileIfExists(gpa, candidate_in_dir)) |content| return content;

    // Otherwise treat `arg` as a direct file path.
    if (readFileIfExists(gpa, arg)) |content| return content;

    try stderr.print("keyring: gh import: file not found: {s}\n", .{arg});
    try stderr.flush();
    return null;
}

fn readBoundedImportStdin(
    gpa: Allocator,
    stdin: *Io.Reader,
    max_bytes: usize,
    stderr: *Io.Writer,
) !?[]u8 {
    var buffer: std.ArrayList(u8) = .empty;
    errdefer {
        std.crypto.secureZero(u8, buffer.items);
        buffer.deinit(gpa);
    }
    stdin.appendRemaining(gpa, &buffer, .limited(max_bytes)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            std.crypto.secureZero(u8, buffer.items);
            buffer.deinit(gpa);
            buffer = .empty;
            try stderr.writeAll("keyring: gh import: failed to read stdin\n");
            try stderr.flush();
            return null;
        },
    };
    return try buffer.toOwnedSlice(gpa);
}

fn resolveUserToken(
    gpa: Allocator,
    store: SecretStore,
    service: []const u8,
    username: []const u8,
    is_active: bool,
    user_plaintext_token: ?[]const u8,
    host_plaintext_token: ?[]const u8,
) SecretError![]u8 {
    // 1. Keyring entry for `gh:<hostname>` / `<username>`.
    var last_err: SecretError = error.EntryNotFound;
    if (store.get(gpa, service, username)) |tok| {
        if (tok.len > 0) return tok;
        gpa.free(tok);
    } else |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        last_err = err;
    }

    // 2. Active-user mirror slot `gh:<hostname>` / `""`.
    if (is_active) {
        if (store.get(gpa, service, "")) |tok| {
            if (tok.len > 0) return tok;
            gpa.free(tok);
        } else |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (last_err == error.EntryNotFound) last_err = err;
        }
    }

    // 3. Plaintext `oauth_token` in `hosts.yml` (user-level, then host-level for active user).
    if (user_plaintext_token) |tok| {
        if (tok.len > 0) return gpa.dupe(u8, tok);
    }
    if (is_active) {
        if (host_plaintext_token) |tok| {
            if (tok.len > 0) return gpa.dupe(u8, tok);
        }
    }

    return last_err;
}

pub fn keyringServiceName(gpa: Allocator, hostname: []const u8) ![]u8 {
    return std.fmt.allocPrint(gpa, "gh:{s}", .{hostname});
}

pub fn refreshableKeyringServiceName(gpa: Allocator, hostname: []const u8) ![]u8 {
    return std.fmt.allocPrint(gpa, "{s}{s}", .{ refreshable_service_prefix, hostname });
}

fn isLeapYear(year: i64) bool {
    return (@mod(year, 4) == 0 and @mod(year, 100) != 0) or @mod(year, 400) == 0;
}

fn daysInMonth(year: i64, month: u8) u8 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(year)) 29 else 28,
        else => 0,
    };
}

fn daysFromCivil(year: i64, month: u8, day: u8) i64 {
    const yr = year - @as(i64, if (month <= 2) 1 else 0);
    const era = @divFloor(yr, 400);
    const yoe: u64 = @intCast(yr - era * 400);
    const mp: u64 = @intCast(if (month > 2) month - 3 else month + 9);
    const doy: u64 = (153 * mp + 2) / 5 + @as(u64, day) - 1;
    const doe: u64 = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + @as(i64, @intCast(doe)) - 719468;
}

fn parseFixedDigits(slice: []const u8) ?u32 {
    if (slice.len == 0) return null;
    var acc: u32 = 0;
    for (slice) |c| {
        if (!std.ascii.isDigit(c)) return null;
        acc = acc * 10 + @as(u32, c - '0');
    }
    return acc;
}

/// Parse an RFC 3339 / RFC 3339 Nano timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`)
/// into UTC Unix epoch seconds. Returns `null` on malformed dates or offsets.
pub fn parseRfc3339EpochSeconds(raw: []const u8) ?i64 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len < 20) return null;
    if (s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != 't') or s[13] != ':' or s[16] != ':') {
        return null;
    }

    const year: i64 = @intCast(parseFixedDigits(s[0..4]) orelse return null);
    const month_u32 = parseFixedDigits(s[5..7]) orelse return null;
    const day_u32 = parseFixedDigits(s[8..10]) orelse return null;
    const hour_u32 = parseFixedDigits(s[11..13]) orelse return null;
    const minute_u32 = parseFixedDigits(s[14..16]) orelse return null;
    const second_u32 = parseFixedDigits(s[17..19]) orelse return null;

    if (month_u32 < 1 or month_u32 > 12) return null;
    const month: u8 = @intCast(month_u32);
    const max_day = daysInMonth(year, month);
    if (day_u32 < 1 or day_u32 > max_day) return null;
    if (hour_u32 > 23 or minute_u32 > 59 or second_u32 > 59) return null;

    var pos: usize = 19;
    if (pos < s.len and s[pos] == '.') {
        pos += 1;
        const frac_start = pos;
        while (pos < s.len and std.ascii.isDigit(s[pos])) : (pos += 1) {}
        if (pos == frac_start or pos - frac_start > 9) return null;
    }

    if (pos >= s.len) return null;
    var offset_seconds: i64 = 0;
    if (s[pos] == 'Z' or s[pos] == 'z') {
        pos += 1;
        if (pos != s.len) return null;
    } else if (s[pos] == '+' or s[pos] == '-') {
        const sign: i64 = if (s[pos] == '+') 1 else -1;
        if (pos + 6 != s.len or s[pos + 3] != ':') return null;
        const off_h = parseFixedDigits(s[pos + 1 .. pos + 3]) orelse return null;
        const off_m = parseFixedDigits(s[pos + 4 .. pos + 6]) orelse return null;
        if (off_h > 23 or off_m > 59) return null;
        offset_seconds = sign * (@as(i64, @intCast(off_h)) * 3600 + @as(i64, @intCast(off_m)) * 60);
    } else {
        return null;
    }

    const days = daysFromCivil(year, month, @intCast(day_u32));
    const local_sec = days * 86400 +
        @as(i64, @intCast(hour_u32)) * 3600 +
        @as(i64, @intCast(minute_u32)) * 60 +
        @as(i64, @intCast(second_u32));
    return local_sec - offset_seconds;
}

/// Format UTC Unix epoch seconds as canonical RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`),
/// matching `gh`'s stored UTC format.
pub fn formatRfc3339Utc(epoch_sec: i64, buf: *[32]u8) []const u8 {
    const days = @divFloor(epoch_sec, 86400);
    const rem_sec: u64 = @intCast(epoch_sec - days * 86400);
    const hour = rem_sec / 3600;
    const minute = (rem_sec % 3600) / 60;
    const second = rem_sec % 60;

    const z = days + 719468;
    const era = @divFloor(z, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const y = @as(i64, @intCast(yoe)) + era * 400;
    const doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp: u64 = (5 * doy + 2) / 153;
    const day: u64 = doy - (153 * mp + 2) / 5 + 1;
    const month: u64 = if (mp < 10) mp + 3 else mp - 9;
    const year: i64 = y + @as(i64, if (month <= 2) 1 else 0);

    if (year >= 0 and year <= 9999) {
        const y_u: u64 = @intCast(year);
        return std.fmt.bufPrint(
            buf,
            "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z",
            .{ y_u, month, day, hour, minute, second },
        ) catch unreachable;
    }
    return std.fmt.bufPrint(
        buf,
        "{d}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z",
        .{ year, month, day, hour, minute, second },
    ) catch unreachable;
}

const RefreshableJsonWire = struct {
    access_token: ?[]const u8 = null,
    refresh_token: ?[]const u8 = null,
    expires_in: ?i64 = null,
    refresh_token_expires_in: ?i64 = null,
    expires_at: ?[]const u8 = null,
    refresh_token_expires_at: ?[]const u8 = null,
};

pub fn parseRefreshableJson(gpa: Allocator, raw: []const u8) error{ InvalidRefreshableRecord, OutOfMemory }!RefreshableTokenRecord {
    var parsed = std.json.parseFromSlice(
        RefreshableJsonWire,
        gpa,
        raw,
        .{ .ignore_unknown_fields = true },
    ) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidRefreshableRecord,
    };
    defer parsed.deinit();

    const w = parsed.value;
    const at_raw = w.access_token orelse return error.InvalidRefreshableRecord;
    const rt_raw = w.refresh_token orelse return error.InvalidRefreshableRecord;
    if (at_raw.len == 0 or rt_raw.len == 0 or hasYamlControlChars(at_raw) or hasYamlControlChars(rt_raw)) {
        return error.InvalidRefreshableRecord;
    }

    const expires_at: ?i64 = if (w.expires_at) |ts| blk: {
        if (ts.len == 0) break :blk null;
        break :blk parseRfc3339EpochSeconds(ts) orelse return error.InvalidRefreshableRecord;
    } else null;
    const rt_expires_at: ?i64 = if (w.refresh_token_expires_at) |ts| blk: {
        if (ts.len == 0) break :blk null;
        break :blk parseRfc3339EpochSeconds(ts) orelse return error.InvalidRefreshableRecord;
    } else null;

    const expires_in: ?i64 = if (w.expires_in) |v| (if (v > 0) v else null) else null;
    const rt_expires_in: ?i64 = if (w.refresh_token_expires_in) |v| (if (v > 0) v else null) else null;

    const at = try gpa.dupe(u8, at_raw);
    errdefer {
        std.crypto.secureZero(u8, at);
        gpa.free(at);
    }
    const rt = try gpa.dupe(u8, rt_raw);
    return .{
        .access_token = at,
        .refresh_token = rt,
        .expires_in = expires_in,
        .refresh_token_expires_in = rt_expires_in,
        .expires_at = expires_at,
        .refresh_token_expires_at = rt_expires_at,
    };
}

fn writeJsonStringEscaped(writer: *Io.Writer, s: []const u8) !void {
    try writer.writeByte('"');
    for (s) |c| {
        switch (c) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            else => {
                if (c < 0x20) {
                    try writer.print("\\u{x:0>4}", .{c});
                } else {
                    try writer.writeByte(c);
                }
            },
        }
    }
    try writer.writeByte('"');
}

/// Encode a `RefreshableTokenRecord` in `gh`'s exact keyring JSON schema
/// (`access_token`, `refresh_token`, and optional `expires_in`,
/// `refresh_token_expires_in`, `expires_at`, `refresh_token_expires_at`).
pub fn formatRefreshableJson(gpa: Allocator, record: RefreshableTokenRecord) error{ InvalidRefreshableRecord, OutOfMemory }![]u8 {
    if (!record.isValid()) return error.InvalidRefreshableRecord;

    var out = Io.Writer.Allocating.init(gpa);
    errdefer {
        std.crypto.secureZero(u8, out.written());
        out.deinit();
    }

    const w = &out.writer;
    w.writeAll("{\"access_token\":") catch return error.OutOfMemory;
    writeJsonStringEscaped(w, record.access_token) catch return error.OutOfMemory;
    w.writeAll(",\"refresh_token\":") catch return error.OutOfMemory;
    writeJsonStringEscaped(w, record.refresh_token) catch return error.OutOfMemory;

    if (record.expires_in) |v| {
        if (v > 0) w.print(",\"expires_in\":{d}", .{v}) catch return error.OutOfMemory;
    }
    if (record.refresh_token_expires_in) |v| {
        if (v > 0) w.print(",\"refresh_token_expires_in\":{d}", .{v}) catch return error.OutOfMemory;
    }
    if (record.expires_at) |ts| {
        var iso_buf: [32]u8 = undefined;
        const iso = formatRfc3339Utc(ts, &iso_buf);
        w.writeAll(",\"expires_at\":") catch return error.OutOfMemory;
        writeJsonStringEscaped(w, iso) catch return error.OutOfMemory;
    }
    if (record.refresh_token_expires_at) |ts| {
        var iso_buf: [32]u8 = undefined;
        const iso = formatRfc3339Utc(ts, &iso_buf);
        w.writeAll(",\"refresh_token_expires_at\":") catch return error.OutOfMemory;
        writeJsonStringEscaped(w, iso) catch return error.OutOfMemory;
    }
    w.writeByte('}') catch return error.OutOfMemory;
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

/// Decode a secret read from an OS keyring, stripping `zalando/go-keyring`'s
/// `go-keyring-base64:` or `go-keyring-encoded:` prefix if present.
pub fn decodeKeyringSecret(gpa: Allocator, raw: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (std.mem.startsWith(u8, trimmed, base64_prefix)) {
        const encoded = trimmed[base64_prefix.len..];
        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(encoded) catch
            return gpa.dupe(u8, trimmed);
        const out = try gpa.alloc(u8, dec_len);
        errdefer gpa.free(out);
        std.base64.standard.Decoder.decode(out, encoded) catch {
            gpa.free(out);
            return gpa.dupe(u8, trimmed);
        };
        return out;
    }
    if (std.mem.startsWith(u8, trimmed, hex_prefix)) {
        const encoded = trimmed[hex_prefix.len..];
        if (encoded.len % 2 != 0) return gpa.dupe(u8, trimmed);
        const out = try gpa.alloc(u8, encoded.len / 2);
        errdefer gpa.free(out);
        _ = std.fmt.hexToBytes(out, encoded) catch {
            gpa.free(out);
            return gpa.dupe(u8, trimmed);
        };
        return out;
    }
    return gpa.dupe(u8, trimmed);
}

/// Encode a raw token with `zalando/go-keyring`'s `go-keyring-base64:` prefix
/// used on macOS Keychain.
pub fn encodeDarwinKeyringSecret(gpa: Allocator, token: []const u8) ![]u8 {
    const enc_len = std.base64.standard.Encoder.calcSize(token.len);
    const out = try gpa.alloc(u8, base64_prefix.len + enc_len);
    @memcpy(out[0..base64_prefix.len], base64_prefix);
    _ = std.base64.standard.Encoder.encode(out[base64_prefix.len..], token);
    return out;
}

const PendingRefreshable = struct {
    access_token: ?[]const u8 = null,
    refresh_token: ?[]const u8 = null,
    expires_in: ?i64 = null,
    refresh_token_expires_in: ?i64 = null,
    expires_at: ?i64 = null,
    refresh_token_expires_at: ?i64 = null,
    invalid: bool = false,

    fn flushInto(self: *PendingRefreshable, user: *UserConfig) void {
        defer self.* = .{};
        if (self.invalid) return;
        const at = self.access_token orelse return;
        const rt = self.refresh_token orelse return;
        const rec: RefreshableTokenRecord = .{
            .access_token = at,
            .refresh_token = rt,
            .expires_in = self.expires_in,
            .refresh_token_expires_in = self.refresh_token_expires_in,
            .expires_at = self.expires_at,
            .refresh_token_expires_at = self.refresh_token_expires_at,
        };
        if (rec.isValid()) {
            user.refreshable_oauth_token = rec;
        }
    }
};

/// Parse a `hosts.yml` file into an ordered list of `HostConfig` entries.
pub fn parseHostsYaml(gpa: Allocator, content: []const u8) !std.ArrayListUnmanaged(HostConfig) {
    var hosts: std.ArrayListUnmanaged(HostConfig) = .empty;
    errdefer hosts.deinit(gpa);

    var current_host: ?*HostConfig = null;
    var in_users = false;
    var users_indent: usize = 0;
    var user_entry_indent: ?usize = null;
    var current_user_idx: ?usize = null;
    var in_refreshable = false;
    var refreshable_indent: usize = 0;
    var pending_refreshable: PendingRefreshable = .{};

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const line_no_cr = std.mem.trimEnd(u8, raw_line, "\r");
        const trimmed = std.mem.trim(u8, line_no_cr, " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        const indent = countIndent(line_no_cr);
        const kv = splitYamlKeyValue(trimmed) orelse continue;

        if (in_refreshable and indent <= refreshable_indent) {
            if (current_host) |h| {
                if (current_user_idx) |u_idx| {
                    pending_refreshable.flushInto(&h.users.items[u_idx]);
                }
            }
            in_refreshable = false;
        }

        if (indent == 0) {
            if (current_host) |h| try finalizeHost(gpa, h);
            try hosts.append(gpa, .{
                .hostname = try gpa.dupe(u8, kv.key),
            });
            current_host = &hosts.items[hosts.items.len - 1];
            in_users = false;
            user_entry_indent = null;
            current_user_idx = null;
            in_refreshable = false;
            pending_refreshable = .{};
            continue;
        }

        const host = current_host orelse continue;

        if (in_users and indent <= users_indent) {
            in_users = false;
            user_entry_indent = null;
            current_user_idx = null;
        }

        if (in_users) {
            if (in_refreshable) {
                if (!isEmptyYamlValue(kv.value)) {
                    if (std.mem.eql(u8, kv.key, "access_token")) {
                        pending_refreshable.access_token = try gpa.dupe(u8, kv.value);
                    } else if (std.mem.eql(u8, kv.key, "refresh_token")) {
                        pending_refreshable.refresh_token = try gpa.dupe(u8, kv.value);
                    } else if (std.mem.eql(u8, kv.key, "expires_in")) {
                        if (std.fmt.parseInt(i64, kv.value, 10)) |v| {
                            if (v > 0) pending_refreshable.expires_in = v;
                        } else |_| {
                            pending_refreshable.invalid = true;
                        }
                    } else if (std.mem.eql(u8, kv.key, "refresh_token_expires_in")) {
                        if (std.fmt.parseInt(i64, kv.value, 10)) |v| {
                            if (v > 0) pending_refreshable.refresh_token_expires_in = v;
                        } else |_| {
                            pending_refreshable.invalid = true;
                        }
                    } else if (std.mem.eql(u8, kv.key, "expires_at")) {
                        if (parseRfc3339EpochSeconds(kv.value)) |ts| {
                            pending_refreshable.expires_at = ts;
                        } else {
                            pending_refreshable.invalid = true;
                        }
                    } else if (std.mem.eql(u8, kv.key, "refresh_token_expires_at")) {
                        if (parseRfc3339EpochSeconds(kv.value)) |ts| {
                            pending_refreshable.refresh_token_expires_at = ts;
                        } else {
                            pending_refreshable.invalid = true;
                        }
                    }
                }
                continue;
            }

            if (user_entry_indent == null or indent <= user_entry_indent.?) {
                user_entry_indent = indent;
                try host.users.append(gpa, .{
                    .username = try gpa.dupe(u8, kv.key),
                });
                current_user_idx = host.users.items.len - 1;
            } else if (current_user_idx) |u_idx| {
                if (std.mem.eql(u8, kv.key, "oauth_token") and !isEmptyYamlValue(kv.value)) {
                    host.users.items[u_idx].oauth_token = try gpa.dupe(u8, kv.value);
                } else if (std.mem.eql(u8, kv.key, refreshable_token_key)) {
                    in_refreshable = true;
                    refreshable_indent = indent;
                    pending_refreshable = .{};
                }
            }
            continue;
        }

        // Host-level key.
        if (std.mem.eql(u8, kv.key, "users")) {
            in_users = true;
            users_indent = indent;
            user_entry_indent = null;
            current_user_idx = null;
        } else if (std.mem.eql(u8, kv.key, "git_protocol")) {
            if (!isEmptyYamlValue(kv.value)) {
                host.git_protocol = try gpa.dupe(u8, kv.value);
            }
        } else if (std.mem.eql(u8, kv.key, "user")) {
            if (!isEmptyYamlValue(kv.value)) {
                host.active_user = try gpa.dupe(u8, kv.value);
            }
        } else if (std.mem.eql(u8, kv.key, "oauth_token")) {
            if (!isEmptyYamlValue(kv.value)) {
                host.oauth_token = try gpa.dupe(u8, kv.value);
            }
        } else {
            try host.extra_fields.append(gpa, .{
                .key = try gpa.dupe(u8, kv.key),
                .value = try gpa.dupe(u8, kv.value),
            });
        }
    }

    if (in_refreshable) {
        if (current_host) |h| {
            if (current_user_idx) |u_idx| {
                pending_refreshable.flushInto(&h.users.items[u_idx]);
            }
        }
    }
    if (current_host) |h| try finalizeHost(gpa, h);
    return hosts;
}

fn finalizeHost(gpa: Allocator, host: *HostConfig) !void {
    if (host.active_user) |active| {
        if (host.findUserIndex(active)) |idx| {
            if (host.users.items[idx].oauth_token == null and
                host.users.items[idx].refreshable_oauth_token == null and
                host.oauth_token != null)
            {
                host.users.items[idx].oauth_token = try gpa.dupe(u8, host.oauth_token.?);
            }
        } else {
            try host.users.append(gpa, .{
                .username = try gpa.dupe(u8, active),
                .oauth_token = if (host.oauth_token) |tok| try gpa.dupe(u8, tok) else null,
            });
        }
    } else if (host.users.items.len > 0) {
        host.active_user = try gpa.dupe(u8, host.users.items[0].username);
        if (host.users.items[0].oauth_token == null and
            host.users.items[0].refreshable_oauth_token == null and
            host.oauth_token != null)
        {
            host.users.items[0].oauth_token = try gpa.dupe(u8, host.oauth_token.?);
        }
    }
}

/// Merge `imported` hosts into `target`, preserving existing hosts and users
/// that are not overwritten.
pub fn mergeHosts(
    gpa: Allocator,
    target: *std.ArrayListUnmanaged(HostConfig),
    imported: []const HostConfig,
) !void {
    for (imported) |inc| {
        var found_host: ?*HostConfig = null;
        for (target.items) |*existing| {
            if (std.mem.eql(u8, existing.hostname, inc.hostname)) {
                found_host = existing;
                break;
            }
        }

        if (found_host == null) {
            try target.append(gpa, .{
                .hostname = try gpa.dupe(u8, inc.hostname),
            });
            found_host = &target.items[target.items.len - 1];
        }

        const dst = found_host.?;
        if (inc.git_protocol) |proto| {
            dst.git_protocol = try gpa.dupe(u8, proto);
        } else if (dst.git_protocol == null) {
            dst.git_protocol = try gpa.dupe(u8, "https");
        }

        if (inc.active_user) |active| {
            dst.active_user = try gpa.dupe(u8, active);
        }

        for (inc.users.items) |u| {
            if (u.refreshable_oauth_token) |rec| {
                try dst.upsertRefreshableUser(gpa, u.username, rec);
            } else {
                try dst.upsertUser(gpa, u.username, u.oauth_token);
            }
        }

        for (inc.extra_fields.items) |extra| {
            var updated = false;
            for (dst.extra_fields.items) |*dst_extra| {
                if (std.mem.eql(u8, dst_extra.key, extra.key)) {
                    dst_extra.value = try gpa.dupe(u8, extra.value);
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                try dst.extra_fields.append(gpa, .{
                    .key = try gpa.dupe(u8, extra.key),
                    .value = try gpa.dupe(u8, extra.value),
                });
            }
        }

        if (dst.active_user == null and dst.users.items.len > 0) {
            dst.active_user = try gpa.dupe(u8, dst.users.items[0].username);
        }
    }
}

/// Serialize `hosts` into `hosts.yml` YAML format.
pub fn formatHostsYaml(gpa: Allocator, hosts: []const HostConfig, mode: FormatMode) ![]u8 {
    var out = Io.Writer.Allocating.init(gpa);
    errdefer {
        std.crypto.secureZero(u8, out.written());
        out.deinit();
    }

    for (hosts) |host| {
        if (host.hostname.len == 0 or hasYamlControlChars(host.hostname) or std.mem.indexOfScalar(u8, host.hostname, ':') != null) {
            return error.InvalidHostsYaml;
        }
        try out.writer.print("{s}:\n", .{host.hostname});
        const proto = host.git_protocol orelse "https";
        if (hasYamlControlChars(proto)) return error.InvalidHostsYaml;
        try out.writer.print("    git_protocol: {s}\n", .{proto});

        if (host.users.items.len > 0) {
            try out.writer.writeAll("    users:\n");
            for (host.users.items) |user| {
                if (user.username.len == 0 or hasYamlControlChars(user.username) or std.mem.indexOfScalar(u8, user.username, ':') != null) {
                    return error.InvalidHostsYaml;
                }
                switch (mode) {
                    .plaintext => {
                        if (user.refreshable_oauth_token) |rec| {
                            if (!rec.isValid()) return error.InvalidHostsYaml;
                            try out.writer.print(
                                "        {s}:\n            {s}:\n                access_token: {s}\n                refresh_token: {s}\n",
                                .{ user.username, refreshable_token_key, rec.access_token, rec.refresh_token },
                            );
                            if (rec.expires_in) |v| {
                                if (v > 0) try out.writer.print("                expires_in: {d}\n", .{v});
                            }
                            if (rec.expires_at) |ts| {
                                var iso_buf: [32]u8 = undefined;
                                try out.writer.print("                expires_at: {s}\n", .{formatRfc3339Utc(ts, &iso_buf)});
                            }
                            if (rec.refresh_token_expires_in) |v| {
                                if (v > 0) try out.writer.print("                refresh_token_expires_in: {d}\n", .{v});
                            }
                            if (rec.refresh_token_expires_at) |ts| {
                                var iso_buf: [32]u8 = undefined;
                                try out.writer.print("                refresh_token_expires_at: {s}\n", .{formatRfc3339Utc(ts, &iso_buf)});
                            }
                        } else if (user.oauth_token) |tok| {
                            if (hasYamlControlChars(tok)) return error.InvalidHostsYaml;
                            try out.writer.print(
                                "        {s}:\n            oauth_token: {s}\n",
                                .{ user.username, tok },
                            );
                        } else {
                            try out.writer.print("        {s}:\n", .{user.username});
                        }
                    },
                    .keyring => {
                        try out.writer.print("        {s}:\n", .{user.username});
                    },
                }
            }
        }

        if (host.active_user) |active| {
            if (hasYamlControlChars(active)) return error.InvalidHostsYaml;
            try out.writer.print("    user: {s}\n", .{active});
        }

        if (mode == .plaintext) {
            const active_is_refreshable = if (host.active_user) |active| blk: {
                if (host.findUserIndex(active)) |idx| {
                    break :blk host.users.items[idx].refreshable_oauth_token != null;
                }
                break :blk false;
            } else false;

            if (!active_is_refreshable) {
                const active_tok = host.oauth_token orelse blk: {
                    if (host.active_user) |active| {
                        if (host.findUserIndex(active)) |idx| {
                            break :blk host.users.items[idx].oauth_token;
                        }
                    }
                    break :blk null;
                };
                if (active_tok) |tok| {
                    if (hasYamlControlChars(tok)) return error.InvalidHostsYaml;
                    try out.writer.print("    oauth_token: {s}\n", .{tok});
                }
            }
        }

        for (host.extra_fields.items) |extra| {
            if (extra.key.len == 0 or hasYamlControlChars(extra.key) or std.mem.indexOfScalar(u8, extra.key, ':') != null or hasYamlControlChars(extra.value)) {
                return error.InvalidHostsYaml;
            }
            try out.writer.print("    {s}: {s}\n", .{ extra.key, extra.value });
        }
    }

    return out.toOwnedSlice();
}

fn countIndent(line: []const u8) usize {
    var n: usize = 0;
    for (line) |c| {
        if (c == ' ') {
            n += 1;
        } else if (c == '\t') {
            n += 4;
        } else {
            break;
        }
    }
    return n;
}

fn splitYamlKeyValue(trimmed: []const u8) ?KeyValue {
    const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse return null;
    const raw_key = std.mem.trim(u8, trimmed[0..colon], " \t");
    if (raw_key.len == 0) return null;
    const raw_val = std.mem.trim(u8, trimmed[colon + 1 ..], " \t");
    return .{
        .key = unquoteYamlScalar(raw_key),
        .value = unquoteYamlScalar(raw_val),
    };
}

fn unquoteYamlScalar(raw: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len >= 2 and
        ((trimmed[0] == '"' and trimmed[trimmed.len - 1] == '"') or
            (trimmed[0] == '\'' and trimmed[trimmed.len - 1] == '\'')))
    {
        return trimmed[1 .. trimmed.len - 1];
    }
    // Strip unquoted inline comments (` #...`).
    for (trimmed, 0..) |c, idx| {
        if (c == '#' and idx > 0 and (trimmed[idx - 1] == ' ' or trimmed[idx - 1] == '\t')) {
            return std.mem.trimEnd(u8, trimmed[0..idx], " \t");
        }
    }
    return trimmed;
}

fn isEmptyYamlValue(val: []const u8) bool {
    return val.len == 0 or std.mem.eql(u8, val, "{}") or std.mem.eql(u8, val, "null") or std.mem.eql(u8, val, "~");
}

/// Resolve the GitHub CLI configuration directory following `cli/go-gh`:
/// 1. `$GH_CONFIG_DIR`
/// 2. `$XDG_CONFIG_HOME/gh`
/// 3. `%AppData%\GitHub CLI` (on Windows)
/// 4. `~/.config/gh`
pub fn resolveGhConfigDir(gpa: Allocator) ?[]u8 {
    if (gh_config_dir_override) |override| {
        return gpa.dupe(u8, override) catch null;
    }
    if (getEnvVarOwned(gpa, "GH_CONFIG_DIR")) |dir| {
        if (dir.len > 0) return dir;
        gpa.free(dir);
    }
    if (getEnvVarOwned(gpa, "XDG_CONFIG_HOME")) |xdg| {
        defer gpa.free(xdg);
        if (xdg.len > 0) {
            return std.fs.path.join(gpa, &.{ xdg, "gh" }) catch null;
        }
    }
    if (builtin.os.tag == .windows) {
        if (getEnvVarOwned(gpa, "AppData")) |appdata| {
            defer gpa.free(appdata);
            if (appdata.len > 0) {
                return std.fs.path.join(gpa, &.{ appdata, "GitHub CLI" }) catch null;
            }
        }
    }
    const home = msal_cache.getHome(gpa) orelse return null;
    defer gpa.free(home);
    return std.fs.path.join(gpa, &.{ home, ".config", "gh" }) catch null;
}

/// Resolve the GitHub CLI state directory following `cli/go-gh` `config.StateDir()`:
/// 1. `$XDG_STATE_HOME/gh`
/// 2. `%LocalAppData%\GitHub CLI` (on Windows)
/// 3. `~/.local/state/gh`
pub fn resolveGhStateDir(gpa: Allocator) ?[]u8 {
    if (gh_state_dir_override) |override| {
        return gpa.dupe(u8, override) catch null;
    }
    if (getEnvVarOwned(gpa, "XDG_STATE_HOME")) |xdg| {
        defer gpa.free(xdg);
        if (xdg.len > 0) {
            return std.fs.path.join(gpa, &.{ xdg, "gh" }) catch null;
        }
    }
    if (builtin.os.tag == .windows) {
        if (getEnvVarOwned(gpa, "LocalAppData")) |local_app_data| {
            defer gpa.free(local_app_data);
            if (local_app_data.len > 0) {
                return std.fs.path.join(gpa, &.{ local_app_data, "GitHub CLI" }) catch null;
            }
        }
    }
    if (gh_config_dir_override) |cfg_override| {
        return std.fs.path.join(gpa, &.{ cfg_override, ".state" }) catch null;
    }
    const home = msal_cache.getHome(gpa) orelse return null;
    defer gpa.free(home);
    return std.fs.path.join(gpa, &.{ home, ".local", "state", "gh" }) catch null;
}

var in_process_refresh_mutex: Io.Mutex = .init;

const RefreshLock = struct {
    file: ?Io.File = null,
    outcome: RefreshLockOutcome = .unavailable,

    fn isHeld(self: RefreshLock) bool {
        return self.outcome == .acquired;
    }

    fn release(self: *RefreshLock) void {
        const io = Io.Threaded.global_single_threaded.io();
        if (self.file) |f| {
            f.unlock(io);
            f.close(io);
            self.file = null;
        }
        in_process_refresh_mutex.unlock(io);
    }
};

fn acquireRefreshLock(gpa: Allocator) RefreshLock {
    const io = Io.Threaded.global_single_threaded.io();
    in_process_refresh_mutex.lockUncancelable(io);

    const state_dir = resolveGhStateDir(gpa) orelse return .{ .outcome = .unavailable };
    defer gpa.free(state_dir);

    const lock_path = std.fs.path.join(gpa, &.{ state_dir, refresh_lock_filename }) catch {
        return .{ .outcome = .unavailable };
    };
    defer gpa.free(lock_path);

    if (refresh_lock_override) |override_fn| {
        return .{ .outcome = override_fn(lock_path) };
    }

    _ = Io.Dir.cwd().createDirPathStatus(io, state_dir, dirPermissions()) catch {
        return .{ .outcome = .unavailable };
    };

    const file = Io.Dir.cwd().createFile(io, lock_path, .{
        .truncate = false,
        .read = true,
        .permissions = filePermissions(),
    }) catch {
        return .{ .outcome = .unavailable };
    };

    const retry_ms: u64 = 50;
    var waited_ms: u64 = 0;
    while (true) {
        const locked = file.tryLock(io, .exclusive) catch {
            file.close(io);
            return .{ .outcome = .unavailable };
        };
        if (locked) {
            return .{ .file = file, .outcome = .acquired };
        }
        if (waited_ms >= refresh_lock_timeout_ms) {
            file.close(io);
            return .{ .outcome = .timed_out };
        }
        Io.Clock.Duration.sleep(.{ .clock = .awake, .raw = .fromMilliseconds(@intCast(retry_ms)) }, io) catch {};
        waited_ms += retry_ms;
    }
}

fn liveSecretGet(gpa: Allocator, service: []const u8, account: []const u8) SecretError![]u8 {
    if (keyring_zig.currentBackend() == .null_backend) return error.NoStorageAccess;

    if (builtin.os.tag == .macos) {
        // Call `/usr/bin/security` first: `zalando/go-keyring` (used by `gh`) and
        // `liveSecretSet` both create `gh:<host>` items via `/usr/bin/security`, so
        // `/usr/bin/security` owns the Keychain item ACL. Calling `SecItemCopyMatching`
        // directly from the `keyring` binary first triggers a blocking macOS GUI
        // Keychain prompt on items owned by `/usr/bin/security`.
        if (macosSecurityGet(gpa, service, account)) |raw| {
            defer gpa.free(raw);
            return decodeKeyringSecret(gpa, raw) catch return error.OutOfMemory;
        } else |sec_err| switch (sec_err) {
            error.EntryNotFound => return error.EntryNotFound,
            error.OutOfMemory => return error.OutOfMemory,
            error.NoStorageAccess, error.StorageFailure, error.Locked => {
                if (keychain.get(gpa, service, account)) |raw| {
                    defer gpa.free(raw);
                    return decodeKeyringSecret(gpa, raw) catch return error.OutOfMemory;
                } else |err| return switch (err) {
                    error.EntryNotFound => error.EntryNotFound,
                    error.OutOfMemory => error.OutOfMemory,
                    error.NoStorageAccess => error.NoStorageAccess,
                    error.StorageFailure => error.StorageFailure,
                };
            },
        }
    }

    if (builtin.os.tag == .windows) {
        const target = std.fmt.allocPrint(gpa, "{s}:{s}", .{ service, account }) catch
            return error.OutOfMemory;
        defer gpa.free(target);
        if (wincred.get(gpa, target)) |raw| {
            defer gpa.free(raw);
            return decodeKeyringSecret(gpa, raw) catch return error.OutOfMemory;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        }
    }

    const raw = keyring_zig.getAlloc(gpa, service, account) catch |err| return switch (err) {
        error.EntryNotFound => error.EntryNotFound,
        error.Locked => error.Locked,
        error.OutOfMemory => error.OutOfMemory,
        else => error.NoStorageAccess,
    };
    defer gpa.free(raw);
    return decodeKeyringSecret(gpa, raw) catch return error.OutOfMemory;
}

fn liveSecretSet(gpa: Allocator, service: []const u8, account: []const u8, value: []const u8) SecretError!void {
    if (keyring_zig.currentBackend() == .null_backend) return error.NoStorageAccess;

    if (builtin.os.tag == .macos) {
        const encoded = encodeDarwinKeyringSecret(gpa, value) catch return error.OutOfMemory;
        defer gpa.free(encoded);
        if (macosSecuritySet(gpa, service, account, encoded)) |_| {
            return;
        } else |_| {
            return keychain.set(service, account, encoded) catch |err| switch (err) {
                error.NoStorageAccess => error.NoStorageAccess,
                error.OutOfMemory => error.OutOfMemory,
                else => error.StorageFailure,
            };
        }
    }

    if (builtin.os.tag == .windows) {
        const target = std.fmt.allocPrint(gpa, "{s}:{s}", .{ service, account }) catch
            return error.OutOfMemory;
        defer gpa.free(target);
        return wincred.set(gpa, target, account, value) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.StorageFailure,
        };
    }

    return keyring_zig.setAlloc(gpa, service, account, value) catch |err| switch (err) {
        error.Locked => error.Locked,
        error.OutOfMemory => error.OutOfMemory,
        else => error.NoStorageAccess,
    };
}

fn liveSecretDelete(gpa: Allocator, service: []const u8, account: []const u8) SecretError!void {
    if (keyring_zig.currentBackend() == .null_backend) return error.NoStorageAccess;

    if (builtin.os.tag == .macos) {
        if (macosSecurityDelete(gpa, service, account)) return;
        return keychain.delete(service, account) catch |err| switch (err) {
            error.EntryNotFound => error.EntryNotFound,
            error.OutOfMemory => error.OutOfMemory,
            else => error.StorageFailure,
        };
    }

    if (builtin.os.tag == .windows) {
        const target = std.fmt.allocPrint(gpa, "{s}:{s}", .{ service, account }) catch
            return error.OutOfMemory;
        defer gpa.free(target);
        return wincred.delete(gpa, target) catch |err| switch (err) {
            error.EntryNotFound => error.EntryNotFound,
            error.OutOfMemory => error.OutOfMemory,
            else => error.StorageFailure,
        };
    }

    return keyring_zig.deleteAlloc(gpa, service, account) catch |err| switch (err) {
        error.EntryNotFound => error.EntryNotFound,
        error.Locked => error.Locked,
        error.OutOfMemory => error.OutOfMemory,
        else => error.NoStorageAccess,
    };
}

fn macosSecurityDelete(gpa: Allocator, service: []const u8, account: []const u8) bool {
    var threaded = Io.Threaded.init(gpa, .{ .environ = ado.currentProcessEnviron() });
    defer threaded.deinit();
    const io = threaded.io();

    const argv = [_][]const u8{
        "/usr/bin/security",
        "delete-generic-password",
        "-s",
        service,
        "-a",
        account,
    };
    const result = std.process.run(gpa, io, .{
        .argv = &argv,
        .stdout_limit = .limited(16 * 1024),
        .stderr_limit = .limited(16 * 1024),
    }) catch return false;
    defer gpa.free(result.stdout);
    defer gpa.free(result.stderr);
    return switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
}

fn macosSecurityGet(gpa: Allocator, service: []const u8, account: []const u8) SecretError![]u8 {
    var threaded = Io.Threaded.init(gpa, .{ .environ = ado.currentProcessEnviron() });
    defer threaded.deinit();
    const io = threaded.io();

    const argv = [_][]const u8{
        "/usr/bin/security",
        "find-generic-password",
        "-s",
        service,
        "-wa",
        account,
    };
    const result = std.process.run(gpa, io, .{
        .argv = &argv,
        .stdout_limit = .limited(64 * 1024),
        .stderr_limit = .limited(64 * 1024),
    }) catch return error.NoStorageAccess;
    errdefer gpa.free(result.stdout);
    defer gpa.free(result.stderr);

    switch (result.term) {
        .exited => |code| if (code != 0) {
            gpa.free(result.stdout);
            if (code == 44) return error.EntryNotFound;
            return error.NoStorageAccess;
        },
        else => {
            gpa.free(result.stdout);
            return error.NoStorageAccess;
        },
    }
    return result.stdout;
}

/// Write a generic password using `/usr/bin/security -i` (matching
/// `zalando/go-keyring` on macOS) so `/usr/bin/security` owns the Keychain item
/// ACL and `gh` can read it without triggering a Keychain GUI prompt.
fn macosSecuritySet(gpa: Allocator, service: []const u8, account: []const u8, encoded_value: []const u8) SecretError!void {
    var threaded = Io.Threaded.init(gpa, .{ .environ = ado.currentProcessEnviron() });
    defer threaded.deinit();
    const io = threaded.io();

    const cmd = buildSecurityAddCommand(gpa, service, account, encoded_value) catch
        return error.OutOfMemory;
    defer gpa.free(cmd);

    var child = std.process.spawn(io, .{
        .argv = &.{ "/usr/bin/security", "-i" },
        .stdin = .pipe,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return error.StorageFailure;

    if (child.stdin) |stdin_file| {
        stdin_file.writeStreamingAll(io, cmd) catch {
            stdin_file.close(io);
            child.stdin = null;
            _ = child.wait(io) catch {};
            return error.StorageFailure;
        };
        stdin_file.close(io);
        child.stdin = null;
    }

    const term = child.wait(io) catch return error.StorageFailure;
    if (term != .exited or term.exited != 0) return error.StorageFailure;
}

pub fn buildSecurityAddCommand(
    gpa: Allocator,
    service: []const u8,
    account: []const u8,
    encoded_value: []const u8,
) ![]u8 {
    var out = Io.Writer.Allocating.init(gpa);
    errdefer out.deinit();
    try out.writer.writeAll("add-generic-password -U -s ");
    try writeSingleQuotedShellArg(&out.writer, service);
    try out.writer.writeAll(" -a ");
    try writeSingleQuotedShellArg(&out.writer, account);
    try out.writer.writeAll(" -w ");
    try writeSingleQuotedShellArg(&out.writer, encoded_value);
    try out.writer.writeByte('\n');
    return out.toOwnedSlice();
}

fn writeSingleQuotedShellArg(writer: *Io.Writer, value: []const u8) !void {
    try writer.writeByte('\'');
    for (value) |c| {
        if (c == '\'') {
            try writer.writeAll("'\\''");
        } else {
            try writer.writeByte(c);
        }
    }
    try writer.writeByte('\'');
}

fn readFileIfExists(gpa: Allocator, path: []const u8) ?[]u8 {
    const io = Io.Threaded.global_single_threaded.io();
    return Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(4 * 1024 * 1024)) catch null;
}

fn writePrivateFile(dir_path: []const u8, filename: []const u8, data: []const u8) !void {
    const io = Io.Threaded.global_single_threaded.io();
    _ = try Io.Dir.cwd().createDirPathStatus(io, dir_path, dirPermissions());

    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{});
    defer dir.close(io);

    var suffix_bytes: [8]u8 = undefined;
    io.randomSecure(&suffix_bytes) catch io.random(&suffix_bytes);
    const suffix_hex = std.fmt.bytesToHex(suffix_bytes, .lower);
    var tmp_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_name = try std.fmt.bufPrint(&tmp_buf, ".{s}.{s}.tmp", .{ filename, suffix_hex });

    var cleanup_tmp = false;
    defer if (cleanup_tmp) dir.deleteFile(io, tmp_name) catch {};
    {
        var file = try dir.createFile(io, tmp_name, .{
            .truncate = true,
            .exclusive = true,
            .permissions = filePermissions(),
        });
        cleanup_tmp = true;
        defer file.close(io);

        if (builtin.os.tag != .windows and builtin.os.tag != .wasi) {
            try file.setPermissions(io, filePermissions());
        }

        try file.writeStreamingAll(io, data);
    }
    try dir.rename(tmp_name, dir, filename, io);
    cleanup_tmp = false;
}

fn dirPermissions() Io.File.Permissions {
    return if (builtin.os.tag == .windows or builtin.os.tag == .wasi) .default_dir else .fromMode(0o700);
}

fn filePermissions() Io.File.Permissions {
    return if (builtin.os.tag == .windows or builtin.os.tag == .wasi) .default_file else .fromMode(0o600);
}

fn getEnvVarOwned(gpa: Allocator, name: []const u8) ?[]u8 {
    if (env_override_fn) |override_fn| {
        if (override_fn(name)) |val| return gpa.dupe(u8, val) catch null;
        return null;
    }
    if (secret_store_override != null or gh_config_dir_override != null) {
        return null;
    }
    if (builtin.os.tag == .wasi) return null;
    if (builtin.os.tag == .windows) {
        var map = std.process.Environ.createMap(.{ .block = .global }, gpa) catch return null;
        defer map.deinit();
        if (map.get(name)) |value| return gpa.dupe(u8, value) catch null;
        return null;
    }
    var i: usize = 0;
    while (std.c.environ[i]) |entry| : (i += 1) {
        const item = std.mem.span(entry);
        if (item.len > name.len and item[name.len] == '=' and std.mem.eql(u8, item[0..name.len], name)) {
            return gpa.dupe(u8, item[name.len + 1 ..]) catch null;
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// GitHub host classification, endpoints, Git credential lookup & OAuth login
// ---------------------------------------------------------------------------

pub const default_oauth_client_id = "178c6fc778ccc68e1d6a";
pub const default_oauth_client_secret = "34ddeff2b558a23d38fba8a6de74f086ede1cc0b";
pub const gcm_oauth_client_id = "0120e057bd645470c1ed";
pub const gcm_oauth_client_secret = "18867509d956965542b521a529a79bb883344c90";
pub const default_oauth_scopes = "repo read:org gist workflow";
pub const registry_oauth_scopes = "repo read:org gist workflow read:packages write:packages";
pub const token_username = "x-access-token";

pub const HostClass = enum {
    dotcom,
    /// GitHub Enterprise Cloud with data residency (`<tenant>.ghe.com`).
    tenancy,
    /// On-premises GitHub Enterprise Server (`<host>`).
    enterprise,
};

pub const Endpoints = struct {
    canonical_host: []u8,
    host_class: HostClass,
    oauth_base_url: []u8,
    api_base_url: []u8,
    callback_path: []const u8,
    callback_host: []const u8,

    pub fn deinit(self: *const Endpoints, gpa: Allocator) void {
        gpa.free(self.canonical_host);
        gpa.free(self.oauth_base_url);
        gpa.free(self.api_base_url);
    }
};

pub const LoginMode = enum {
    auto,
    web,
    device,
};

pub const LoginOptions = struct {
    hostname: []const u8 = "github.com",
    scopes: []const u8 = default_oauth_scopes,
    mode: LoginMode = .auto,
    expiring: bool = false,
};

pub const ExportOptions = struct {
    dir: []const u8,
    include_refresh_tokens: bool = false,
};

pub const GitCredential = struct {
    username: []u8,
    token: []u8,
    from_env: bool = false,
    stored_in_keyring: bool = true,
    refreshable: bool = false,
    expires_at: ?i64 = null,
    refresh_token_expires_at: ?i64 = null,

    pub fn deinit(self: *const GitCredential, gpa: Allocator) void {
        gpa.free(self.username);
        std.crypto.secureZero(u8, self.token);
        gpa.free(self.token);
    }
};

pub const AuthError = error{
    InvalidHostname,
    AuthenticationFailed,
    RefreshTokenExpired,
    NetworkFailure,
    NoStorageAccess,
    Locked,
    StorageFailure,
    OutOfMemory,
};

pub const UserJsonResponse = struct {
    body: []u8,
    oauth_scopes: ?[]u8 = null,

    pub fn deinit(self: *const UserJsonResponse, gpa: Allocator) void {
        gpa.free(self.body);
        if (self.oauth_scopes) |scopes| gpa.free(scopes);
    }
};

pub const HttpTransport = struct {
    postFormJson: *const fn (gpa: Allocator, url: []const u8, form_body: []const u8) AuthError![]u8,
    getJsonWithToken: *const fn (gpa: Allocator, url: []const u8, token: []const u8) AuthError![]u8,
    getUserResponseWithToken: ?*const fn (gpa: Allocator, url: []const u8, token: []const u8) AuthError!UserJsonResponse = null,
};

const live_http_transport: HttpTransport = .{
    .postFormJson = livePostFormJson,
    .getJsonWithToken = liveGetJsonWithToken,
    .getUserResponseWithToken = liveGetUserResponseWithToken,
};

var http_transport_override: ?HttpTransport = null;
var browser_open_override: ?*const fn (gpa: Allocator, stderr: *Io.Writer, url: []const u8) AuthError!void = null;
var env_override_fn: ?*const fn (name: []const u8) ?[]const u8 = null;
var poll_sleep_override: ?*const fn (seconds: u32) void = null;

fn activeHttpTransport() HttpTransport {
    return http_transport_override orelse live_http_transport;
}

/// Normalize a GitHub hostname (`github.com`, `gist.github.com`, `example.ghe.com`,
/// `gist.example.ghe.com`, `api.example.ghe.com`, or a URL/authority) to its
/// canonical lowercase hostname used as the key in `hosts.yml` and `gh:<host>`.
pub fn normalizeHostnameAlloc(gpa: Allocator, raw_input: []const u8) AuthError![]u8 {
    var s = std.mem.trim(u8, raw_input, " \t\r\n/");
    for (s) |c| {
        if (c <= 0x20 or c == 0x7f) return error.InvalidHostname;
    }
    if (std.mem.indexOf(u8, s, "://")) |scheme_idx| {
        const scheme = s[0..scheme_idx];
        if (!std.ascii.eqlIgnoreCase(scheme, "https") and !std.ascii.eqlIgnoreCase(scheme, "http")) {
            return error.InvalidHostname;
        }
        s = s[scheme_idx + 3 ..];
    }
    if (std.mem.indexOfAny(u8, s, "/?#")) |path_idx| {
        s = s[0..path_idx];
    }
    if (std.mem.lastIndexOfScalar(u8, s, '@')) |at_idx| {
        s = s[at_idx + 1 ..];
    }
    if (std.mem.indexOfScalar(u8, s, ':')) |colon_idx| {
        const port_str = s[colon_idx + 1 ..];
        if (port_str.len == 0) return error.InvalidHostname;
        for (port_str) |c| {
            if (!std.ascii.isDigit(c)) return error.InvalidHostname;
        }
        const port = std.fmt.parseUnsigned(u16, port_str, 10) catch return error.InvalidHostname;
        if (port == 0) return error.InvalidHostname;
        s = s[0..colon_idx];
    }
    s = std.mem.trim(u8, s, ".");
    if (s.len == 0 or
        std.mem.indexOfAny(u8, s, "/\\:@[]") != null or
        std.mem.indexOf(u8, s, "..") != null)
    {
        return error.InvalidHostname;
    }
    for (s) |c| {
        if (c <= 0x20 or c == 0x7f) return error.InvalidHostname;
    }

    const lowered = try gpa.dupe(u8, s);
    errdefer gpa.free(lowered);
    _ = std.ascii.lowerString(lowered, lowered);

    var stripped: []const u8 = lowered;
    if (std.mem.startsWith(u8, stripped, "gist.") and
        std.mem.indexOfScalar(u8, stripped["gist.".len..], '.') != null)
    {
        stripped = stripped["gist.".len..];
    } else if (std.mem.startsWith(u8, stripped, "api.")) {
        const after_api = stripped["api.".len..];
        if (std.mem.eql(u8, after_api, "github.com") or
            (after_api.len > ".ghe.com".len and std.mem.endsWith(u8, after_api, ".ghe.com")))
        {
            stripped = after_api;
        }
    }

    if (stripped.ptr == lowered.ptr and stripped.len == lowered.len) {
        return lowered;
    }
    const result = try gpa.dupe(u8, stripped);
    gpa.free(lowered);
    return result;
}

pub fn classifyHost(canonical_host: []const u8) HostClass {
    if (std.ascii.eqlIgnoreCase(canonical_host, "github.com")) return .dotcom;
    if (canonical_host.len > ".ghe.com".len and std.ascii.endsWithIgnoreCase(canonical_host, ".ghe.com")) {
        return .tenancy;
    }
    return .enterprise;
}

/// Resolve the canonical host, OAuth base URL, and REST API base URL for a
/// GitHub host (`github.com`, `<tenant>.ghe.com`, or GitHub Enterprise Server).
pub fn resolveEndpoints(gpa: Allocator, raw_host: []const u8) AuthError!Endpoints {
    const canonical = try normalizeHostnameAlloc(gpa, raw_host);
    errdefer gpa.free(canonical);

    const class = classifyHost(canonical);
    const oauth_base = try std.fmt.allocPrint(gpa, "https://{s}", .{canonical});
    errdefer gpa.free(oauth_base);

    const api_base = switch (class) {
        .dotcom => try gpa.dupe(u8, "https://api.github.com"),
        .tenancy => try std.fmt.allocPrint(gpa, "https://api.{s}", .{canonical}),
        .enterprise => try std.fmt.allocPrint(gpa, "https://{s}/api/v3", .{canonical}),
    };

    return .{
        .canonical_host = canonical,
        .host_class = class,
        .oauth_base_url = oauth_base,
        .api_base_url = api_base,
        .callback_path = if (class == .enterprise) "/" else "/callback",
        .callback_host = if (class == .enterprise) "localhost" else "127.0.0.1",
    };
}

/// Return true if `raw_host` is a known GitHub host (`github.com`, `gist.github.com`,
/// `*.ghe.com`, `gist.*.ghe.com`, `github.<domain>`, or a host configured in
/// `<gh_config_dir>/hosts.yml`).
pub fn isGitHubHost(gpa: Allocator, raw_host: []const u8) bool {
    const canonical = normalizeHostnameAlloc(gpa, raw_host) catch return false;
    defer gpa.free(canonical);

    const class = classifyHost(canonical);
    if (class == .dotcom or class == .tenancy) return true;
    if (std.mem.startsWith(u8, canonical, "github.") and
        std.mem.indexOfScalar(u8, canonical["github.".len..], '.') != null)
    {
        return true;
    }

    const config_dir = resolveGhConfigDir(gpa) orelse return false;
    defer gpa.free(config_dir);
    const hosts_path = std.fs.path.join(gpa, &.{ config_dir, hosts_filename }) catch return false;
    defer gpa.free(hosts_path);
    const yaml = readFileIfExists(gpa, hosts_path) orelse return false;
    defer {
        std.crypto.secureZero(u8, yaml);
        gpa.free(yaml);
    }

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const hosts = parseHostsYaml(arena_state.allocator(), yaml) catch return false;
    for (hosts.items) |h| {
        if (std.ascii.eqlIgnoreCase(h.hostname, canonical)) return true;
    }
    return false;
}

const LoadedRefreshable = struct {
    record: RefreshableTokenRecord,
    from_keyring: bool,

    fn deinit(self: *const LoadedRefreshable, gpa: Allocator) void {
        self.record.deinit(gpa);
    }
};

const ResolvedUserCredential = struct {
    token: []u8,
    from_keyring: bool,
    refreshable: bool = false,
    expires_at: ?i64 = null,
    refresh_token_expires_at: ?i64 = null,

    fn deinit(self: *const ResolvedUserCredential, gpa: Allocator) void {
        std.crypto.secureZero(u8, self.token);
        gpa.free(self.token);
    }
};

fn readRefreshableRecordForUser(
    gpa: Allocator,
    store: SecretStore,
    canonical_host: []const u8,
    username: []const u8,
    allow_yaml: bool,
) AuthError!?LoadedRefreshable {
    const refreshable_service = try refreshableKeyringServiceName(gpa, canonical_host);
    defer gpa.free(refreshable_service);

    if (store.get(gpa, refreshable_service, username)) |raw| {
        defer {
            std.crypto.secureZero(u8, raw);
            gpa.free(raw);
        }
        const rec = parseRefreshableJson(gpa, raw) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidRefreshableRecord => error.StorageFailure,
        };
        return .{ .record = rec, .from_keyring = true };
    } else |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Locked => return error.Locked,
        error.EntryNotFound, error.NoStorageAccess, error.StorageFailure => {},
    }

    if (!allow_yaml) return null;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const config_dir = resolveGhConfigDir(a) orelse return null;
    const hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });
    const yaml = readFileIfExists(a, hosts_path) orelse return null;
    defer std.crypto.secureZero(u8, yaml);
    const hosts = parseHostsYaml(a, yaml) catch return null;

    for (hosts.items) |h| {
        if (!std.ascii.eqlIgnoreCase(h.hostname, canonical_host)) continue;
        for (h.users.items) |u| {
            if (!std.ascii.eqlIgnoreCase(u.username, username)) continue;
            if (u.refreshable_oauth_token) |rec| {
                return .{
                    .record = try rec.dupe(gpa),
                    .from_keyring = false,
                };
            }
        }
    }
    return null;
}

/// Remove every stored credential record (both refreshable and non-expiring, in
/// keyring and `hosts.yml`) for `(canonical_host, username)`, leaving
/// `active_user` and other accounts untouched (matching `gh`'s
/// `removeCredentialForUser`). Caller holds `RefreshLock`.
fn removeCredentialForUserLocked(
    gpa: Allocator,
    store: SecretStore,
    canonical_host: []const u8,
    username: []const u8,
) void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    if (refreshableKeyringServiceName(a, canonical_host)) |ref_svc| {
        store.delete(a, ref_svc, username) catch {};
    } else |_| {}
    if (keyringServiceName(a, canonical_host)) |svc| {
        store.delete(a, svc, username) catch {};
    } else |_| {}

    const config_dir = resolveGhConfigDir(a) orelse return;
    const hosts_path = std.fs.path.join(a, &.{ config_dir, hosts_filename }) catch return;
    const yaml = readFileIfExists(a, hosts_path) orelse return;
    defer std.crypto.secureZero(u8, yaml);
    const hosts = parseHostsYaml(a, yaml) catch return;

    var dirty = false;
    for (hosts.items) |*h| {
        if (!std.ascii.eqlIgnoreCase(h.hostname, canonical_host)) continue;
        for (h.users.items) |*u| {
            if (!std.ascii.eqlIgnoreCase(u.username, username)) continue;
            if (u.refreshable_oauth_token != null) {
                u.refreshable_oauth_token = null;
                dirty = true;
            }
            if (u.oauth_token != null) {
                u.oauth_token = null;
                dirty = true;
            }
        }
        if (h.active_user) |active| {
            if (std.ascii.eqlIgnoreCase(active, username) and h.oauth_token != null) {
                h.oauth_token = null;
                dirty = true;
            }
        }
    }
    if (!dirty) return;
    const rendered = formatHostsYaml(a, hosts.items, .plaintext) catch return;
    defer std.crypto.secureZero(u8, rendered);
    writePrivateFile(config_dir, hosts_filename, rendered) catch {};
}

fn persistRefreshedRecordLocked(
    gpa: Allocator,
    store: SecretStore,
    canonical_host: []const u8,
    username: []const u8,
    record: RefreshableTokenRecord,
    to_keyring: bool,
) AuthError!void {
    if (to_keyring) {
        const ref_svc = try refreshableKeyringServiceName(gpa, canonical_host);
        defer gpa.free(ref_svc);
        const json = formatRefreshableJson(gpa, record) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidRefreshableRecord => error.StorageFailure,
        };
        defer {
            std.crypto.secureZero(u8, json);
            gpa.free(json);
        }
        store.set(gpa, ref_svc, username, json) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Locked => error.Locked,
            error.NoStorageAccess => error.NoStorageAccess,
            error.StorageFailure, error.EntryNotFound => error.StorageFailure,
        };
        return;
    }

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const config_dir = resolveGhConfigDir(a) orelse return error.NoStorageAccess;
    const hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });
    var hosts = if (readFileIfExists(a, hosts_path)) |yaml| blk: {
        defer std.crypto.secureZero(u8, yaml);
        break :blk try parseHostsYaml(a, yaml);
    } else std.ArrayListUnmanaged(HostConfig).empty;

    var found_host = false;
    for (hosts.items) |*h| {
        if (!std.ascii.eqlIgnoreCase(h.hostname, canonical_host)) continue;
        found_host = true;
        try h.upsertRefreshableUser(a, username, record);
        if (h.active_user) |active| {
            if (std.ascii.eqlIgnoreCase(active, username)) {
                h.oauth_token = null;
            }
        }
        break;
    }
    if (!found_host) {
        var new_host: HostConfig = .{
            .hostname = try a.dupe(u8, canonical_host),
            .git_protocol = try a.dupe(u8, "https"),
            .active_user = try a.dupe(u8, username),
        };
        try new_host.upsertRefreshableUser(a, username, record);
        try hosts.append(a, new_host);
    }

    const rendered = formatHostsYaml(a, hosts.items, .plaintext) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.StorageFailure,
    };
    defer std.crypto.secureZero(u8, rendered);
    writePrivateFile(config_dir, hosts_filename, rendered) catch return error.StorageFailure;
}

fn exchangeRefreshToken(
    gpa: Allocator,
    canonical_host: []const u8,
    refresh_token: []const u8,
) AuthError!RefreshableTokenRecord {
    const endpoints = try resolveEndpoints(gpa, canonical_host);
    defer endpoints.deinit(gpa);

    const client_id = getEnvVarOwned(gpa, "KEYRING_GH_CLIENT_ID") orelse
        try gpa.dupe(u8, default_oauth_client_id);
    defer gpa.free(client_id);

    const client_secret = getEnvVarOwned(gpa, "KEYRING_GH_CLIENT_SECRET") orelse
        try gpa.dupe(u8, default_oauth_client_secret);
    defer {
        std.crypto.secureZero(u8, client_secret);
        gpa.free(client_secret);
    }

    const token_url = try std.fmt.allocPrint(gpa, "{s}/login/oauth/access_token", .{endpoints.oauth_base_url});
    defer gpa.free(token_url);

    var body = Io.Writer.Allocating.init(gpa);
    defer {
        std.crypto.secureZero(u8, body.written());
        body.deinit();
    }
    try writeFormField(&body.writer, "client_id", client_id, true);
    if (client_secret.len > 0) {
        try writeFormField(&body.writer, "client_secret", client_secret, false);
    }
    try writeFormField(&body.writer, "refresh_token", refresh_token, false);
    try writeFormField(&body.writer, "grant_type", "refresh_token", false);

    // Anchor token lifetime immediately before the exchange so derived expiry is
    // never later than the true server-issued expiry.
    const requested_at = nowUtcSeconds();
    const raw_json = try activeHttpTransport().postFormJson(gpa, token_url, body.written());
    defer {
        std.crypto.secureZero(u8, raw_json);
        gpa.free(raw_json);
    }

    var parsed = std.json.parseFromSlice(
        OAuthTokenResponse,
        gpa,
        raw_json,
        .{ .ignore_unknown_fields = true },
    ) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.AuthenticationFailed,
    };
    defer parsed.deinit();

    if (parsed.value.@"error") |err_code| {
        if (std.mem.eql(u8, err_code, "bad_refresh_token") or
            std.mem.eql(u8, err_code, "invalid_grant"))
        {
            return error.RefreshTokenExpired;
        }
        return error.AuthenticationFailed;
    }

    const at_raw = parsed.value.access_token orelse return error.AuthenticationFailed;
    if (at_raw.len == 0 or hasYamlControlChars(at_raw)) return error.AuthenticationFailed;

    // RFC 6749 §6: if the server omits refresh_token, retain the previous one.
    const rt_raw = if (parsed.value.refresh_token) |rt|
        (if (rt.len > 0) rt else refresh_token)
    else
        refresh_token;
    if (rt_raw.len == 0 or hasYamlControlChars(rt_raw)) return error.AuthenticationFailed;

    const expires_in: ?i64 = if (parsed.value.expires_in) |v| (if (v > 0) v else null) else null;
    const rt_expires_in: ?i64 = if (parsed.value.refresh_token_expires_in) |v| (if (v > 0) v else null) else null;

    const at = try gpa.dupe(u8, at_raw);
    errdefer {
        std.crypto.secureZero(u8, at);
        gpa.free(at);
    }
    const rt = try gpa.dupe(u8, rt_raw);
    return .{
        .access_token = at,
        .refresh_token = rt,
        .expires_in = expires_in,
        .refresh_token_expires_in = rt_expires_in,
        .expires_at = if (expires_in) |v| requested_at +| v else null,
        .refresh_token_expires_at = if (rt_expires_in) |v| requested_at +| v else null,
    };
}

const RefreshResult = struct {
    record: RefreshableTokenRecord,
    from_keyring: bool,
    status: RefreshStatus,

    fn deinit(self: *const RefreshResult, gpa: Allocator) void {
        self.record.deinit(gpa);
    }
};

/// Renew a refreshable credential when its access token is expired or within
/// `refresh_expiry_leeway_seconds`, serializing across `gh` and `keyring`
/// processes with `<GH_STATE_DIR>/refresh.lock`.
fn refreshCredentialForUser(
    gpa: Allocator,
    store: SecretStore,
    canonical_host: []const u8,
    username: []const u8,
    current: RefreshableTokenRecord,
    from_keyring: bool,
    allow_yaml: bool,
) AuthError!RefreshResult {
    if (!current.needsRefresh(nowUtcSeconds())) {
        return .{
            .record = try current.dupe(gpa),
            .from_keyring = from_keyring,
            .status = .unnecessary,
        };
    }

    var lock = acquireRefreshLock(gpa);
    defer lock.release();

    // Re-read under lock: a peer (`gh` or another `keyring` process) may have
    // already refreshed or removed this credential while we waited.
    const fresh = (try readRefreshableRecordForUser(gpa, store, canonical_host, username, allow_yaml)) orelse
        return error.AuthenticationFailed;
    defer fresh.deinit(gpa);

    const now = nowUtcSeconds();
    if (!fresh.record.needsRefresh(now)) {
        return .{
            .record = try fresh.record.dupe(gpa),
            .from_keyring = fresh.from_keyring,
            .status = .unnecessary,
        };
    }

    // If the cross-process lock timed out and > 2 minutes remain on the current
    // access token, return it rather than racing a stuck peer's exchange.
    if (lock.outcome == .timed_out and !fresh.record.expiresWithin(now, lock_timeout_refresh_leeway_seconds)) {
        return .{
            .record = try fresh.record.dupe(gpa),
            .from_keyring = fresh.from_keyring,
            .status = .unnecessary,
        };
    }

    // Preflight plaintext config-directory writability before spending a
    // single-use rotating refresh token against the server.
    if (!fresh.from_keyring) {
        const cfg_dir = resolveGhConfigDir(gpa) orelse return error.NoStorageAccess;
        defer gpa.free(cfg_dir);
        const io = Io.Threaded.global_single_threaded.io();
        Io.Dir.cwd().access(io, cfg_dir, .{ .write = true }) catch return error.StorageFailure;
    }

    const renewed = exchangeRefreshToken(gpa, canonical_host, fresh.record.refresh_token) catch |err| {
        if (err == error.RefreshTokenExpired) {
            // Always re-read storage before deleting — even when `lock.isHeld()`
            // is true, a peer using a different `XDG_STATE_HOME` may share the
            // same OS keyring and have just rotated this single-use token.
            var still_same_token = true;
            if (readRefreshableRecordForUser(gpa, store, canonical_host, username, allow_yaml) catch null) |reread| {
                defer reread.deinit(gpa);
                if (!std.mem.eql(u8, reread.record.refresh_token, fresh.record.refresh_token)) {
                    return .{
                        .record = try reread.record.dupe(gpa),
                        .from_keyring = reread.from_keyring,
                        .status = .done,
                    };
                }
            } else {
                still_same_token = false;
            }
            if (lock.isHeld() and still_same_token) {
                removeCredentialForUserLocked(gpa, store, canonical_host, username);
            }
            return error.RefreshTokenExpired;
        }
        // Transient failure while current access token has not actually expired yet:
        // keep using the valid access token rather than failing offline operations.
        if (err == error.NetworkFailure) {
            if (fresh.record.expires_at) |exp| {
                if (nowUtcSeconds() < exp) {
                    return .{
                        .record = try fresh.record.dupe(gpa),
                        .from_keyring = fresh.from_keyring,
                        .status = .failed,
                    };
                }
            }
        }
        return err;
    };
    errdefer renewed.deinit(gpa);

    try persistRefreshedRecordLocked(gpa, store, canonical_host, username, renewed, fresh.from_keyring);
    return .{
        .record = renewed,
        .from_keyring = fresh.from_keyring,
        .status = .done,
    };
}

fn resolveRefreshableRecord(
    gpa: Allocator,
    store: SecretStore,
    canonical_host: []const u8,
    username: []const u8,
    record: RefreshableTokenRecord,
    from_keyring: bool,
    allow_yaml: bool,
    policy: RefreshPolicy,
) AuthError!ResolvedUserCredential {
    if (policy == .auto and record.needsRefresh(nowUtcSeconds())) {
        const refreshed = try refreshCredentialForUser(
            gpa,
            store,
            canonical_host,
            username,
            record,
            from_keyring,
            allow_yaml,
        );
        defer refreshed.deinit(gpa);
        return .{
            .token = try gpa.dupe(u8, refreshed.record.access_token),
            .from_keyring = refreshed.from_keyring,
            .refreshable = true,
            .expires_at = refreshed.record.expires_at,
            .refresh_token_expires_at = refreshed.record.refresh_token_expires_at,
        };
    }

    return .{
        .token = try gpa.dupe(u8, record.access_token),
        .from_keyring = from_keyring,
        .refreshable = true,
        .expires_at = record.expires_at,
        .refresh_token_expires_at = record.refresh_token_expires_at,
    };
}

/// Resolve a user's token following `gh` v2.103.3+ `TokenForUser` precedence:
/// 1. `gh:<host>` / `<user>` (non-expiring keyring)
/// 2. `gh:_refreshable:<host>` / `<user>` (refreshable keyring JSON)
/// 3. `hosts.yml` `users.<user>.refreshable_oauth_token` (when `allow_yaml`)
/// 4. `hosts.yml` `users.<user>.oauth_token` (when `allow_yaml`)
/// 5. `gh:<host>` / `""` active mirror (when `is_active`)
/// 6. `hosts.yml` host-level `oauth_token` (when `is_active` and `allow_yaml`)
fn resolveUserCredential(
    gpa: Allocator,
    store: SecretStore,
    canonical_host: []const u8,
    service: []const u8,
    refreshable_service: []const u8,
    username: []const u8,
    is_active: bool,
    user_yaml_tok: ?[]const u8,
    user_yaml_refreshable: ?RefreshableTokenRecord,
    host_yaml_tok: ?[]const u8,
    allow_yaml: bool,
    refresh_policy: RefreshPolicy,
) AuthError!?ResolvedUserCredential {
    var saw_locked = false;
    var saw_no_access = false;

    // 1. Non-expiring keyring slot `gh:<host>` / `<username>`.
    if (store.get(gpa, service, username)) |tok| {
        if (tok.len > 0) {
            return .{
                .token = tok,
                .from_keyring = true,
                .refreshable = false,
            };
        }
        gpa.free(tok);
    } else |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Locked => saw_locked = true,
        error.NoStorageAccess => saw_no_access = true,
        error.EntryNotFound, error.StorageFailure => {},
    }

    // 2. Refreshable keyring slot `gh:_refreshable:<host>` / `<username>`.
    if (!saw_locked) {
        if (store.get(gpa, refreshable_service, username)) |raw| {
            defer {
                std.crypto.secureZero(u8, raw);
                gpa.free(raw);
            }
            const rec = parseRefreshableJson(gpa, raw) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.InvalidRefreshableRecord => error.StorageFailure,
            };
            defer rec.deinit(gpa);
            return try resolveRefreshableRecord(
                gpa,
                store,
                canonical_host,
                username,
                rec,
                true,
                allow_yaml,
                refresh_policy,
            );
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Locked => saw_locked = true,
            error.NoStorageAccess => saw_no_access = true,
            error.EntryNotFound, error.StorageFailure => {},
        }
    }

    // 3. Plaintext refreshable record in `hosts.yml`.
    if (allow_yaml and !saw_locked) {
        if (user_yaml_refreshable) |rec| {
            return try resolveRefreshableRecord(
                gpa,
                store,
                canonical_host,
                username,
                rec,
                false,
                allow_yaml,
                refresh_policy,
            );
        }
    }

    // 4. Plaintext per-user `oauth_token` in `hosts.yml`.
    if (allow_yaml and !saw_locked) {
        if (user_yaml_tok) |tok| {
            if (tok.len > 0) {
                return .{
                    .token = try gpa.dupe(u8, tok),
                    .from_keyring = false,
                    .refreshable = false,
                };
            }
        }
    }

    // 5. Active-user mirror slot `gh:<host>` / `""`.
    if (is_active and !saw_locked) {
        if (store.get(gpa, service, "")) |tok| {
            if (tok.len > 0) {
                return .{
                    .token = tok,
                    .from_keyring = true,
                    .refreshable = false,
                };
            }
            gpa.free(tok);
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Locked => saw_locked = true,
            error.NoStorageAccess => saw_no_access = true,
            error.EntryNotFound, error.StorageFailure => {},
        }
    }

    // 6. Plaintext host-level `oauth_token` in `hosts.yml`.
    if (is_active and allow_yaml and !saw_locked) {
        if (host_yaml_tok) |tok| {
            if (tok.len > 0) {
                return .{
                    .token = try gpa.dupe(u8, tok),
                    .from_keyring = false,
                    .refreshable = false,
                };
            }
        }
    }

    if (saw_locked) return error.Locked;
    if (saw_no_access and !allow_yaml) return error.NoStorageAccess;
    return null;
}

/// Look up an existing credential for `raw_host` from environment variables,
/// OS keyring (`gh:<canonical_host>` / `gh:_refreshable:<canonical_host>`), or
/// `<gh_config_dir>/hosts.yml`, automatically refreshing expiring credentials.
///
/// When `requested_username` is provided (and is not `"x-access-token"`), only
/// a credential matching that username is returned; unrelated accounts on the
/// same host are never substituted.
pub fn lookupStoredCredential(
    gpa: Allocator,
    raw_host: []const u8,
    requested_username: ?[]const u8,
) AuthError!?GitCredential {
    return lookupStoredCredentialWithPolicy(gpa, raw_host, requested_username, .auto);
}

pub fn lookupStoredCredentialWithPolicy(
    gpa: Allocator,
    raw_host: []const u8,
    requested_username: ?[]const u8,
    refresh_policy: RefreshPolicy,
) AuthError!?GitCredential {
    if (isStorageDisabled()) return error.NoStorageAccess;

    const canonical = try normalizeHostnameAlloc(gpa, raw_host);
    defer gpa.free(canonical);

    const class = classifyHost(canonical);
    const specific_user = if (requested_username) |u| blk: {
        const trimmed = std.mem.trim(u8, u, " \t\r\n");
        if (trimmed.len == 0 or std.ascii.eqlIgnoreCase(trimmed, token_username)) break :blk null;
        break :blk trimmed;
    } else null;

    // 1. Environment variable overrides (`GH_TOKEN` / `GITHUB_TOKEN` on dotcom,
    //    `GH_ENTERPRISE_TOKEN` / `GH_TOKEN` on `*.ghe.com` and GHES) when no
    //    specific username was requested.
    if (specific_user == null) {
        const env_names: []const []const u8 = switch (class) {
            .dotcom => &.{ "GH_TOKEN", "GITHUB_TOKEN" },
            .tenancy, .enterprise => &.{ "GH_ENTERPRISE_TOKEN", "GH_TOKEN" },
        };
        for (env_names) |env_name| {
            if (getEnvVarOwned(gpa, env_name)) |tok| {
                const trimmed = std.mem.trim(u8, tok, " \t\r\n");
                if (trimmed.len > 0) {
                    const owned_tok = try gpa.dupe(u8, trimmed);
                    gpa.free(tok);
                    errdefer gpa.free(owned_tok);
                    return .{
                        .username = try gpa.dupe(u8, token_username),
                        .token = owned_tok,
                        .from_env = true,
                    };
                }
                gpa.free(tok);
            }
        }
    }

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const service = try keyringServiceName(a, canonical);
    const refreshable_service = try refreshableKeyringServiceName(a, canonical);
    const store = activeSecretStore();

    var maybe_host_cfg: ?HostConfig = null;
    if (resolveGhConfigDir(a)) |config_dir| {
        const hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });
        if (readFileIfExists(a, hosts_path)) |yaml| {
            defer std.crypto.secureZero(u8, yaml);
            const hosts = try parseHostsYaml(a, yaml);
            for (hosts.items) |h| {
                if (std.ascii.eqlIgnoreCase(h.hostname, canonical)) {
                    maybe_host_cfg = h;
                    break;
                }
            }
        }
    }

    if (specific_user) |wanted_user| {
        var canonical_user: []const u8 = wanted_user;
        var user_yaml_tok: ?[]const u8 = null;
        var user_yaml_ref: ?RefreshableTokenRecord = null;
        var host_yaml_tok: ?[]const u8 = null;
        var is_active = false;

        if (maybe_host_cfg) |h| {
            for (h.users.items) |u| {
                if (std.ascii.eqlIgnoreCase(u.username, wanted_user)) {
                    canonical_user = u.username;
                    user_yaml_tok = u.oauth_token;
                    user_yaml_ref = u.refreshable_oauth_token;
                    break;
                }
            }
            if (h.active_user) |active| {
                if (std.ascii.eqlIgnoreCase(active, canonical_user)) {
                    is_active = true;
                    host_yaml_tok = h.oauth_token;
                }
            }
        }

        if (resolveUserCredential(
            gpa,
            store,
            canonical,
            service,
            refreshable_service,
            canonical_user,
            is_active,
            user_yaml_tok,
            user_yaml_ref,
            host_yaml_tok,
            true,
            refresh_policy,
        )) |maybe_res| {
            if (maybe_res) |res| {
                errdefer res.deinit(gpa);
                return .{
                    .username = try gpa.dupe(u8, canonical_user),
                    .token = res.token,
                    .stored_in_keyring = res.from_keyring,
                    .refreshable = res.refreshable,
                    .expires_at = res.expires_at,
                    .refresh_token_expires_at = res.refresh_token_expires_at,
                };
            }
            return null;
        } else |err| return switch (err) {
            error.OutOfMemory,
            error.RefreshTokenExpired,
            error.Locked,
            error.NetworkFailure,
            error.StorageFailure,
            => err,
            else => null,
        };
    }

    if (maybe_host_cfg) |h| {
        if (h.active_user) |active| {
            var user_yaml_tok: ?[]const u8 = null;
            var user_yaml_ref: ?RefreshableTokenRecord = null;
            if (h.findUserIndex(active)) |idx| {
                user_yaml_tok = h.users.items[idx].oauth_token;
                user_yaml_ref = h.users.items[idx].refreshable_oauth_token;
            }
            if (resolveUserCredential(
                gpa,
                store,
                canonical,
                service,
                refreshable_service,
                active,
                true,
                user_yaml_tok,
                user_yaml_ref,
                h.oauth_token,
                true,
                refresh_policy,
            )) |maybe_res| {
                if (maybe_res) |res| {
                    errdefer res.deinit(gpa);
                    return .{
                        .username = try gpa.dupe(u8, active),
                        .token = res.token,
                        .stored_in_keyring = res.from_keyring,
                        .refreshable = res.refreshable,
                        .expires_at = res.expires_at,
                        .refresh_token_expires_at = res.refresh_token_expires_at,
                    };
                }
            } else |err| switch (err) {
                error.OutOfMemory,
                error.RefreshTokenExpired,
                error.Locked,
                error.NetworkFailure,
                error.StorageFailure,
                => return err,
                else => {},
            }
        }
    }

    // Fallback: check the active-user mirror slot `gh:<canonical>` / `""`.
    if (store.get(gpa, service, "")) |tok| {
        if (tok.len > 0) {
            errdefer {
                std.crypto.secureZero(u8, tok);
                gpa.free(tok);
            }
            const fallback_user = if (maybe_host_cfg) |h| (h.active_user orelse token_username) else token_username;
            return .{
                .username = try gpa.dupe(u8, fallback_user),
                .token = tok,
            };
        }
        gpa.free(tok);
    } else |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {},
    }

    return null;
}

/// Look up an existing credential for `raw_host` exclusively from the OS keyring
/// (`gh:<canonical_host>` or `gh:_refreshable:<canonical_host>`) paired with
/// `<gh_config_dir>/hosts.yml` account metadata, automatically refreshing
/// expiring credentials.
///
/// Unlike `lookupStoredCredential`, this function:
/// - Never reads environment variables (`GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`).
/// - Never returns plaintext `oauth_token` or `refreshable_oauth_token` entries from `hosts.yml`.
/// - Never synthesizes `"x-access-token"` as a username; the `""` active-user
///   mirror slot is only used when `hosts.yml` provides a real `active_user`.
pub fn lookupStoredKeyringCredential(
    gpa: Allocator,
    raw_host: []const u8,
    requested_username: ?[]const u8,
) AuthError!?GitCredential {
    return lookupStoredKeyringCredentialWithPolicy(gpa, raw_host, requested_username, .auto);
}

pub fn lookupStoredKeyringCredentialWithPolicy(
    gpa: Allocator,
    raw_host: []const u8,
    requested_username: ?[]const u8,
    refresh_policy: RefreshPolicy,
) AuthError!?GitCredential {
    if (isStorageDisabled()) return error.NoStorageAccess;

    const canonical = try normalizeHostnameAlloc(gpa, raw_host);
    defer gpa.free(canonical);

    const specific_user: ?[]const u8 = if (requested_username) |u| blk: {
        const trimmed = std.mem.trim(u8, u, " \t\r\n");
        if (trimmed.len == 0 or std.ascii.eqlIgnoreCase(trimmed, token_username)) return null;
        break :blk trimmed;
    } else null;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const service = try keyringServiceName(a, canonical);
    const refreshable_service = try refreshableKeyringServiceName(a, canonical);
    const store = activeSecretStore();

    var maybe_host_cfg: ?HostConfig = null;
    if (resolveGhConfigDir(a)) |config_dir| {
        const hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });
        if (readFileIfExists(a, hosts_path)) |yaml| {
            defer std.crypto.secureZero(u8, yaml);
            if (parseHostsYaml(a, yaml)) |hosts| {
                for (hosts.items) |h| {
                    if (std.ascii.eqlIgnoreCase(h.hostname, canonical)) {
                        maybe_host_cfg = h;
                        break;
                    }
                }
            } else |_| {}
        }
    }

    var saw_locked = false;
    var saw_no_access = false;

    if (specific_user) |wanted_user| {
        var canonical_user: []const u8 = wanted_user;
        var is_active = false;

        if (maybe_host_cfg) |h| {
            for (h.users.items) |u| {
                if (std.ascii.eqlIgnoreCase(u.username, wanted_user)) {
                    canonical_user = u.username;
                    break;
                }
            }
            if (h.active_user) |active| {
                if (std.ascii.eqlIgnoreCase(active, canonical_user)) {
                    is_active = true;
                }
            }
        }

        if (resolveUserCredential(
            gpa,
            store,
            canonical,
            service,
            refreshable_service,
            canonical_user,
            is_active,
            null,
            null,
            null,
            false,
            refresh_policy,
        )) |maybe_res| {
            if (maybe_res) |res| {
                errdefer res.deinit(gpa);
                return .{
                    .username = try gpa.dupe(u8, canonical_user),
                    .token = res.token,
                    .from_env = false,
                    .stored_in_keyring = true,
                    .refreshable = res.refreshable,
                    .expires_at = res.expires_at,
                    .refresh_token_expires_at = res.refresh_token_expires_at,
                };
            }
        } else |err| switch (err) {
            error.OutOfMemory,
            error.RefreshTokenExpired,
            error.NetworkFailure,
            error.StorageFailure,
            => return err,
            error.Locked => saw_locked = true,
            error.NoStorageAccess => saw_no_access = true,
            else => {},
        }

        if (!std.mem.eql(u8, canonical_user, wanted_user)) {
            if (resolveUserCredential(
                gpa,
                store,
                canonical,
                service,
                refreshable_service,
                wanted_user,
                false,
                null,
                null,
                null,
                false,
                refresh_policy,
            )) |maybe_res| {
                if (maybe_res) |res| {
                    errdefer res.deinit(gpa);
                    return .{
                        .username = try gpa.dupe(u8, wanted_user),
                        .token = res.token,
                        .from_env = false,
                        .stored_in_keyring = true,
                        .refreshable = res.refreshable,
                        .expires_at = res.expires_at,
                        .refresh_token_expires_at = res.refresh_token_expires_at,
                    };
                }
            } else |err| switch (err) {
                error.OutOfMemory,
                error.RefreshTokenExpired,
                error.NetworkFailure,
                error.StorageFailure,
                => return err,
                error.Locked => saw_locked = true,
                error.NoStorageAccess => saw_no_access = true,
                else => {},
            }
        }
        if (saw_locked) return error.Locked;
        if (saw_no_access) return error.NoStorageAccess;
        return null;
    }

    if (maybe_host_cfg) |h| {
        if (h.active_user) |active| {
            const trimmed_active = std.mem.trim(u8, active, " \t\r\n");
            if (trimmed_active.len > 0 and !std.ascii.eqlIgnoreCase(trimmed_active, token_username)) {
                if (resolveUserCredential(
                    gpa,
                    store,
                    canonical,
                    service,
                    refreshable_service,
                    trimmed_active,
                    true,
                    null,
                    null,
                    null,
                    false,
                    refresh_policy,
                )) |maybe_res| {
                    if (maybe_res) |res| {
                        errdefer res.deinit(gpa);
                        return .{
                            .username = try gpa.dupe(u8, trimmed_active),
                            .token = res.token,
                            .from_env = false,
                            .stored_in_keyring = true,
                            .refreshable = res.refreshable,
                            .expires_at = res.expires_at,
                            .refresh_token_expires_at = res.refresh_token_expires_at,
                        };
                    }
                } else |err| switch (err) {
                    error.OutOfMemory,
                    error.RefreshTokenExpired,
                    error.NetworkFailure,
                    error.StorageFailure,
                    => return err,
                    error.Locked => saw_locked = true,
                    error.NoStorageAccess => saw_no_access = true,
                    else => {},
                }
            }
        }

        for (h.users.items) |u| {
            const trimmed_u = std.mem.trim(u8, u.username, " \t\r\n");
            if (trimmed_u.len == 0 or std.ascii.eqlIgnoreCase(trimmed_u, token_username)) continue;
            if (h.active_user) |active| {
                if (std.ascii.eqlIgnoreCase(trimmed_u, active)) continue;
            }
            if (resolveUserCredential(
                gpa,
                store,
                canonical,
                service,
                refreshable_service,
                trimmed_u,
                false,
                null,
                null,
                null,
                false,
                refresh_policy,
            )) |maybe_res| {
                if (maybe_res) |res| {
                    errdefer res.deinit(gpa);
                    return .{
                        .username = try gpa.dupe(u8, trimmed_u),
                        .token = res.token,
                        .from_env = false,
                        .stored_in_keyring = true,
                        .refreshable = res.refreshable,
                        .expires_at = res.expires_at,
                        .refresh_token_expires_at = res.refresh_token_expires_at,
                    };
                }
            } else |err| switch (err) {
                error.OutOfMemory,
                error.RefreshTokenExpired,
                error.NetworkFailure,
                error.StorageFailure,
                => return err,
                error.Locked => saw_locked = true,
                error.NoStorageAccess => saw_no_access = true,
                else => {},
            }
        }
    }

    if (saw_locked) return error.Locked;
    if (saw_no_access) return error.NoStorageAccess;
    return null;
}

/// Store a refreshable GitHub credential for `(raw_host, username)` into
/// `gh:_refreshable:<host>` (JSON) and update `<gh_config_dir>/hosts.yml`
/// (purging any legacy `gh:<host>` / `oauth_token` slots so they cannot shadow
/// the refreshable record). Falls back to plaintext `refreshable_oauth_token`
/// in `hosts.yml` when the OS keyring is unavailable (failing closed on `Locked`).
pub fn saveRefreshableUserCredential(
    gpa: Allocator,
    raw_host: []const u8,
    username: []const u8,
    record: RefreshableTokenRecord,
) AuthError!bool {
    if (isStorageDisabled()) return error.NoStorageAccess;
    if (username.len == 0 or
        hasYamlControlChars(username) or
        std.mem.indexOfScalar(u8, username, ':') != null or
        !record.isValid())
    {
        return error.StorageFailure;
    }

    var lock = acquireRefreshLock(gpa);
    defer lock.release();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const canonical = try normalizeHostnameAlloc(a, raw_host);
    const service = try keyringServiceName(a, canonical);
    const refreshable_service = try refreshableKeyringServiceName(a, canonical);
    const store = activeSecretStore();

    const json = formatRefreshableJson(a, record) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidRefreshableRecord => error.StorageFailure,
    };
    defer std.crypto.secureZero(u8, json);

    const stored_in_keyring: bool = blk: {
        store.set(a, refreshable_service, username, json) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Locked => return error.Locked,
            error.NoStorageAccess, error.StorageFailure, error.EntryNotFound => break :blk false,
        };
        break :blk true;
    };

    // Purge any legacy non-expiring keyring slots for this user/host so a stale
    // `gh:<host>` entry can never shadow `gh:_refreshable:<host>` in `gh`.
    store.delete(a, service, username) catch {};
    store.delete(a, service, "") catch {};
    if (!stored_in_keyring) {
        // Also delete any stale refreshable keyring entry before falling back
        // to plaintext `hosts.yml` so a surviving keyring record cannot shadow it.
        store.delete(a, refreshable_service, username) catch {};
        if (store.get(a, refreshable_service, username)) |stale| {
            std.crypto.secureZero(u8, stale);
            return error.StorageFailure;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        }
    }
    if (store.get(a, service, username)) |stale| {
        std.crypto.secureZero(u8, stale);
        return error.StorageFailure;
    } else |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {},
    }

    const config_dir = resolveGhConfigDir(a) orelse return error.NoStorageAccess;
    const local_hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });

    var merged_hosts = if (readFileIfExists(a, local_hosts_path)) |existing_yaml| blk: {
        defer std.crypto.secureZero(u8, existing_yaml);
        break :blk try parseHostsYaml(a, existing_yaml);
    } else std.ArrayListUnmanaged(HostConfig).empty;

    var incoming_host = HostConfig{
        .hostname = canonical,
        .git_protocol = "https",
        .active_user = username,
        .oauth_token = null,
    };
    if (stored_in_keyring) {
        try incoming_host.users.append(a, .{ .username = username });
    } else {
        try incoming_host.upsertRefreshableUser(a, username, record);
    }
    const incoming_slice = [_]HostConfig{incoming_host};
    try mergeHosts(a, &merged_hosts, &incoming_slice);

    for (merged_hosts.items) |*h| {
        if (!std.ascii.eqlIgnoreCase(h.hostname, canonical)) continue;
        h.oauth_token = null;
        if (h.findUserIndex(username)) |u_idx| {
            h.users.items[u_idx].oauth_token = null;
            h.users.items[u_idx].refreshable_oauth_token = if (stored_in_keyring)
                null
            else
                try record.dupe(a);
        }
    }

    const rendered = formatHostsYaml(a, merged_hosts.items, .plaintext) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.StorageFailure,
    };
    defer std.crypto.secureZero(u8, rendered);
    writePrivateFile(config_dir, hosts_filename, rendered) catch return error.StorageFailure;
    return stored_in_keyring;
}

/// Store a GitHub token for `(raw_host, username)` into the OS keyring (`gh:<host>`)
/// and update `<gh_config_dir>/hosts.yml` so both `git` and `gh` share the login.
///
/// Purges any pre-existing refreshable record for `(raw_host, username)` so the
/// two credential forms never coexist. When the OS keyring is unavailable, falls
/// back to storing `oauth_token` in `<gh_config_dir>/hosts.yml` (mode `0600`).
pub fn saveUserCredential(
    gpa: Allocator,
    raw_host: []const u8,
    username: []const u8,
    token: []const u8,
) AuthError!bool {
    if (isStorageDisabled()) return error.NoStorageAccess;
    if (username.len == 0 or token.len == 0 or
        hasYamlControlChars(username) or
        std.mem.indexOfScalar(u8, username, ':') != null or
        hasYamlControlChars(token))
    {
        return error.StorageFailure;
    }

    var lock = acquireRefreshLock(gpa);
    defer lock.release();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const canonical = try normalizeHostnameAlloc(a, raw_host);
    const service = try keyringServiceName(a, canonical);
    const refreshable_service = try refreshableKeyringServiceName(a, canonical);
    const store = activeSecretStore();

    const stored_in_keyring: bool = blk: {
        store.set(a, service, username, token) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Locked => return error.Locked,
            error.NoStorageAccess, error.StorageFailure, error.EntryNotFound => break :blk false,
        };
        store.set(a, service, "", token) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Locked => return error.Locked,
            error.NoStorageAccess, error.StorageFailure, error.EntryNotFound => break :blk false,
        };
        break :blk true;
    };

    // Purge any stale refreshable keyring record for this user so both forms
    // cannot coexist. When falling back to plaintext, also purge any surviving
    // non-expiring keyring entry so it cannot shadow `hosts.yml`.
    store.delete(a, refreshable_service, username) catch {};
    if (!stored_in_keyring) {
        store.delete(a, service, username) catch {};
        store.delete(a, service, "") catch {};
        if (store.get(a, service, username)) |stale| {
            std.crypto.secureZero(u8, stale);
            return error.StorageFailure;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        }
    }
    if (store.get(a, refreshable_service, username)) |stale| {
        std.crypto.secureZero(u8, stale);
        return error.StorageFailure;
    } else |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {},
    }

    const config_dir = resolveGhConfigDir(a) orelse return error.NoStorageAccess;
    const local_hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });

    var merged_hosts = if (readFileIfExists(a, local_hosts_path)) |existing_yaml| blk: {
        defer std.crypto.secureZero(u8, existing_yaml);
        break :blk try parseHostsYaml(a, existing_yaml);
    } else std.ArrayListUnmanaged(HostConfig).empty;

    const yaml_token: ?[]const u8 = if (stored_in_keyring) null else token;
    var incoming_host = HostConfig{
        .hostname = canonical,
        .git_protocol = "https",
        .active_user = username,
        .oauth_token = yaml_token,
    };
    try incoming_host.users.append(a, .{
        .username = username,
        .oauth_token = yaml_token,
    });
    const incoming_slice = [_]HostConfig{incoming_host};
    try mergeHosts(a, &merged_hosts, &incoming_slice);

    for (merged_hosts.items) |*h| {
        if (!std.ascii.eqlIgnoreCase(h.hostname, canonical)) continue;
        h.oauth_token = if (yaml_token) |tok| try a.dupe(u8, tok) else null;
        if (h.findUserIndex(username)) |u_idx| {
            h.users.items[u_idx].oauth_token = if (yaml_token) |tok| try a.dupe(u8, tok) else null;
            h.users.items[u_idx].refreshable_oauth_token = null;
        }
    }

    const rendered = formatHostsYaml(a, merged_hosts.items, .plaintext) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.StorageFailure,
    };
    defer std.crypto.secureZero(u8, rendered);
    writePrivateFile(config_dir, hosts_filename, rendered) catch return error.StorageFailure;
    return stored_in_keyring;
}

/// Persist a Git credential supplied via `git credential approve` (`keyring git credential store`)
/// into the OS keyring (`gh:<host>`) and `<gh_config_dir>/hosts.yml`.
///
/// Ignores empty credentials, synthetic `"x-access-token"` usernames, and
/// accounts already managed by a refreshable credential (`gh:_refreshable:<host>`
/// or `hosts.yml` `refreshable_oauth_token`) so Git's `credential approve`
/// (including stale callbacks after a concurrent rotation) can never replace a
/// refreshable credential with a static short-lived access token.
pub fn storeGitCredential(
    gpa: Allocator,
    raw_host: []const u8,
    raw_username: ?[]const u8,
    raw_password: ?[]const u8,
) AuthError!void {
    const user_in = raw_username orelse return;
    const pass_in = raw_password orelse return;
    const username = std.mem.trim(u8, user_in, " \t\r\n");
    const token = std.mem.trim(u8, pass_in, " \t\r\n");
    if (username.len == 0 or token.len == 0) return;
    if (std.ascii.eqlIgnoreCase(username, token_username)) return;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const canonical = try normalizeHostnameAlloc(a, raw_host);
    const service = try keyringServiceName(a, canonical);
    const refreshable_service = try refreshableKeyringServiceName(a, canonical);
    const store = activeSecretStore();

    {
        var lock = acquireRefreshLock(gpa);
        defer lock.release();
        if (isCredentialAlreadyStoredOrRefreshable(a, store, canonical, service, refreshable_service, username, token)) {
            return;
        }
    }

    _ = try saveUserCredential(gpa, canonical, username, token);
}

fn isCredentialAlreadyStoredOrRefreshable(
    a: Allocator,
    store: SecretStore,
    canonical_host: []const u8,
    service: []const u8,
    refreshable_service: []const u8,
    username: []const u8,
    token: []const u8,
) bool {
    // Never overwrite a managed refreshable keyring record from Git's `store` callback.
    if (store.get(a, refreshable_service, username)) |raw| {
        defer std.crypto.secureZero(u8, raw);
        if (parseRefreshableJson(a, raw)) |rec| {
            std.crypto.secureZero(u8, @constCast(rec.access_token));
            std.crypto.secureZero(u8, @constCast(rec.refresh_token));
            return true;
        } else |_| {}
    } else |_| {}

    const config_dir = resolveGhConfigDir(a) orelse return false;
    const local_hosts_path = std.fs.path.join(a, &.{ config_dir, hosts_filename }) catch return false;
    const existing_yaml = readFileIfExists(a, local_hosts_path) orelse return false;
    defer std.crypto.secureZero(u8, existing_yaml);
    const hosts = parseHostsYaml(a, existing_yaml) catch return false;
    defer zeroHostsSecrets(hosts.items);

    for (hosts.items) |h| {
        if (!std.ascii.eqlIgnoreCase(h.hostname, canonical_host)) continue;
        const user_idx = h.findUserIndex(username) orelse return false;
        const active = h.active_user orelse return false;
        const is_active = std.mem.eql(u8, active, username);

        // Never overwrite a managed plaintext refreshable record from Git's `store` callback.
        if (h.users.items[user_idx].refreshable_oauth_token != null) {
            return true;
        }

        if (store.get(a, service, username)) |stored_user_tok| {
            defer std.crypto.secureZero(u8, stored_user_tok);
            if (!std.mem.eql(u8, stored_user_tok, token)) return false;
            if (is_active) {
                const mirror_tok = store.get(a, service, "") catch return false;
                defer std.crypto.secureZero(u8, mirror_tok);
                if (!std.mem.eql(u8, mirror_tok, token)) return false;
            }
            return true;
        } else |err| switch (err) {
            error.NoStorageAccess, error.StorageFailure, error.EntryNotFound => {
                const yaml_user_tok = h.users.items[user_idx].oauth_token orelse return false;
                if (!std.mem.eql(u8, yaml_user_tok, token)) return false;
                if (is_active) {
                    const yaml_host_tok = h.oauth_token orelse yaml_user_tok;
                    if (!std.mem.eql(u8, yaml_host_tok, token)) return false;
                }
                return true;
            },
            else => return false,
        }
    }
    return false;
}

/// Remove a stored GitHub token for `raw_host` on `git credential erase`.
/// When `rejected_password` is provided and the target account holds a managed
/// refreshable credential whose current `access_token` differs (meaning a
/// concurrent refresh already rotated past the rejected token), leaves the
/// newer refreshable credential intact.
pub fn eraseGitCredential(
    gpa: Allocator,
    raw_host: []const u8,
    requested_username: ?[]const u8,
    rejected_password: ?[]const u8,
) AuthError!bool {
    return eraseStoredCredentialInternal(gpa, raw_host, requested_username, rejected_password);
}

/// Remove a stored GitHub token (both legacy and refreshable) for `raw_host`.
/// When `requested_username` is provided, only that user's token is erased;
/// otherwise the active user's token is erased.
pub fn eraseStoredCredential(
    gpa: Allocator,
    raw_host: []const u8,
    requested_username: ?[]const u8,
) AuthError!bool {
    return eraseStoredCredentialInternal(gpa, raw_host, requested_username, null);
}

fn eraseStoredCredentialInternal(
    gpa: Allocator,
    raw_host: []const u8,
    requested_username: ?[]const u8,
    expected_refreshable_access_token: ?[]const u8,
) AuthError!bool {
    if (isStorageDisabled()) return error.NoStorageAccess;

    var lock = acquireRefreshLock(gpa);
    defer lock.release();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const canonical = try normalizeHostnameAlloc(a, raw_host);
    const service = try keyringServiceName(a, canonical);
    const refreshable_service = try refreshableKeyringServiceName(a, canonical);
    const store = activeSecretStore();

    const specific_user = if (requested_username) |u| blk: {
        const trimmed = std.mem.trim(u8, u, " \t\r\n");
        if (trimmed.len == 0 or std.ascii.eqlIgnoreCase(trimmed, token_username)) break :blk null;
        break :blk trimmed;
    } else null;

    var removed = false;
    var active_user_for_host: ?[]const u8 = null;

    if (resolveGhConfigDir(a)) |config_dir| {
        const local_hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });
        if (readFileIfExists(a, local_hosts_path)) |existing_yaml| {
            defer std.crypto.secureZero(u8, existing_yaml);
            const hosts = try parseHostsYaml(a, existing_yaml);
            defer zeroHostsSecrets(hosts.items);
            for (hosts.items) |h| {
                if (std.ascii.eqlIgnoreCase(h.hostname, canonical)) {
                    active_user_for_host = h.active_user;
                    break;
                }
            }
        }
    }

    // Compare-and-erase guard for refreshable credentials when Git passes the
    // rejected password: if a concurrent refresh already rotated to a newer
    // access token, do not wipe the fresh refreshable record.
    const target_user = specific_user orelse active_user_for_host;
    if (expected_refreshable_access_token) |rejected_raw| {
        const rejected = std.mem.trim(u8, rejected_raw, " \t\r\n");
        if (rejected.len > 0) {
            if (target_user) |tu| {
                if (readRefreshableRecordForUser(a, store, canonical, tu, true) catch null) |loaded| {
                    defer loaded.deinit(a);
                    if (!std.mem.eql(u8, loaded.record.access_token, rejected)) {
                        return false;
                    }
                }
            }
        }
    }

    if (resolveGhConfigDir(a)) |config_dir| {
        const local_hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });
        if (readFileIfExists(a, local_hosts_path)) |existing_yaml| {
            defer std.crypto.secureZero(u8, existing_yaml);
            const hosts = try parseHostsYaml(a, existing_yaml);
            defer zeroHostsSecrets(hosts.items);
            var yaml_dirty = false;
            for (hosts.items) |*h| {
                if (!std.ascii.eqlIgnoreCase(h.hostname, canonical)) continue;
                const target_u = specific_user orelse h.active_user;
                if (target_u) |tu| {
                    for (h.users.items) |*u| {
                        if (!std.ascii.eqlIgnoreCase(u.username, tu)) continue;
                        if (u.oauth_token != null) {
                            u.oauth_token = null;
                            yaml_dirty = true;
                        }
                        if (u.refreshable_oauth_token != null) {
                            u.refreshable_oauth_token = null;
                            yaml_dirty = true;
                        }
                    }
                    if (h.active_user != null and std.ascii.eqlIgnoreCase(h.active_user.?, tu) and h.oauth_token != null) {
                        h.oauth_token = null;
                        yaml_dirty = true;
                    }
                }
            }
            if (yaml_dirty) {
                const rendered = formatHostsYaml(a, hosts.items, .plaintext) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.StorageFailure,
                };
                defer std.crypto.secureZero(u8, rendered);
                writePrivateFile(config_dir, hosts_filename, rendered) catch {};
                removed = true;
            }
        }
    }

    if (specific_user) |tu| {
        if (store.delete(a, service, tu)) |_| {
            removed = true;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        }
        if (store.delete(a, refreshable_service, tu)) |_| {
            removed = true;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        }
        if (active_user_for_host == null or std.ascii.eqlIgnoreCase(active_user_for_host.?, tu)) {
            store.delete(a, service, "") catch {};
        }
    } else {
        if (active_user_for_host) |active| {
            if (store.delete(a, service, active)) |_| {
                removed = true;
            } else |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            }
            if (store.delete(a, refreshable_service, active)) |_| {
                removed = true;
            } else |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            }
        }
        if (store.delete(a, service, "")) |_| {
            removed = true;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        }
    }

    return removed;
}

/// Return a stored Git credential for `raw_host` or, if none is stored and
/// `allow_interactive` is true (and the environment is not non-interactive),
/// run the native GitHub OAuth flow and persist the new token.
pub fn getOrLoginGitCredential(
    gpa: Allocator,
    raw_host: []const u8,
    requested_username: ?[]const u8,
    allow_interactive: bool,
    stderr: *Io.Writer,
) AuthError!?GitCredential {
    if (try lookupStoredCredential(gpa, raw_host, requested_username)) |cred| {
        return cred;
    }
    if (!allow_interactive or isNonInteractiveForGh(gpa)) {
        return null;
    }
    const cred = try loginOAuth(gpa, .{ .hostname = raw_host }, stderr);
    errdefer cred.deinit(gpa);

    try verifyRequestedUsername(requested_username, cred.username);
    return cred;
}

/// Return true if an `X-OAuth-Scopes` header value satisfies GHCR package access.
/// Fine-grained PATs (`github_pat_`) and GitHub App tokens omit `X-OAuth-Scopes`
/// (`null`) and are accepted as-is; classic OAuth (`gho_`) and PAT (`ghp_`)
/// tokens include `X-OAuth-Scopes` and must grant `read:packages` (or `write:packages`).
pub fn hasPackageReadScope(oauth_scopes_header: ?[]const u8) bool {
    const raw = oauth_scopes_header orelse return true;
    var it = std.mem.tokenizeAny(u8, raw, ", \t\r\n");
    while (it.next()) |part| {
        if (std.ascii.eqlIgnoreCase(part, "read:packages") or
            std.ascii.eqlIgnoreCase(part, "write:packages"))
        {
            return true;
        }
    }
    return false;
}

pub const ScopeCheckResult = enum {
    ok,
    missing_packages_scope,
    unauthorized,
    skipped,
};

pub fn checkTokenPackageScopes(
    gpa: Allocator,
    canonical_host: []const u8,
    token: []const u8,
    allow_interactive: bool,
) AuthError!ScopeCheckResult {
    // GitHub App / Actions installation tokens (`ghs_`, where `GET /user`
    // returns 403) and fine-grained PATs (`github_pat_`, which never emit
    // `X-OAuth-Scopes`) cannot be scope-probed via `/user`; non-interactive
    // lookups (`credential get`) also skip network probes for latency and
    // offline resilience.
    if (std.mem.startsWith(u8, token, "ghs_") or
        std.mem.startsWith(u8, token, "github_pat_"))
    {
        return .ok;
    }
    if (!allow_interactive) return .skipped;

    const get_user_fn = activeHttpTransport().getUserResponseWithToken orelse return .skipped;

    const endpoints = try resolveEndpoints(gpa, canonical_host);
    defer endpoints.deinit(gpa);

    const trimmed_base = std.mem.trimEnd(u8, endpoints.api_base_url, "/");
    const user_url = try std.fmt.allocPrint(gpa, "{s}/user", .{trimmed_base});
    defer gpa.free(user_url);

    const resp = get_user_fn(gpa, user_url, token) catch |err| return switch (err) {
        error.AuthenticationFailed => .unauthorized,
        error.NetworkFailure => .skipped,
        else => err,
    };
    defer resp.deinit(gpa);

    if (hasPackageReadScope(resp.oauth_scopes)) return .ok;
    return .missing_packages_scope;
}

/// Resolve or interactively acquire a GitHub credential suitable for container
/// registry authentication (`ghcr.io`, `containers.<tenant>.ghe.com`, `docker.<host>`):
/// - When `force_login` is true and interactive login is allowed, triggers a
///   fresh `loginOAuth` requesting `registry_oauth_scopes` (`read:packages write:packages`).
/// - When `force_login` is false and a stored token exists, accepts `ghs_` and
///   `github_pat_` tokens immediately, skips network scope probes in non-interactive
///   mode (`!allow_interactive`) or on transient `NetworkFailure`, and during
///   interactive login checks `X-OAuth-Scopes` from `<api_base_url>/user`,
///   reauthorizing with `registry_oauth_scopes` when `read:packages` is missing.
pub fn getOrLoginRegistryCredential(
    gpa: Allocator,
    raw_host: []const u8,
    requested_username: ?[]const u8,
    allow_interactive: bool,
    force_login: bool,
    stderr: *Io.Writer,
) AuthError!?GitCredential {
    const canonical = try normalizeHostnameAlloc(gpa, raw_host);
    defer gpa.free(canonical);

    const can_interact = allow_interactive and !isNonInteractiveForGh(gpa);

    if (force_login) {
        if (!can_interact) {
            stderr.print(
                "keyring: gh: cannot force interactive login for {s} in non-interactive mode\n",
                .{canonical},
            ) catch {};
            stderr.flush() catch {};
            return error.NoStorageAccess;
        }
        const cred = try loginOAuth(gpa, .{
            .hostname = canonical,
            .scopes = registry_oauth_scopes,
        }, stderr);
        errdefer cred.deinit(gpa);
        try verifyRequestedUsername(requested_username, cred.username);
        return cred;
    }

    const maybe_stored: ?GitCredential = lookupStoredCredential(gpa, canonical, requested_username) catch |err| switch (err) {
        error.RefreshTokenExpired => blk: {
            if (!can_interact) return error.RefreshTokenExpired;
            stderr.print(
                "[keyring gh] Stored refresh token for {s} has expired; re-authenticating...\n",
                .{canonical},
            ) catch {};
            stderr.flush() catch {};
            break :blk null;
        },
        else => return err,
    };

    if (maybe_stored) |cred| {
        const scope_status = checkTokenPackageScopes(gpa, canonical, cred.token, can_interact) catch |err| {
            cred.deinit(gpa);
            return err;
        };
        switch (scope_status) {
            .ok, .skipped => return cred,
            .missing_packages_scope => {
                cred.deinit(gpa);
                if (can_interact) {
                    stderr.print(
                        "[keyring gh] Stored token for {s} lacks 'read:packages' scope; re-authenticating...\n",
                        .{canonical},
                    ) catch {};
                    stderr.flush() catch {};
                    const refreshed = try loginOAuth(gpa, .{
                        .hostname = canonical,
                        .scopes = registry_oauth_scopes,
                    }, stderr);
                    errdefer refreshed.deinit(gpa);
                    try verifyRequestedUsername(requested_username, refreshed.username);
                    return refreshed;
                }

                const server_hint = try registryServerHintAlloc(gpa, canonical);
                defer gpa.free(server_hint);
                stderr.print(
                    "keyring: gh: stored token for {s} is missing 'read:packages' scope; run 'keyring wslc login -f {s}' or 'gh auth refresh -h {s} -s write:packages,read:packages'\n",
                    .{ canonical, server_hint, canonical },
                ) catch {};
                stderr.flush() catch {};
                return error.AuthenticationFailed;
            },
            .unauthorized => {
                cred.deinit(gpa);
                if (!can_interact) return error.AuthenticationFailed;
                stderr.print(
                    "[keyring gh] Stored token for {s} was rejected; re-authenticating...\n",
                    .{canonical},
                ) catch {};
                stderr.flush() catch {};
                const refreshed = try loginOAuth(gpa, .{
                    .hostname = canonical,
                    .scopes = registry_oauth_scopes,
                }, stderr);
                errdefer refreshed.deinit(gpa);
                try verifyRequestedUsername(requested_username, refreshed.username);
                return refreshed;
            },
        }
    }

    if (!can_interact) {
        return null;
    }

    const cred = try loginOAuth(gpa, .{
        .hostname = canonical,
        .scopes = registry_oauth_scopes,
    }, stderr);
    errdefer cred.deinit(gpa);
    try verifyRequestedUsername(requested_username, cred.username);
    return cred;
}

fn verifyRequestedUsername(requested_username: ?[]const u8, actual_username: []const u8) AuthError!void {
    if (requested_username) |wanted| {
        const trimmed = std.mem.trim(u8, wanted, " \t\r\n");
        if (trimmed.len > 0 and
            !std.ascii.eqlIgnoreCase(trimmed, token_username) and
            !std.ascii.eqlIgnoreCase(trimmed, actual_username))
        {
            return error.AuthenticationFailed;
        }
    }
}

fn registryServerHintAlloc(gpa: Allocator, canonical_host: []const u8) AuthError![]u8 {
    return switch (classifyHost(canonical_host)) {
        .dotcom => gpa.dupe(u8, "ghcr.io"),
        .tenancy => std.fmt.allocPrint(gpa, "containers.{s}", .{canonical_host}),
        .enterprise => std.fmt.allocPrint(gpa, "docker.{s}", .{canonical_host}),
    };
}

fn isNonInteractiveForGh(gpa: Allocator) bool {
    if (env_override_fn == null) return ado.isNonInteractive();
    if (getEnvVarOwned(gpa, "ADO_KEYRING_NONINTERACTIVE")) |value| {
        defer gpa.free(value);
        if (std.ascii.eqlIgnoreCase(value, "true") or std.mem.eql(u8, value, "1")) return true;
    }
    if (getEnvVarOwned(gpa, "KEYRING_NONINTERACTIVE")) |value| {
        defer gpa.free(value);
        if (std.ascii.eqlIgnoreCase(value, "true") or std.mem.eql(u8, value, "1")) return true;
    }
    if (getEnvVarOwned(gpa, "GIT_TERMINAL_PROMPT")) |value| {
        defer gpa.free(value);
        if (std.ascii.eqlIgnoreCase(value, "false") or std.mem.eql(u8, value, "0")) return true;
    }
    if (getEnvVarOwned(gpa, "GCM_INTERACTIVE")) |value| {
        defer gpa.free(value);
        if (std.ascii.eqlIgnoreCase(value, "never") or
            std.ascii.eqlIgnoreCase(value, "false") or
            std.ascii.eqlIgnoreCase(value, "0"))
        {
            return true;
        }
    }
    return false;
}

/// Parse CLI arguments for `keyring gh login [-h|--hostname <host>] [-s|--scopes <scopes>] [-w|--web|--device] [--expiring]`.
pub fn parseLoginArgs(args: []const []const u8) ?LoginOptions {
    var opts: LoginOptions = .{};
    var saw_web = false;
    var saw_device = false;

    var i: usize = 0;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--hostname") or std.mem.eql(u8, arg, "-h")) {
            if (i + 1 >= args.len or args[i + 1].len == 0) return null;
            opts.hostname = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--scopes") or std.mem.eql(u8, arg, "-s")) {
            if (i + 1 >= args.len or args[i + 1].len == 0) return null;
            opts.scopes = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--web") or std.mem.eql(u8, arg, "-w")) {
            saw_web = true;
            opts.mode = .web;
            i += 1;
        } else if (std.mem.eql(u8, arg, "--device")) {
            saw_device = true;
            opts.mode = .device;
            i += 1;
        } else if (std.mem.eql(u8, arg, "--expiring")) {
            opts.expiring = true;
            i += 1;
        } else {
            return null;
        }
    }
    if (saw_web and saw_device) return null;
    return opts;
}

/// Run `keyring gh login`.
pub fn runLogin(
    gpa: Allocator,
    opts: LoginOptions,
    stdout: *Io.Writer,
    stderr: *Io.Writer,
) !u8 {
    const cred = loginOAuth(gpa, opts, stderr) catch |err| {
        try stderr.print("keyring: gh login: {s}\n", .{@errorName(err)});
        try stderr.flush();
        return switch (err) {
            error.InvalidHostname => 2,
            error.NoStorageAccess, error.Locked => 4,
            else => 1,
        };
    };
    defer cred.deinit(gpa);

    const canonical = normalizeHostnameAlloc(gpa, opts.hostname) catch {
        return 2;
    };
    defer gpa.free(canonical);

    const storage_desc = if (cred.stored_in_keyring) "stored in keyring and hosts.yml" else "stored in hosts.yml";
    if (cred.refreshable) {
        if (cred.expires_at) |exp| {
            var iso_buf: [32]u8 = undefined;
            try stdout.print(
                "Logged in to {s} as {s} (refreshable, expires {s}; {s})\n",
                .{ canonical, cred.username, formatRfc3339Utc(exp, &iso_buf), storage_desc },
            );
        } else {
            try stdout.print(
                "Logged in to {s} as {s} (refreshable; {s})\n",
                .{ canonical, cred.username, storage_desc },
            );
        }
    } else {
        try stdout.print("Logged in to {s} as {s} ({s})\n", .{ canonical, cred.username, storage_desc });
    }
    try stdout.flush();
    return 0;
}

/// Authenticate to a GitHub host (`github.com`, `<tenant>.ghe.com`, or GHES)
/// via loopback browser OAuth (or device-code flow), resolve the authenticated
/// user via `<api_base_url>/user`, and persist the credential into `gh:<host>`
/// (or `gh:_refreshable:<host>` when the host returns a refresh token) and
/// `<gh_config_dir>/hosts.yml`.
pub fn loginOAuth(
    gpa: Allocator,
    opts: LoginOptions,
    stderr: *Io.Writer,
) AuthError!GitCredential {
    const endpoints = try resolveEndpoints(gpa, opts.hostname);
    defer endpoints.deinit(gpa);

    if (isStorageDisabled()) return error.NoStorageAccess;

    const client_id = getEnvVarOwned(gpa, "KEYRING_GH_CLIENT_ID") orelse
        try gpa.dupe(u8, default_oauth_client_id);
    defer gpa.free(client_id);

    const client_secret = getEnvVarOwned(gpa, "KEYRING_GH_CLIENT_SECRET") orelse
        try gpa.dupe(u8, default_oauth_client_secret);
    defer {
        std.crypto.secureZero(u8, client_secret);
        gpa.free(client_secret);
    }

    const normalized_scopes = try normalizeScopesAlloc(gpa, opts.scopes, opts.expiring);
    defer gpa.free(normalized_scopes);

    // Anchor expiring token lifetimes before starting the OAuth flow so derived
    // expiry is never later than the server's issuance time.
    const requested_at = nowUtcSeconds();
    const can_open_browser = canOpenBrowserForOAuth(gpa);
    var oauth_res = switch (opts.mode) {
        .device => try deviceCodeOAuthFlow(gpa, endpoints, client_id, normalized_scopes, can_open_browser, stderr),
        .web => try webAppOAuthFlow(gpa, endpoints, client_id, client_secret, normalized_scopes, false, stderr),
        .auto => if (can_open_browser)
            try webAppOAuthFlow(gpa, endpoints, client_id, client_secret, normalized_scopes, true, stderr)
        else
            try deviceCodeOAuthFlow(gpa, endpoints, client_id, normalized_scopes, false, stderr),
    };
    defer oauth_res.deinit(gpa);

    const username = try fetchAuthenticatedUser(gpa, endpoints.api_base_url, oauth_res.access_token);
    errdefer gpa.free(username);

    const owned_token = try gpa.dupe(u8, oauth_res.access_token);
    errdefer {
        std.crypto.secureZero(u8, owned_token);
        gpa.free(owned_token);
    }

    if (oauth_res.refresh_token) |rt| {
        if (rt.len > 0) {
            const expires_in = oauth_res.expires_in;
            const rt_expires_in = oauth_res.refresh_token_expires_in;
            const expires_at: ?i64 = if (expires_in) |v| (if (v > 0) requested_at +| v else null) else null;
            const rt_expires_at: ?i64 = if (rt_expires_in) |v| (if (v > 0) requested_at +| v else null) else null;

            const record: RefreshableTokenRecord = .{
                .access_token = oauth_res.access_token,
                .refresh_token = rt,
                .expires_in = if (expires_in) |v| (if (v > 0) v else null) else null,
                .refresh_token_expires_in = if (rt_expires_in) |v| (if (v > 0) v else null) else null,
                .expires_at = expires_at,
                .refresh_token_expires_at = rt_expires_at,
            };
            const stored_in_keyring = try saveRefreshableUserCredential(gpa, endpoints.canonical_host, username, record);
            return .{
                .username = username,
                .token = owned_token,
                .stored_in_keyring = stored_in_keyring,
                .refreshable = true,
                .expires_at = expires_at,
                .refresh_token_expires_at = rt_expires_at,
            };
        }
    }

    if (opts.expiring) {
        stderr.print(
            "keyring: gh login: warning: {s} did not issue an expiring refreshable token\n",
            .{endpoints.canonical_host},
        ) catch {};
        stderr.flush() catch {};
    }

    const stored_in_keyring = try saveUserCredential(gpa, endpoints.canonical_host, username, owned_token);

    return .{
        .username = username,
        .token = owned_token,
        .stored_in_keyring = stored_in_keyring,
    };
}

fn normalizeScopesAlloc(gpa: Allocator, raw_scopes: []const u8, include_offline_access: bool) AuthError![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(gpa);

    var it = std.mem.tokenizeAny(u8, raw_scopes, " ,\t\r\n");
    var first = true;
    var has_offline = false;
    while (it.next()) |part| {
        if (std.mem.eql(u8, part, "offline_access")) has_offline = true;
        if (!first) try out.append(gpa, ' ');
        first = false;
        try out.appendSlice(gpa, part);
    }
    if (out.items.len == 0) {
        try out.appendSlice(gpa, default_oauth_scopes);
    }
    if (include_offline_access and !has_offline) {
        try out.appendSlice(gpa, " offline_access");
    }
    return out.toOwnedSlice(gpa);
}

const OAuthTokenResponse = struct {
    access_token: ?[]const u8 = null,
    refresh_token: ?[]const u8 = null,
    expires_in: ?i64 = null,
    refresh_token_expires_in: ?i64 = null,
    @"error": ?[]const u8 = null,
    error_description: ?[]const u8 = null,
    interval: ?u32 = null,
};

const OAuthTokenResult = struct {
    access_token: []u8,
    refresh_token: ?[]u8 = null,
    expires_in: ?i64 = null,
    refresh_token_expires_in: ?i64 = null,

    fn deinit(self: *OAuthTokenResult, gpa: Allocator) void {
        std.crypto.secureZero(u8, self.access_token);
        gpa.free(self.access_token);
        if (self.refresh_token) |rt| {
            std.crypto.secureZero(u8, rt);
            gpa.free(rt);
        }
    }
};

fn oauthTokenResultFromResponse(gpa: Allocator, resp: OAuthTokenResponse) AuthError!OAuthTokenResult {
    const access_token = resp.access_token orelse return error.AuthenticationFailed;
    if (access_token.len == 0 or hasYamlControlChars(access_token)) return error.AuthenticationFailed;

    const at = try gpa.dupe(u8, access_token);
    errdefer {
        std.crypto.secureZero(u8, at);
        gpa.free(at);
    }

    const rt: ?[]u8 = if (resp.refresh_token) |raw_rt| blk: {
        if (raw_rt.len == 0) break :blk null;
        if (hasYamlControlChars(raw_rt)) return error.AuthenticationFailed;
        break :blk try gpa.dupe(u8, raw_rt);
    } else null;

    return .{
        .access_token = at,
        .refresh_token = rt,
        .expires_in = if (resp.expires_in) |v| (if (v > 0) v else null) else null,
        .refresh_token_expires_in = if (resp.refresh_token_expires_in) |v| (if (v > 0) v else null) else null,
    };
}

const DeviceCodeResponse = struct {
    device_code: ?[]const u8 = null,
    user_code: ?[]const u8 = null,
    verification_uri: ?[]const u8 = null,
    expires_in: u32 = 900,
    interval: u32 = 5,
};

const ViewerResponse = struct {
    login: ?[]const u8 = null,
};

const oauth_success_html =
    \\<!doctype html><html><head><meta charset="utf-8"><title>keyring - GitHub Authenticated</title></head>
    \\<body style="font-family:system-ui,sans-serif;padding:2rem">
    \\<h2>GitHub authentication complete</h2>
    \\<p>You can close this browser tab and return to your terminal.</p>
    \\</body></html>
;

fn webAppOAuthFlow(
    gpa: Allocator,
    endpoints: Endpoints,
    client_id: []const u8,
    client_secret: []const u8,
    scopes: []const u8,
    fallback_to_device: bool,
    stderr: *Io.Writer,
) AuthError!OAuthTokenResult {
    const io = Io.Threaded.global_single_threaded.io();
    var address: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(0) };
    var server = Io.net.IpAddress.listen(&address, io, .{ .reuse_address = true }) catch {
        if (fallback_to_device) {
            return deviceCodeOAuthFlow(gpa, endpoints, client_id, scopes, true, stderr);
        }
        return error.NoStorageAccess;
    };
    defer server.deinit(io);

    const bound_port = server.socket.address.getPort();
    const redirect_uri = try std.fmt.allocPrint(
        gpa,
        "http://{s}:{d}{s}",
        .{ endpoints.callback_host, bound_port, endpoints.callback_path },
    );
    defer gpa.free(redirect_uri);

    const state = try randomHexToken(gpa, 16);
    defer gpa.free(state);

    const auth_url = try buildGitHubAuthorizeUrl(
        gpa,
        endpoints.oauth_base_url,
        client_id,
        redirect_uri,
        scopes,
        state,
    );
    defer gpa.free(auth_url);

    var sink = Io.Writer.Allocating.init(gpa);
    defer sink.deinit();
    const browser_stderr = if (fallback_to_device) &sink.writer else stderr;

    openBrowserForOAuth(gpa, browser_stderr, auth_url) catch |err| {
        if (fallback_to_device) {
            return deviceCodeOAuthFlow(gpa, endpoints, client_id, scopes, false, stderr);
        }
        return err;
    };

    stderr.print("[keyring gh] Opening browser for {s} authentication...\n", .{endpoints.canonical_host}) catch {};
    stderr.print("[keyring gh] If the browser does not open, visit:\n{s}\n", .{auth_url}) catch {};
    stderr.flush() catch {};

    var stream = server.accept(io) catch return error.AuthenticationFailed;
    defer stream.socket.close(io);

    var read_buffer: [8192]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    const request_line = reader.interface.takeDelimiterExclusive('\n') catch return error.AuthenticationFailed;
    const path = parseHttpGetPath(request_line) orelse return error.AuthenticationFailed;
    const code = try parseGitHubOAuthCallback(gpa, path, state);
    defer gpa.free(code);

    sendOAuthHtml(io, stream, oauth_success_html);

    const token_url = try std.fmt.allocPrint(gpa, "{s}/login/oauth/access_token", .{endpoints.oauth_base_url});
    defer gpa.free(token_url);

    var body = Io.Writer.Allocating.init(gpa);
    defer {
        std.crypto.secureZero(u8, body.written());
        body.deinit();
    }
    try writeFormField(&body.writer, "client_id", client_id, true);
    try writeFormField(&body.writer, "client_secret", client_secret, false);
    try writeFormField(&body.writer, "code", code, false);
    try writeFormField(&body.writer, "redirect_uri", redirect_uri, false);
    try writeFormField(&body.writer, "state", state, false);

    const raw_json = try activeHttpTransport().postFormJson(gpa, token_url, body.written());
    defer {
        std.crypto.secureZero(u8, raw_json);
        gpa.free(raw_json);
    }

    var parsed = std.json.parseFromSlice(OAuthTokenResponse, gpa, raw_json, .{ .ignore_unknown_fields = true }) catch
        return error.AuthenticationFailed;
    defer parsed.deinit();

    return oauthTokenResultFromResponse(gpa, parsed.value);
}

fn deviceCodeOAuthFlow(
    gpa: Allocator,
    endpoints: Endpoints,
    client_id: []const u8,
    scopes: []const u8,
    try_open_browser: bool,
    stderr: *Io.Writer,
) AuthError!OAuthTokenResult {
    const device_url = try std.fmt.allocPrint(gpa, "{s}/login/device/code", .{endpoints.oauth_base_url});
    defer gpa.free(device_url);

    var req_body = Io.Writer.Allocating.init(gpa);
    defer req_body.deinit();
    try writeFormField(&req_body.writer, "client_id", client_id, true);
    try writeFormField(&req_body.writer, "scope", scopes, false);

    const device_json = try activeHttpTransport().postFormJson(gpa, device_url, req_body.written());
    defer gpa.free(device_json);

    var device_parsed = std.json.parseFromSlice(DeviceCodeResponse, gpa, device_json, .{ .ignore_unknown_fields = true }) catch
        return error.AuthenticationFailed;
    defer device_parsed.deinit();

    const device_code = device_parsed.value.device_code orelse return error.AuthenticationFailed;
    const user_code = device_parsed.value.user_code orelse return error.AuthenticationFailed;
    const verification_uri = device_parsed.value.verification_uri orelse return error.AuthenticationFailed;
    if (device_code.len == 0 or user_code.len == 0 or verification_uri.len == 0) {
        return error.AuthenticationFailed;
    }

    stderr.print(
        "! First copy your one-time code: {s}\nOpen this URL to continue in your web browser: {s}\n",
        .{ user_code, verification_uri },
    ) catch {};
    stderr.flush() catch {};

    if (try_open_browser) {
        var sink = Io.Writer.Allocating.init(gpa);
        defer sink.deinit();
        _ = openBrowserForOAuth(gpa, &sink.writer, verification_uri) catch {};
    }

    const token_url = try std.fmt.allocPrint(gpa, "{s}/login/oauth/access_token", .{endpoints.oauth_base_url});
    defer gpa.free(token_url);

    var poll_body = Io.Writer.Allocating.init(gpa);
    defer poll_body.deinit();
    try writeFormField(&poll_body.writer, "client_id", client_id, true);
    try writeFormField(&poll_body.writer, "device_code", device_code, false);
    try writeFormField(&poll_body.writer, "grant_type", "urn:ietf:params:oauth:grant-type:device_code", false);

    var interval_sec: u32 = if (device_parsed.value.interval == 0) 5 else device_parsed.value.interval;
    var elapsed_sec: u32 = 0;
    const max_wait_sec: u32 = if (device_parsed.value.expires_in == 0) 900 else device_parsed.value.expires_in;

    while (elapsed_sec < max_wait_sec) {
        sleepSeconds(interval_sec);
        elapsed_sec +|= interval_sec;

        const poll_json = try activeHttpTransport().postFormJson(gpa, token_url, poll_body.written());
        defer {
            std.crypto.secureZero(u8, poll_json);
            gpa.free(poll_json);
        }

        var poll_parsed = std.json.parseFromSlice(OAuthTokenResponse, gpa, poll_json, .{ .ignore_unknown_fields = true }) catch
            return error.AuthenticationFailed;
        defer poll_parsed.deinit();

        if (poll_parsed.value.access_token) |tok| {
            if (tok.len > 0) return oauthTokenResultFromResponse(gpa, poll_parsed.value);
        }

        const err_code = poll_parsed.value.@"error" orelse return error.AuthenticationFailed;
        if (std.mem.eql(u8, err_code, "authorization_pending")) {
            continue;
        }
        if (std.mem.eql(u8, err_code, "slow_down")) {
            if (poll_parsed.value.interval) |srv_interval| {
                if (srv_interval > interval_sec) {
                    interval_sec = srv_interval;
                } else {
                    interval_sec += 5;
                }
            } else {
                interval_sec += 5;
            }
            continue;
        }
        return error.AuthenticationFailed;
    }

    return error.AuthenticationFailed;
}

pub fn fetchAuthenticatedUser(gpa: Allocator, api_base_url: []const u8, token: []const u8) AuthError![]u8 {
    const trimmed_base = std.mem.trimEnd(u8, api_base_url, "/");
    const user_url = try std.fmt.allocPrint(gpa, "{s}/user", .{trimmed_base});
    defer gpa.free(user_url);

    const raw_json = try activeHttpTransport().getJsonWithToken(gpa, user_url, token);
    defer gpa.free(raw_json);

    var parsed = std.json.parseFromSlice(ViewerResponse, gpa, raw_json, .{ .ignore_unknown_fields = true }) catch
        return error.AuthenticationFailed;
    defer parsed.deinit();

    const login = parsed.value.login orelse return error.AuthenticationFailed;
    if (login.len == 0 or hasYamlControlChars(login) or std.mem.indexOfScalar(u8, login, ':') != null) {
        return error.AuthenticationFailed;
    }
    return gpa.dupe(u8, login);
}

pub fn buildGitHubAuthorizeUrl(
    gpa: Allocator,
    oauth_base_url: []const u8,
    client_id: []const u8,
    redirect_uri: []const u8,
    scopes: []const u8,
    state: []const u8,
) AuthError![]u8 {
    var query = Io.Writer.Allocating.init(gpa);
    defer query.deinit();
    try writeFormField(&query.writer, "client_id", client_id, true);
    try writeFormField(&query.writer, "redirect_uri", redirect_uri, false);
    try writeFormField(&query.writer, "scope", scopes, false);
    try writeFormField(&query.writer, "state", state, false);
    const trimmed_base = std.mem.trimEnd(u8, oauth_base_url, "/");
    return std.fmt.allocPrint(gpa, "{s}/login/oauth/authorize?{s}", .{ trimmed_base, query.written() });
}

fn canOpenBrowserForOAuth(gpa: Allocator) bool {
    return ado.canLaunchBrowserWithEnv(
        gpa,
        getEnvVarOwned,
        true,
        builtin.os.tag,
        ado.isWsl(),
    );
}

fn openBrowserForOAuth(gpa: Allocator, stderr: *Io.Writer, url: []const u8) AuthError!void {
    if (browser_open_override) |override_fn| {
        return override_fn(gpa, stderr, url);
    }
    if (builtin.is_test) {
        return error.NoStorageAccess;
    }
    ado.openBrowserWithEnv(gpa, stderr, url, getEnvVarOwned, true) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.NoStorageAccess,
    };
}

fn sleepSeconds(seconds: u32) void {
    if (poll_sleep_override) |override_fn| {
        override_fn(seconds);
        return;
    }
    const io = Io.Threaded.global_single_threaded.io();
    Io.Clock.Duration.sleep(.{ .clock = .awake, .raw = .fromSeconds(@intCast(seconds)) }, io) catch {};
}

fn livePostFormJson(gpa: Allocator, url: []const u8, form_body: []const u8) AuthError![]u8 {
    var response = Io.Writer.Allocating.init(gpa);
    errdefer response.deinit();

    var client: std.http.Client = .{
        .allocator = gpa,
        .io = Io.Threaded.global_single_threaded.io(),
    };
    defer client.deinit();

    const extra_headers = [_]std.http.Header{
        .{ .name = "accept", .value = "application/json" },
        .{ .name = "user-agent", .value = "keyring" },
    };

    const result = client.fetch(.{
        .location = .{ .url = url },
        .method = .POST,
        .payload = form_body,
        .headers = .{ .content_type = .{ .override = "application/x-www-form-urlencoded" } },
        .extra_headers = &extra_headers,
        .redirect_behavior = .not_allowed,
        .response_writer = &response.writer,
    }) catch {
        std.crypto.secureZero(u8, response.written());
        response.deinit();
        return error.NetworkFailure;
    };

    if (result.status.class() == .server_error or result.status == .too_many_requests) {
        std.crypto.secureZero(u8, response.written());
        response.deinit();
        return error.NetworkFailure;
    }
    // Preserve HTTP 400 JSON bodies so OAuth token callers can classify
    // RFC 6749 error codes such as `invalid_grant` and `bad_refresh_token`.
    if (result.status.class() != .success and result.status != .bad_request) {
        std.crypto.secureZero(u8, response.written());
        response.deinit();
        return error.AuthenticationFailed;
    }
    return response.toOwnedSlice() catch {
        std.crypto.secureZero(u8, response.written());
        response.deinit();
        return error.OutOfMemory;
    };
}

fn liveGetJsonWithToken(gpa: Allocator, url: []const u8, token: []const u8) AuthError![]u8 {
    var response = Io.Writer.Allocating.init(gpa);
    errdefer response.deinit();

    var client: std.http.Client = .{
        .allocator = gpa,
        .io = Io.Threaded.global_single_threaded.io(),
    };
    defer client.deinit();

    const auth_header = try std.fmt.allocPrint(gpa, "Bearer {s}", .{token});
    defer {
        std.crypto.secureZero(u8, auth_header);
        gpa.free(auth_header);
    }

    const extra_headers = [_]std.http.Header{
        .{ .name = "accept", .value = "application/vnd.github+json" },
        .{ .name = "user-agent", .value = "keyring" },
    };

    const result = client.fetch(.{
        .location = .{ .url = url },
        .method = .GET,
        .headers = .{ .authorization = .{ .override = auth_header } },
        .extra_headers = &extra_headers,
        .redirect_behavior = .not_allowed,
        .response_writer = &response.writer,
    }) catch {
        response.deinit();
        return error.NetworkFailure;
    };

    if (result.status.class() != .success) {
        response.deinit();
        return error.AuthenticationFailed;
    }
    return response.toOwnedSlice() catch {
        response.deinit();
        return error.OutOfMemory;
    };
}

fn liveGetUserResponseWithToken(gpa: Allocator, url: []const u8, token: []const u8) AuthError!UserJsonResponse {
    const uri = std.Uri.parse(url) catch return error.InvalidHostname;

    var client: std.http.Client = .{
        .allocator = gpa,
        .io = Io.Threaded.global_single_threaded.io(),
    };
    defer client.deinit();

    const auth_header = try std.fmt.allocPrint(gpa, "Bearer {s}", .{token});
    defer {
        std.crypto.secureZero(u8, auth_header);
        gpa.free(auth_header);
    }

    const extra_headers = [_]std.http.Header{
        .{ .name = "accept", .value = "application/vnd.github+json" },
        .{ .name = "user-agent", .value = "keyring" },
    };

    var req = client.request(.GET, uri, .{
        .headers = .{ .authorization = .{ .override = auth_header } },
        .redirect_behavior = .not_allowed,
        .extra_headers = &extra_headers,
    }) catch return error.NetworkFailure;
    defer req.deinit();

    req.sendBodiless() catch return error.NetworkFailure;

    var response = req.receiveHead(&.{}) catch return error.NetworkFailure;
    if (response.head.status.class() != .success) {
        if (response.head.status.class() == .server_error or
            response.head.status == .too_many_requests)
        {
            return error.NetworkFailure;
        }
        return error.AuthenticationFailed;
    }

    var oauth_scopes: ?[]u8 = null;
    errdefer if (oauth_scopes) |s| gpa.free(s);
    {
        var it = response.head.iterateHeaders();
        while (it.next()) |hdr| {
            if (std.ascii.eqlIgnoreCase(hdr.name, "x-oauth-scopes")) {
                if (oauth_scopes) |prev| gpa.free(prev);
                oauth_scopes = try gpa.dupe(u8, hdr.value);
            }
        }
    }

    const decompress_buffer: []u8 = switch (response.head.content_encoding) {
        .identity => &.{},
        .zstd => client.allocator.alloc(u8, std.compress.zstd.default_window_len) catch return error.OutOfMemory,
        .deflate, .gzip => client.allocator.alloc(u8, std.compress.flate.max_window_len) catch return error.OutOfMemory,
        .compress => return error.NetworkFailure,
    };
    defer if (decompress_buffer.len > 0) client.allocator.free(decompress_buffer);

    var body_writer = Io.Writer.Allocating.init(gpa);
    errdefer body_writer.deinit();

    var transfer_buffer: [256]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const reader = response.readerDecompressing(&transfer_buffer, &decompress, decompress_buffer);
    _ = reader.streamRemaining(&body_writer.writer) catch return error.NetworkFailure;

    const body = body_writer.toOwnedSlice() catch return error.OutOfMemory;
    return .{
        .body = body,
        .oauth_scopes = oauth_scopes,
    };
}

fn writeFormField(writer: *Io.Writer, key: []const u8, value: []const u8, first: bool) AuthError!void {
    if (!first) writer.writeByte('&') catch return error.NetworkFailure;
    try writePercentEncodedForm(writer, key);
    writer.writeByte('=') catch return error.NetworkFailure;
    try writePercentEncodedForm(writer, value);
}

fn writePercentEncodedForm(writer: *Io.Writer, value: []const u8) AuthError!void {
    const hex = "0123456789ABCDEF";
    for (value) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~') {
            writer.writeByte(c) catch return error.NetworkFailure;
        } else if (c == ' ') {
            writer.writeByte('+') catch return error.NetworkFailure;
        } else {
            writer.writeByte('%') catch return error.NetworkFailure;
            writer.writeByte(hex[c >> 4]) catch return error.NetworkFailure;
            writer.writeByte(hex[c & 0x0f]) catch return error.NetworkFailure;
        }
    }
}

fn parseHttpGetPath(request_line: []const u8) ?[]const u8 {
    const trimmed = std.mem.trimEnd(u8, request_line, "\r");
    if (!std.mem.startsWith(u8, trimmed, "GET ")) return null;
    const rest = trimmed[4..];
    const end = std.mem.indexOfScalar(u8, rest, ' ') orelse return null;
    return rest[0..end];
}

pub fn parseGitHubOAuthCallback(gpa: Allocator, path: []const u8, expected_state: []const u8) AuthError![]u8 {
    const query_start = std.mem.indexOfScalar(u8, path, '?') orelse return error.AuthenticationFailed;
    var code: ?[]u8 = null;
    var state_ok = false;

    var it = std.mem.splitScalar(u8, path[query_start + 1 ..], '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        const key = pair[0..eq];
        const value = pair[eq + 1 ..];
        if (std.mem.eql(u8, key, "error")) {
            if (code) |owned| gpa.free(owned);
            return error.AuthenticationFailed;
        }
        if (std.mem.eql(u8, key, "code")) {
            if (code) |owned| gpa.free(owned);
            code = try percentDecodeQuery(gpa, value);
        } else if (std.mem.eql(u8, key, "state")) {
            const decoded = try percentDecodeQuery(gpa, value);
            defer gpa.free(decoded);
            state_ok = std.mem.eql(u8, decoded, expected_state);
        }
    }

    if (!state_ok) {
        if (code) |owned| gpa.free(owned);
        return error.AuthenticationFailed;
    }
    return code orelse error.AuthenticationFailed;
}

fn percentDecodeQuery(gpa: Allocator, value: []const u8) AuthError![]u8 {
    var out = try std.ArrayList(u8).initCapacity(gpa, value.len);
    errdefer out.deinit(gpa);
    var i: usize = 0;
    while (i < value.len) : (i += 1) {
        if (value[i] == '+') {
            try out.append(gpa, ' ');
        } else if (value[i] == '%' and i + 2 < value.len) {
            const hi = std.fmt.charToDigit(value[i + 1], 16) catch return error.AuthenticationFailed;
            const lo = std.fmt.charToDigit(value[i + 2], 16) catch return error.AuthenticationFailed;
            try out.append(gpa, @intCast((hi << 4) | lo));
            i += 2;
        } else {
            try out.append(gpa, value[i]);
        }
    }
    return out.toOwnedSlice(gpa);
}

fn sendOAuthHtml(io: Io, stream: Io.net.Stream, html: []const u8) void {
    var write_buffer: [1024]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    writer.interface.print(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ html.len, html },
    ) catch return;
    writer.interface.flush() catch {};
}

fn randomHexToken(gpa: Allocator, byte_len: usize) AuthError![]u8 {
    const bytes = try gpa.alloc(u8, byte_len);
    defer {
        std.crypto.secureZero(u8, bytes);
        gpa.free(bytes);
    }
    const io = Io.Threaded.global_single_threaded.io();
    io.randomSecure(bytes) catch io.random(bytes);
    const out = try gpa.alloc(u8, byte_len * 2);
    const hex_chars = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out;
}

/// Print GitHub CLI / `gh:<host>` diagnostics for `keyring diagnose`.
pub fn diagnoseHosts(gpa: Allocator, stdout: *Io.Writer) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const config_dir = resolveGhConfigDir(a) orelse {
        try stdout.writeAll("gh hosts.yml: <unavailable>\n");
        return;
    };
    const hosts_path = try std.fs.path.join(a, &.{ config_dir, hosts_filename });
    const content = readFileIfExists(a, hosts_path) orelse {
        try stdout.print("gh hosts.yml: absent ({s})\n", .{hosts_path});
        return;
    };
    defer std.crypto.secureZero(u8, content);

    const hosts = parseHostsYaml(a, content) catch {
        try stdout.print("gh hosts.yml: unparseable ({s})\n", .{hosts_path});
        return;
    };
    if (hosts.items.len == 0) {
        try stdout.print("gh hosts.yml: empty ({s})\n", .{hosts_path});
        return;
    }

    try stdout.print("gh hosts.yml: {s} ({d} host(s))\n", .{ hosts_path, hosts.items.len });
    const store = activeSecretStore();
    const now = nowUtcSeconds();
    for (hosts.items) |h| {
        const canonical = normalizeHostnameAlloc(a, h.hostname) catch h.hostname;
        const service = try keyringServiceName(a, h.hostname);
        const ref_service = try refreshableKeyringServiceName(a, h.hostname);
        const active = h.active_user orelse "<none>";

        if (h.active_user) |au| {
            var user_tok: ?[]const u8 = null;
            var user_ref: ?RefreshableTokenRecord = null;
            if (h.findUserIndex(au)) |idx| {
                user_tok = h.users.items[idx].oauth_token;
                user_ref = h.users.items[idx].refreshable_oauth_token;
            }
            if (resolveUserCredential(
                a,
                store,
                canonical,
                service,
                ref_service,
                au,
                true,
                user_tok,
                user_ref,
                h.oauth_token,
                true,
                .none,
            )) |maybe_res| {
                if (maybe_res) |res| {
                    defer res.deinit(a);
                    if (res.refreshable) {
                        if (res.expires_at) |exp| {
                            var iso_buf: [32]u8 = undefined;
                            const iso = formatRfc3339Utc(exp, &iso_buf);
                            if (now >= exp) {
                                try stdout.print(
                                    "gh host {s}: active user {s} (token: refreshable, expired at {s})\n",
                                    .{ h.hostname, active, iso },
                                );
                            } else {
                                try stdout.print(
                                    "gh host {s}: active user {s} (token: refreshable, expires {s})\n",
                                    .{ h.hostname, active, iso },
                                );
                            }
                        } else {
                            try stdout.print(
                                "gh host {s}: active user {s} (token: refreshable)\n",
                                .{ h.hostname, active },
                            );
                        }
                        continue;
                    }
                    try stdout.print("gh host {s}: active user {s} (token: present)\n", .{ h.hostname, active });
                    continue;
                }
            } else |err| switch (err) {
                error.Locked => {
                    try stdout.print("gh host {s}: active user {s} (token: locked)\n", .{ h.hostname, active });
                    continue;
                },
                else => {},
            }
        }
        try stdout.print("gh host {s}: active user {s} (token: missing)\n", .{ h.hostname, active });
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

pub const FakeStore = struct {
    var entries: std.StringHashMapUnmanaged([]const u8) = .empty;
    var backing_gpa: Allocator = undefined;

    pub fn reset(gpa: Allocator) void {
        var it = entries.iterator();
        while (it.next()) |e| {
            gpa.free(e.key_ptr.*);
            gpa.free(e.value_ptr.*);
        }
        entries.deinit(gpa);
        entries = .empty;
        backing_gpa = gpa;
    }

    fn makeKey(gpa: Allocator, service: []const u8, account: []const u8) ![]u8 {
        return std.fmt.allocPrint(gpa, "{s}\x00{s}", .{ service, account });
    }

    pub fn get(gpa: Allocator, service: []const u8, account: []const u8) SecretError![]u8 {
        const key = makeKey(gpa, service, account) catch return error.OutOfMemory;
        defer gpa.free(key);
        const val = entries.get(key) orelse return error.EntryNotFound;
        return decodeKeyringSecret(gpa, val) catch return error.OutOfMemory;
    }

    pub fn set(gpa: Allocator, service: []const u8, account: []const u8, value: []const u8) SecretError!void {
        _ = gpa;
        const key = makeKey(backing_gpa, service, account) catch return error.OutOfMemory;
        if (entries.fetchRemove(key)) |old| {
            backing_gpa.free(old.key);
            backing_gpa.free(old.value);
        }
        const dup_val = backing_gpa.dupe(u8, value) catch {
            backing_gpa.free(key);
            return error.OutOfMemory;
        };
        entries.put(backing_gpa, key, dup_val) catch {
            backing_gpa.free(key);
            backing_gpa.free(dup_val);
            return error.OutOfMemory;
        };
    }

    pub fn delete(gpa: Allocator, service: []const u8, account: []const u8) SecretError!void {
        const key = makeKey(gpa, service, account) catch return error.OutOfMemory;
        defer gpa.free(key);
        if (entries.fetchRemove(key)) |old| {
            backing_gpa.free(old.key);
            backing_gpa.free(old.value);
            return;
        }
        return error.EntryNotFound;
    }

    pub const store: SecretStore = .{
        .get = get,
        .set = set,
        .delete = delete,
    };
};

test "decodeKeyringSecret handles go-keyring-base64, go-keyring-encoded, and raw tokens" {
    const gpa = std.testing.allocator;

    const encoded_b64 = try encodeDarwinKeyringSecret(gpa, "gho_testToken123");
    defer gpa.free(encoded_b64);
    try std.testing.expectEqualStrings("go-keyring-base64:Z2hvX3Rlc3RUb2tlbjEyMw==", encoded_b64);

    const decoded_b64 = try decodeKeyringSecret(gpa, "go-keyring-base64:Z2hvX3Rlc3RUb2tlbjEyMw==\n");
    defer gpa.free(decoded_b64);
    try std.testing.expectEqualStrings("gho_testToken123", decoded_b64);

    const decoded_hex = try decodeKeyringSecret(gpa, "go-keyring-encoded:67686f5f686578\n");
    defer gpa.free(decoded_hex);
    try std.testing.expectEqualStrings("gho_hex", decoded_hex);

    const decoded_raw = try decodeKeyringSecret(gpa, "  gho_plainToken  \n");
    defer gpa.free(decoded_raw);
    try std.testing.expectEqualStrings("gho_plainToken", decoded_raw);
}

test "parseHostsYaml and formatHostsYaml round-trip multi-user and plaintext configs" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const mac_yaml =
        \\github.com:
        \\    git_protocol: https
        \\    users:
        \\        alice:
        \\        bob:
        \\        carol:
        \\    user: alice
        \\
    ;
    const hosts = try parseHostsYaml(a, mac_yaml);
    try std.testing.expectEqual(@as(usize, 1), hosts.items.len);
    const h = hosts.items[0];
    try std.testing.expectEqualStrings("github.com", h.hostname);
    try std.testing.expectEqualStrings("https", h.git_protocol.?);
    try std.testing.expectEqualStrings("alice", h.active_user.?);
    try std.testing.expectEqual(@as(usize, 3), h.users.items.len);
    try std.testing.expectEqualStrings("alice", h.users.items[0].username);
    try std.testing.expectEqualStrings("bob", h.users.items[1].username);
    try std.testing.expectEqualStrings("carol", h.users.items[2].username);

    const rendered_keyring = try formatHostsYaml(a, hosts.items, .keyring);
    try std.testing.expectEqualStrings(mac_yaml, rendered_keyring);
}

test "runExport writes plaintext hosts.yml with 0600 permissions from keyring" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);
    const export_dir = try std.fs.path.join(gpa, &.{ root, "gh-export" });
    defer gpa.free(export_dir);

    const initial_hosts =
        \\github.com:
        \\    git_protocol: https
        \\    users:
        \\        alice:
        \\        bob:
        \\    user: alice
        \\
    ;
    try writePrivateFile(config_dir, hosts_filename, initial_hosts);

    try FakeStore.set(gpa, "gh:github.com", "alice", "go-keyring-base64:Z2hvX2FsaWNlX3Rva2Vu");
    try FakeStore.set(gpa, "gh:github.com", "bob", "gho_bob_token");

    secret_store_override = FakeStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;

    var stdout = Io.Writer.Allocating.init(gpa);
    defer stdout.deinit();
    var stderr = Io.Writer.Allocating.init(gpa);
    defer stderr.deinit();

    const code = try runExport(gpa, export_dir, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqualStrings("", stderr.written());
    try std.testing.expect(std.mem.indexOf(u8, stdout.written(), "alice (active)") != null);
    // Never print the raw token in stdout.
    try std.testing.expect(std.mem.indexOf(u8, stdout.written(), "gho_alice_token") == null);

    const exported_path = try std.fs.path.join(gpa, &.{ export_dir, hosts_filename });
    defer gpa.free(exported_path);
    const exported_yaml = readFileIfExists(gpa, exported_path).?;
    defer gpa.free(exported_yaml);

    const expected_exported =
        \\github.com:
        \\    git_protocol: https
        \\    users:
        \\        alice:
        \\            oauth_token: gho_alice_token
        \\        bob:
        \\            oauth_token: gho_bob_token
        \\    user: alice
        \\    oauth_token: gho_alice_token
        \\
    ;
    try std.testing.expectEqualStrings(expected_exported, exported_yaml);

    if (builtin.os.tag != .windows and builtin.os.tag != .wasi) {
        var f = try Io.Dir.cwd().openFile(io, exported_path, .{});
        defer f.close(io);
        const stat = try f.stat(io);
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), stat.permissions.toMode() & 0o777);
    }
}

test "runImport stores tokens in keyring, updates active slot, and preserves other local users" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);
    const import_dir = try std.fs.path.join(gpa, &.{ root, "from-remote" });
    defer gpa.free(import_dir);

    // Local config has 3 users; we import a fresh token for alice from a remote machine.
    const existing_local_hosts =
        \\github.com:
        \\    git_protocol: https
        \\    users:
        \\        alice:
        \\        bob:
        \\        carol:
        \\    user: alice
        \\
    ;
    try writePrivateFile(config_dir, hosts_filename, existing_local_hosts);

    const remote_hosts =
        \\github.com:
        \\    users:
        \\        alice:
        \\            oauth_token: gho_freshFromRemote
        \\    git_protocol: https
        \\    user: alice
        \\    oauth_token: gho_freshFromRemote
        \\
    ;
    try writePrivateFile(import_dir, hosts_filename, remote_hosts);

    secret_store_override = FakeStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;

    var empty_stdin = Io.Reader.fixed("");
    var stdout = Io.Writer.Allocating.init(gpa);
    defer stdout.deinit();
    var stderr = Io.Writer.Allocating.init(gpa);
    defer stderr.deinit();

    const code = try runImport(gpa, import_dir, &empty_stdin, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqualStrings("", stderr.written());

    // Both per-user and active-user ("") keyring slots must hold the new token.
    const user_tok = try FakeStore.get(gpa, "gh:github.com", "alice");
    defer gpa.free(user_tok);
    try std.testing.expectEqualStrings("gho_freshFromRemote", user_tok);

    const active_tok = try FakeStore.get(gpa, "gh:github.com", "");
    defer gpa.free(active_tok);
    try std.testing.expectEqualStrings("gho_freshFromRemote", active_tok);

    // Local hosts.yml must preserve bob and carol and strip oauth_token.
    const local_hosts_path = try std.fs.path.join(gpa, &.{ config_dir, hosts_filename });
    defer gpa.free(local_hosts_path);
    const updated_yaml = readFileIfExists(gpa, local_hosts_path).?;
    defer gpa.free(updated_yaml);
    try std.testing.expectEqualStrings(existing_local_hosts, updated_yaml);
}

test "buildSecurityAddCommand escapes single quotes safely" {
    const gpa = std.testing.allocator;
    const cmd = try buildSecurityAddCommand(gpa, "gh:github.com", "al'ice", "go-keyring-base64:abc=");
    defer gpa.free(cmd);
    try std.testing.expectEqualStrings(
        "add-generic-password -U -s 'gh:github.com' -a 'al'\\''ice' -w 'go-keyring-base64:abc='\n",
        cmd,
    );
}

test "resolveEndpoints classifies github.com, *.ghe.com data residency, and GHES hosts" {
    const gpa = std.testing.allocator;

    const dotcom = try resolveEndpoints(gpa, "https://gist.GitHub.com/owner/repo");
    defer dotcom.deinit(gpa);
    try std.testing.expectEqualStrings("github.com", dotcom.canonical_host);
    try std.testing.expectEqual(HostClass.dotcom, dotcom.host_class);
    try std.testing.expectEqualStrings("https://github.com", dotcom.oauth_base_url);
    try std.testing.expectEqualStrings("https://api.github.com", dotcom.api_base_url);
    try std.testing.expectEqualStrings("/callback", dotcom.callback_path);
    try std.testing.expectEqualStrings("127.0.0.1", dotcom.callback_host);

    const tenancy = try resolveEndpoints(gpa, "gist.Example.GHE.com");
    defer tenancy.deinit(gpa);
    try std.testing.expectEqualStrings("example.ghe.com", tenancy.canonical_host);
    try std.testing.expectEqual(HostClass.tenancy, tenancy.host_class);
    try std.testing.expectEqualStrings("https://example.ghe.com", tenancy.oauth_base_url);
    try std.testing.expectEqualStrings("https://api.example.ghe.com", tenancy.api_base_url);
    try std.testing.expectEqualStrings("/callback", tenancy.callback_path);
    try std.testing.expectEqualStrings("127.0.0.1", tenancy.callback_host);

    const ghes = try resolveEndpoints(gpa, "github.corp.example.com:8443");
    defer ghes.deinit(gpa);
    try std.testing.expectEqualStrings("github.corp.example.com", ghes.canonical_host);
    try std.testing.expectEqual(HostClass.enterprise, ghes.host_class);
    try std.testing.expectEqualStrings("https://github.corp.example.com", ghes.oauth_base_url);
    try std.testing.expectEqualStrings("https://github.corp.example.com/api/v3", ghes.api_base_url);
    try std.testing.expectEqualStrings("/", ghes.callback_path);
    try std.testing.expectEqualStrings("localhost", ghes.callback_host);
}

test "lookupStoredCredential selects active user, specific requested username, and eraseStoredCredential removes only target" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);

    const hosts_yaml =
        \\github.com:
        \\    git_protocol: https
        \\    users:
        \\        alice:
        \\        bob:
        \\    user: alice
        \\example.ghe.com:
        \\    git_protocol: https
        \\    users:
        \\        alice_corp:
        \\    user: alice_corp
        \\
    ;
    try writePrivateFile(config_dir, hosts_filename, hosts_yaml);
    try FakeStore.set(gpa, "gh:github.com", "alice", "gho_alice_tok");
    try FakeStore.set(gpa, "gh:github.com", "", "gho_alice_tok");
    try FakeStore.set(gpa, "gh:github.com", "bob", "gho_bob_tok");
    try FakeStore.set(gpa, "gh:example.ghe.com", "alice_corp", "gho_ghe_tok");

    secret_store_override = FakeStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;
    env_override_fn = struct {
        fn get(_: []const u8) ?[]const u8 {
            return null;
        }
    }.get;
    defer env_override_fn = null;

    // 1. Default active user on github.com -> alice.
    const active_cred = (try lookupStoredCredential(gpa, "github.com", null)).?;
    defer active_cred.deinit(gpa);
    try std.testing.expectEqualStrings("alice", active_cred.username);
    try std.testing.expectEqualStrings("gho_alice_tok", active_cred.token);

    // 2. Specific username bob on github.com -> bob.
    const bob_cred = (try lookupStoredCredential(gpa, "github.com", "bob")).?;
    defer bob_cred.deinit(gpa);
    try std.testing.expectEqualStrings("bob", bob_cred.username);
    try std.testing.expectEqualStrings("gho_bob_tok", bob_cred.token);

    // 3. Unknown username on github.com must NOT silently return alice's token.
    const unknown_cred = try lookupStoredCredential(gpa, "github.com", "charlie");
    try std.testing.expect(unknown_cred == null);

    // 4. Tenancy host gist.example.ghe.com resolves to example.ghe.com.
    const ghe_cred = (try lookupStoredCredential(gpa, "gist.example.ghe.com", null)).?;
    defer ghe_cred.deinit(gpa);
    try std.testing.expectEqualStrings("alice_corp", ghe_cred.username);
    try std.testing.expectEqualStrings("gho_ghe_tok", ghe_cred.token);

    // 5. Erase bob on github.com; alice must remain intact.
    const erased = try eraseStoredCredential(gpa, "github.com", "bob");
    try std.testing.expect(erased);
    try std.testing.expect((try lookupStoredCredential(gpa, "github.com", "bob")) == null);
    const alice_still_there = (try lookupStoredCredential(gpa, "github.com", null)).?;
    defer alice_still_there.deinit(gpa);
    try std.testing.expectEqualStrings("alice", alice_still_there.username);
}

test "loginOAuth device flow polls authorization_pending then resolves user on api.example.ghe.com and saves to keyring" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);

    const MockHttp = struct {
        var poll_calls: usize = 0;
        var last_user_url: [128]u8 = undefined;
        var last_user_url_len: usize = 0;

        fn postFormJson(alloc: Allocator, url: []const u8, body: []const u8) AuthError![]u8 {
            if (std.mem.endsWith(u8, url, "/login/device/code")) {
                if (!std.mem.eql(u8, "https://example.ghe.com/login/device/code", url)) return error.AuthenticationFailed;
                if (std.mem.indexOf(u8, body, "client_id=178c6fc778ccc68e1d6a") == null) return error.AuthenticationFailed;
                return alloc.dupe(
                    u8,
                    "{\"device_code\":\"dev_123\",\"user_code\":\"ABCD-1234\",\"verification_uri\":\"https://example.ghe.com/login/device\",\"expires_in\":900,\"interval\":1}",
                );
            }
            if (std.mem.endsWith(u8, url, "/login/oauth/access_token")) {
                if (!std.mem.eql(u8, "https://example.ghe.com/login/oauth/access_token", url)) return error.AuthenticationFailed;
                poll_calls += 1;
                if (poll_calls == 1) {
                    return alloc.dupe(u8, "{\"error\":\"authorization_pending\"}");
                }
                return alloc.dupe(u8, "{\"access_token\":\"gho_device_ghe_token\"}");
            }
            return error.AuthenticationFailed;
        }

        fn getJsonWithToken(alloc: Allocator, url: []const u8, token: []const u8) AuthError![]u8 {
            @memcpy(last_user_url[0..url.len], url);
            last_user_url_len = url.len;
            if (!std.mem.eql(u8, "gho_device_ghe_token", token)) return error.AuthenticationFailed;
            return alloc.dupe(u8, "{\"login\":\"alice_ghe\"}");
        }

        fn openBrowser(_: Allocator, _: *Io.Writer, _: []const u8) AuthError!void {}
        fn noSleep(_: u32) void {}
    };

    MockHttp.poll_calls = 0;
    MockHttp.last_user_url_len = 0;

    secret_store_override = FakeStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;
    http_transport_override = .{
        .postFormJson = MockHttp.postFormJson,
        .getJsonWithToken = MockHttp.getJsonWithToken,
    };
    defer http_transport_override = null;
    browser_open_override = MockHttp.openBrowser;
    defer browser_open_override = null;
    poll_sleep_override = MockHttp.noSleep;
    defer poll_sleep_override = null;
    env_override_fn = struct {
        fn get(_: []const u8) ?[]const u8 {
            return null;
        }
    }.get;
    defer env_override_fn = null;

    var stderr = Io.Writer.Allocating.init(gpa);
    defer stderr.deinit();

    const cred = try loginOAuth(gpa, .{
        .hostname = "example.ghe.com",
        .mode = .device,
    }, &stderr.writer);
    defer cred.deinit(gpa);

    try std.testing.expectEqual(@as(usize, 2), MockHttp.poll_calls);
    try std.testing.expectEqualStrings("https://api.example.ghe.com/user", MockHttp.last_user_url[0..MockHttp.last_user_url_len]);
    try std.testing.expectEqualStrings("alice_ghe", cred.username);
    try std.testing.expectEqualStrings("gho_device_ghe_token", cred.token);
    try std.testing.expect(std.mem.indexOf(u8, stderr.written(), "ABCD-1234") != null);

    const stored = try FakeStore.get(gpa, "gh:example.ghe.com", "alice_ghe");
    defer gpa.free(stored);
    try std.testing.expectEqualStrings("gho_device_ghe_token", stored);
}

test "loginOAuth web loopback flow exchanges callback code and stores token for example.ghe.com" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);

    const MockWeb = struct {
        fn postFormJson(alloc: Allocator, url: []const u8, body: []const u8) AuthError![]u8 {
            if (!std.mem.eql(u8, "https://example.ghe.com/login/oauth/access_token", url)) return error.AuthenticationFailed;
            if (std.mem.indexOf(u8, body, "code=test_oauth_code_42") == null) return error.AuthenticationFailed;
            return alloc.dupe(u8, "{\"access_token\":\"gho_web_ghe_token\"}");
        }

        fn getJsonWithToken(alloc: Allocator, url: []const u8, token: []const u8) AuthError![]u8 {
            if (!std.mem.eql(u8, "https://api.example.ghe.com/user", url)) return error.AuthenticationFailed;
            if (!std.mem.eql(u8, "gho_web_ghe_token", token)) return error.AuthenticationFailed;
            return alloc.dupe(u8, "{\"login\":\"cameron_ghe\"}");
        }

        fn openBrowser(alloc: Allocator, _: *Io.Writer, auth_url: []const u8) AuthError!void {
            // Extract redirect_uri and state from auth_url and connect to loopback server.
            const state_marker = "state=";
            const state_idx = std.mem.indexOf(u8, auth_url, state_marker) orelse return error.AuthenticationFailed;
            const state = auth_url[state_idx + state_marker.len ..];

            const port_marker = "redirect_uri=http%3A%2F%2F127.0.0.1%3A";
            const port_start = (std.mem.indexOf(u8, auth_url, port_marker) orelse return error.AuthenticationFailed) + port_marker.len;
            const port_end = std.mem.indexOfPos(u8, auth_url, port_start, "%2F") orelse return error.AuthenticationFailed;
            const port = std.fmt.parseInt(u16, auth_url[port_start..port_end], 10) catch return error.AuthenticationFailed;

            const addr: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(port) };
            const stream = Io.net.IpAddress.connect(&addr, Io.Threaded.global_single_threaded.io(), .{ .mode = .stream }) catch
                return error.NetworkFailure;
            defer stream.close(Io.Threaded.global_single_threaded.io());

            const req = std.fmt.allocPrint(
                alloc,
                "GET /callback?code=test_oauth_code_42&state={s} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                .{state},
            ) catch return error.OutOfMemory;
            defer alloc.free(req);

            var write_buf: [512]u8 = undefined;
            var writer = stream.writer(Io.Threaded.global_single_threaded.io(), &write_buf);
            writer.interface.writeAll(req) catch return error.NetworkFailure;
            writer.interface.flush() catch return error.NetworkFailure;
        }
    };

    secret_store_override = FakeStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;
    http_transport_override = .{
        .postFormJson = MockWeb.postFormJson,
        .getJsonWithToken = MockWeb.getJsonWithToken,
    };
    defer http_transport_override = null;
    browser_open_override = MockWeb.openBrowser;
    defer browser_open_override = null;
    env_override_fn = struct {
        fn get(_: []const u8) ?[]const u8 {
            return null;
        }
    }.get;
    defer env_override_fn = null;

    var stderr = Io.Writer.Allocating.init(gpa);
    defer stderr.deinit();

    const cred = try loginOAuth(gpa, .{
        .hostname = "example.ghe.com",
        .mode = .web,
    }, &stderr.writer);
    defer cred.deinit(gpa);

    try std.testing.expectEqualStrings("cameron_ghe", cred.username);
    try std.testing.expectEqualStrings("gho_web_ghe_token", cred.token);
}

test "loginOAuth falls back to device flow and stores token in hosts.yml when OS keyring returns NoStorageAccess" {
    const gpa = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);

    // Existing hosts.yml already has a plaintext token for github.com.
    const initial_hosts =
        \\github.com:
        \\    git_protocol: https
        \\    users:
        \\        cataggar:
        \\            oauth_token: gho_dotcom_existing
        \\    user: cataggar
        \\    oauth_token: gho_dotcom_existing
        \\
    ;
    try writePrivateFile(config_dir, hosts_filename, initial_hosts);

    const NoKeyringStore = struct {
        fn get(_: Allocator, _: []const u8, _: []const u8) SecretError![]u8 {
            return error.NoStorageAccess;
        }
        fn set(_: Allocator, _: []const u8, _: []const u8, _: []const u8) SecretError!void {
            return error.NoStorageAccess;
        }
        fn delete(_: Allocator, _: []const u8, _: []const u8) SecretError!void {
            return error.NoStorageAccess;
        }
        const store: SecretStore = .{
            .get = get,
            .set = set,
            .delete = delete,
        };
    };

    const HeadlessMocks = struct {
        var browser_calls: usize = 0;

        fn postFormJson(alloc: Allocator, url: []const u8, _: []const u8) AuthError![]u8 {
            if (std.mem.eql(u8, "https://microsoft.ghe.com/login/device/code", url)) {
                return alloc.dupe(
                    u8,
                    "{\"device_code\":\"dev_headless\",\"user_code\":\"335D-98F3\",\"verification_uri\":\"https://microsoft.ghe.com/login/device\",\"expires_in\":900,\"interval\":1}",
                );
            }
            if (std.mem.eql(u8, "https://microsoft.ghe.com/login/oauth/access_token", url)) {
                return alloc.dupe(u8, "{\"access_token\":\"gho_headless_ghe_token\"}");
            }
            return error.AuthenticationFailed;
        }

        fn getJsonWithToken(alloc: Allocator, url: []const u8, token: []const u8) AuthError![]u8 {
            if (!std.mem.eql(u8, "https://api.microsoft.ghe.com/user", url)) return error.AuthenticationFailed;
            if (!std.mem.eql(u8, "gho_headless_ghe_token", token)) return error.AuthenticationFailed;
            return alloc.dupe(u8, "{\"login\":\"cameron-taggart\"}");
        }

        fn openBrowser(_: Allocator, stderr_w: *Io.Writer, _: []const u8) AuthError!void {
            browser_calls += 1;
            stderr_w.writeAll("[keyring ado] browser spawn 'xdg-open' failed: FileNotFound\n") catch {};
            return error.NoStorageAccess;
        }

        fn noSleep(_: u32) void {}
    };

    HeadlessMocks.browser_calls = 0;

    secret_store_override = NoKeyringStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;
    http_transport_override = .{
        .postFormJson = HeadlessMocks.postFormJson,
        .getJsonWithToken = HeadlessMocks.getJsonWithToken,
    };
    defer http_transport_override = null;
    browser_open_override = HeadlessMocks.openBrowser;
    defer browser_open_override = null;
    poll_sleep_override = HeadlessMocks.noSleep;
    defer poll_sleep_override = null;
    env_override_fn = struct {
        fn get(name: []const u8) ?[]const u8 {
            if (std.mem.eql(u8, name, "DISPLAY")) return ":0";
            return null;
        }
    }.get;
    defer env_override_fn = null;

    var stdout = Io.Writer.Allocating.init(gpa);
    defer stdout.deinit();
    var stderr = Io.Writer.Allocating.init(gpa);
    defer stderr.deinit();

    const code = try runLogin(gpa, .{
        .hostname = "microsoft.ghe.com",
        .mode = .auto,
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqualStrings(
        "Logged in to microsoft.ghe.com as cameron-taggart (stored in hosts.yml)\n",
        stdout.written(),
    );
    // Browser was only probed once during auto fallback; neither dead loopback URL nor browser error was printed.
    try std.testing.expectEqual(@as(usize, 1), HeadlessMocks.browser_calls);
    try std.testing.expect(std.mem.indexOf(u8, stderr.written(), "127.0.0.1") == null);
    try std.testing.expect(std.mem.indexOf(u8, stderr.written(), "xdg-open") == null);
    try std.testing.expect(std.mem.indexOf(u8, stderr.written(), "335D-98F3") != null);

    // Subsequent credential lookup resolves microsoft.ghe.com from hosts.yml.
    const resolved = (try lookupStoredCredential(gpa, "microsoft.ghe.com", null)).?;
    defer resolved.deinit(gpa);
    try std.testing.expectEqualStrings("cameron-taggart", resolved.username);
    try std.testing.expectEqualStrings("gho_headless_ghe_token", resolved.token);

    // Existing github.com token in hosts.yml must also still be preserved.
    const dotcom_resolved = (try lookupStoredCredential(gpa, "github.com", null)).?;
    defer dotcom_resolved.deinit(gpa);
    try std.testing.expectEqualStrings("cataggar", dotcom_resolved.username);
    try std.testing.expectEqualStrings("gho_dotcom_existing", dotcom_resolved.token);

    // `git credential approve` (`storeGitCredential`) recognizes the token already in hosts.yml.
    try storeGitCredential(gpa, "microsoft.ghe.com", "cameron-taggart", "gho_headless_ghe_token");
}

test "loginOAuth skips web loopback and browser launch in headless SSH session" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);

    const SshMocks = struct {
        var browser_calls: usize = 0;

        fn postFormJson(alloc: Allocator, url: []const u8, _: []const u8) AuthError![]u8 {
            if (std.mem.eql(u8, "https://microsoft.ghe.com/login/device/code", url)) {
                return alloc.dupe(
                    u8,
                    "{\"device_code\":\"dev_ssh\",\"user_code\":\"48FC-EFA6\",\"verification_uri\":\"https://microsoft.ghe.com/login/device\",\"expires_in\":900,\"interval\":1}",
                );
            }
            if (std.mem.eql(u8, "https://microsoft.ghe.com/login/oauth/access_token", url)) {
                return alloc.dupe(u8, "{\"access_token\":\"gho_ssh_ghe_token\"}");
            }
            return error.AuthenticationFailed;
        }

        fn getJsonWithToken(alloc: Allocator, url: []const u8, token: []const u8) AuthError![]u8 {
            if (!std.mem.eql(u8, "https://api.microsoft.ghe.com/user", url)) return error.AuthenticationFailed;
            if (!std.mem.eql(u8, "gho_ssh_ghe_token", token)) return error.AuthenticationFailed;
            return alloc.dupe(u8, "{\"login\":\"cameron-taggart\"}");
        }

        fn openBrowser(_: Allocator, _: *Io.Writer, _: []const u8) AuthError!void {
            browser_calls += 1;
            return error.NoStorageAccess;
        }

        fn noSleep(_: u32) void {}
    };

    SshMocks.browser_calls = 0;

    secret_store_override = FakeStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;
    http_transport_override = .{
        .postFormJson = SshMocks.postFormJson,
        .getJsonWithToken = SshMocks.getJsonWithToken,
    };
    defer http_transport_override = null;
    browser_open_override = SshMocks.openBrowser;
    defer browser_open_override = null;
    poll_sleep_override = SshMocks.noSleep;
    defer poll_sleep_override = null;
    env_override_fn = struct {
        fn get(name: []const u8) ?[]const u8 {
            if (std.mem.eql(u8, name, "SSH_TTY")) return "/dev/pts/0";
            if (std.mem.eql(u8, name, "SSH_CONNECTION")) return "10.0.0.1 54321 10.0.0.2 22";
            return null;
        }
    }.get;
    defer env_override_fn = null;

    var stdout = Io.Writer.Allocating.init(gpa);
    defer stdout.deinit();
    var stderr = Io.Writer.Allocating.init(gpa);
    defer stderr.deinit();

    const code = try runLogin(gpa, .{
        .hostname = "microsoft.ghe.com",
        .mode = .auto,
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);
    // Neither webAppOAuthFlow nor deviceCodeOAuthFlow attempted to launch a browser.
    try std.testing.expectEqual(@as(usize, 0), SshMocks.browser_calls);
    try std.testing.expect(std.mem.indexOf(u8, stderr.written(), "127.0.0.1") == null);
    try std.testing.expect(std.mem.indexOf(u8, stderr.written(), "48FC-EFA6") != null);
}

test "saveUserCredential returns Locked and does not write plaintext hosts.yml when keyring is locked" {
    const gpa = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);

    const LockedStore = struct {
        fn get(_: Allocator, _: []const u8, _: []const u8) SecretError![]u8 {
            return error.Locked;
        }
        fn set(_: Allocator, _: []const u8, _: []const u8, _: []const u8) SecretError!void {
            return error.Locked;
        }
        fn delete(_: Allocator, _: []const u8, _: []const u8) SecretError!void {
            return error.Locked;
        }
        const store: SecretStore = .{
            .get = get,
            .set = set,
            .delete = delete,
        };
    };

    secret_store_override = LockedStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;

    try std.testing.expectError(
        error.Locked,
        saveUserCredential(gpa, "microsoft.ghe.com", "cameron-taggart", "gho_secret_token"),
    );

    const hosts_path = try std.fs.path.join(gpa, &.{ config_dir, hosts_filename });
    defer gpa.free(hosts_path);
    try std.testing.expect(readFileIfExists(gpa, hosts_path) == null);
}

test "getOrLoginRegistryCredential checks X-OAuth-Scopes, accepts fine-grained PATs, and reauthorizes on missing read:packages or --force" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);

    const hosts_yaml =
        \\github.com:
        \\    git_protocol: https
        \\    users:
        \\        cataggar:
        \\    user: cataggar
        \\
    ;
    try writePrivateFile(config_dir, hosts_filename, hosts_yaml);
    try FakeStore.set(gpa, "gh:github.com", "cataggar", "gho_no_pkg_scope");
    try FakeStore.set(gpa, "gh:github.com", "", "gho_no_pkg_scope");

    const MockRegistryHttp = struct {
        var oauth_calls: usize = 0;
        var get_user_calls: usize = 0;
        var saw_read_packages: bool = false;
        var saw_write_packages: bool = false;
        var fail_with_network_error: bool = false;

        fn postFormJson(alloc: Allocator, url: []const u8, body: []const u8) AuthError![]u8 {
            if (std.mem.eql(u8, "https://github.com/login/device/code", url)) {
                oauth_calls += 1;
                saw_read_packages = std.mem.indexOf(u8, body, "read%3Apackages") != null;
                saw_write_packages = std.mem.indexOf(u8, body, "write%3Apackages") != null;
                return alloc.dupe(
                    u8,
                    "{\"device_code\":\"dev_pkg\",\"user_code\":\"PKG1-2345\",\"verification_uri\":\"https://github.com/login/device\",\"expires_in\":900,\"interval\":1}",
                );
            }
            if (std.mem.eql(u8, "https://github.com/login/oauth/access_token", url)) {
                return alloc.dupe(u8, "{\"access_token\":\"gho_with_pkg_scope\"}");
            }
            return error.AuthenticationFailed;
        }

        fn getJsonWithToken(alloc: Allocator, _: []const u8, token: []const u8) AuthError![]u8 {
            if (std.mem.eql(u8, token, "gho_with_pkg_scope")) {
                return alloc.dupe(u8, "{\"login\":\"cataggar\"}");
            }
            return error.AuthenticationFailed;
        }

        fn getUserResponseWithToken(alloc: Allocator, url: []const u8, token: []const u8) AuthError!UserJsonResponse {
            get_user_calls += 1;
            if (fail_with_network_error) return error.NetworkFailure;
            if (!std.mem.eql(u8, "https://api.github.com/user", url)) return error.AuthenticationFailed;
            if (std.mem.eql(u8, token, "gho_no_pkg_scope")) {
                return .{
                    .body = try alloc.dupe(u8, "{\"login\":\"cataggar\"}"),
                    .oauth_scopes = try alloc.dupe(u8, "repo, read:org, gist, workflow"),
                };
            }
            if (std.mem.eql(u8, token, "gho_with_pkg_scope")) {
                return .{
                    .body = try alloc.dupe(u8, "{\"login\":\"cataggar\"}"),
                    .oauth_scopes = try alloc.dupe(u8, "repo, read:org, gist, workflow, read:packages, write:packages"),
                };
            }
            // GitHub App / Actions `ghs_` and fine-grained `github_pat_` tokens must never hit `/user`.
            return error.AuthenticationFailed;
        }

        fn openBrowser(_: Allocator, _: *Io.Writer, _: []const u8) AuthError!void {
            return error.NoStorageAccess;
        }

        fn noSleep(_: u32) void {}
    };

    MockRegistryHttp.oauth_calls = 0;
    MockRegistryHttp.get_user_calls = 0;
    MockRegistryHttp.saw_read_packages = false;
    MockRegistryHttp.saw_write_packages = false;
    MockRegistryHttp.fail_with_network_error = false;

    secret_store_override = FakeStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;
    http_transport_override = .{
        .postFormJson = MockRegistryHttp.postFormJson,
        .getJsonWithToken = MockRegistryHttp.getJsonWithToken,
        .getUserResponseWithToken = MockRegistryHttp.getUserResponseWithToken,
    };
    defer http_transport_override = null;
    browser_open_override = MockRegistryHttp.openBrowser;
    defer browser_open_override = null;
    poll_sleep_override = MockRegistryHttp.noSleep;
    defer poll_sleep_override = null;
    env_override_fn = struct {
        fn get(name: []const u8) ?[]const u8 {
            if (std.mem.eql(u8, name, "SSH_TTY")) return "/dev/pts/0";
            return null;
        }
    }.get;
    defer env_override_fn = null;

    // 1. Noninteractive lookup (`credential get`, `allow_interactive = false`) skips `GET /user` and returns the stored token offline.
    {
        var stderr = Io.Writer.Allocating.init(gpa);
        defer stderr.deinit();
        const cred = (try getOrLoginRegistryCredential(gpa, "github.com", null, false, false, &stderr.writer)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("cataggar", cred.username);
        try std.testing.expectEqualStrings("gho_no_pkg_scope", cred.token);
        try std.testing.expectEqual(@as(usize, 0), MockRegistryHttp.get_user_calls);
        try std.testing.expectEqual(@as(usize, 0), MockRegistryHttp.oauth_calls);
    }

    // 2. Interactive login (`force_login = false`) detects missing `read:packages` and reauthorizes with package scopes.
    {
        var stderr = Io.Writer.Allocating.init(gpa);
        defer stderr.deinit();
        const cred = (try getOrLoginRegistryCredential(gpa, "github.com", null, true, false, &stderr.writer)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("cataggar", cred.username);
        try std.testing.expectEqualStrings("gho_with_pkg_scope", cred.token);
        try std.testing.expectEqual(@as(usize, 1), MockRegistryHttp.get_user_calls);
        try std.testing.expectEqual(@as(usize, 1), MockRegistryHttp.oauth_calls);
        try std.testing.expect(MockRegistryHttp.saw_read_packages);
        try std.testing.expect(MockRegistryHttp.saw_write_packages);
    }

    // 3. Subsequent interactive login (`force_login = false`) reuses the scoped token without re-prompting.
    {
        var stderr = Io.Writer.Allocating.init(gpa);
        defer stderr.deinit();
        const cred = (try getOrLoginRegistryCredential(gpa, "github.com", null, true, false, &stderr.writer)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("gho_with_pkg_scope", cred.token);
        try std.testing.expectEqual(@as(usize, 2), MockRegistryHttp.get_user_calls);
        try std.testing.expectEqual(@as(usize, 1), MockRegistryHttp.oauth_calls);
    }

    // 4. `force_login = true` triggers fresh OAuth with `registry_oauth_scopes` even when valid token is cached.
    {
        var stderr = Io.Writer.Allocating.init(gpa);
        defer stderr.deinit();
        const cred = (try getOrLoginRegistryCredential(gpa, "github.com", null, true, true, &stderr.writer)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("gho_with_pkg_scope", cred.token);
        try std.testing.expectEqual(@as(usize, 2), MockRegistryHttp.oauth_calls);
    }

    // 5. Fine-grained `github_pat_` and GitHub App / Actions `ghs_` tokens skip `GET /user` and are accepted immediately.
    for ([_][]const u8{ "github_pat_finegrained", "ghs_installation_token" }) |special_tok| {
        try FakeStore.set(gpa, "gh:github.com", "cataggar", special_tok);
        try FakeStore.set(gpa, "gh:github.com", "", special_tok);
        const before_user_calls = MockRegistryHttp.get_user_calls;

        var stderr = Io.Writer.Allocating.init(gpa);
        defer stderr.deinit();
        const cred = (try getOrLoginRegistryCredential(gpa, "github.com", null, true, false, &stderr.writer)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings(special_tok, cred.token);
        try std.testing.expectEqual(before_user_calls, MockRegistryHttp.get_user_calls);
        try std.testing.expectEqual(@as(usize, 2), MockRegistryHttp.oauth_calls);
    }

    // 6. Transient `NetworkFailure` (e.g. GitHub API 5xx/429/offline) during non-forced interactive lookup preserves stored token.
    try FakeStore.set(gpa, "gh:github.com", "cataggar", "gho_with_pkg_scope");
    try FakeStore.set(gpa, "gh:github.com", "", "gho_with_pkg_scope");
    MockRegistryHttp.fail_with_network_error = true;
    {
        var stderr = Io.Writer.Allocating.init(gpa);
        defer stderr.deinit();
        const cred = (try getOrLoginRegistryCredential(gpa, "github.com", null, true, false, &stderr.writer)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("gho_with_pkg_scope", cred.token);
        try std.testing.expectEqual(@as(usize, 2), MockRegistryHttp.oauth_calls);
    }
}

test "liveGetUserResponseWithToken maps 5xx and 429 to NetworkFailure, 401 to AuthenticationFailed, and avoids double-free on truncated stream" {
    const gpa = std.testing.allocator;
    const io = Io.Threaded.global_single_threaded.io();

    var address: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(0) };
    var server = try Io.net.IpAddress.listen(&address, io, .{ .reuse_address = true });
    defer server.deinit(io);

    const port = server.socket.address.getPort();
    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/user", .{port});
    defer gpa.free(url);

    const ServerThread = struct {
        fn serve(srv: *Io.net.Server) void {
            const thread_io = Io.Threaded.global_single_threaded.io();
            const responses = [_][]const u8{
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                // Advertise a 32-byte chunk ("20\r\n") and close mid-chunk after 8 bytes to trigger streamRemaining failure!
                "HTTP/1.1 200 OK\r\nX-OAuth-Scopes: read:packages\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n20\r\n{\"login\"",
            };
            for (responses) |raw_resp| {
                var stream = srv.accept(thread_io) catch return;
                defer stream.socket.close(thread_io);

                var read_buf: [2048]u8 = undefined;
                var reader = stream.reader(thread_io, &read_buf);
                while (true) {
                    const line = reader.interface.takeDelimiterExclusive('\n') catch break;
                    if (std.mem.trimEnd(u8, line, "\r").len == 0) break;
                }

                var write_buf: [512]u8 = undefined;
                var writer = stream.writer(thread_io, &write_buf);
                writer.interface.writeAll(raw_resp) catch {};
                writer.interface.flush() catch {};
            }
        }
    };

    const thread = try std.Thread.spawn(.{}, ServerThread.serve, .{&server});
    defer thread.join();

    // 1. HTTP 500 -> error.NetworkFailure (not AuthenticationFailed)
    try std.testing.expectError(
        error.NetworkFailure,
        liveGetUserResponseWithToken(gpa, url, "gho_test"),
    );

    // 2. HTTP 429 -> error.NetworkFailure (not AuthenticationFailed)
    try std.testing.expectError(
        error.NetworkFailure,
        liveGetUserResponseWithToken(gpa, url, "gho_test"),
    );

    // 3. HTTP 401 -> error.AuthenticationFailed
    try std.testing.expectError(
        error.AuthenticationFailed,
        liveGetUserResponseWithToken(gpa, url, "gho_test"),
    );

    // 4. Truncated HTTP 200 chunked stream -> error.NetworkFailure with single errdefer body_writer.deinit() (no double-free or leak)
    try std.testing.expectError(
        error.NetworkFailure,
        liveGetUserResponseWithToken(gpa, url, "gho_test"),
    );
}

test "lookupStoredKeyringCredential ignores GH_TOKEN, plaintext hosts.yml tokens, and synthetic usernames" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(Io.Threaded.global_single_threaded.io(), &root_buf);
    const config_dir = try std.fs.path.join(gpa, &.{ root_buf[0..root_len], "gh" });
    defer gpa.free(config_dir);

    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    secret_store_override = FakeStore.store;
    defer secret_store_override = null;
    gh_config_dir_override = config_dir;
    defer gh_config_dir_override = null;
    env_override_fn = struct {
        fn get(name: []const u8) ?[]const u8 {
            if (std.mem.eql(u8, name, "GH_TOKEN")) return "ghp_shadow_env_token";
            if (std.mem.eql(u8, name, "GITHUB_TOKEN")) return "ghp_shadow_github_token";
            return null;
        }
    }.get;
    defer env_override_fn = null;

    // 1. Without hosts.yml, an anonymous `""` mirror slot must NOT synthesize `x-access-token`, and GH_TOKEN is ignored.
    try FakeStore.set(gpa, "gh:github.com", "", "gho_anonymous_mirror");
    try std.testing.expect((try lookupStoredKeyringCredential(gpa, "github.com", null)) == null);

    // 2. Plaintext-only `hosts.yml` token (no keyring entry for `bob`, even if `active_user` is missing) is NOT returned.
    FakeStore.reset(gpa);
    try writePrivateFile(config_dir, hosts_filename,
        \\github.com:
        \\    git_protocol: https
        \\    users:
        \\        Alice:
        \\            oauth_token: gho_plaintext_only
        \\    user: Alice
        \\    oauth_token: gho_plaintext_only
        \\
    );
    try std.testing.expect((try lookupStoredKeyringCredential(gpa, "github.com", null)) == null);
    try std.testing.expect((try lookupStoredKeyringCredential(gpa, "github.com", "alice")) == null);

    // 3. Keyring-backed token for `Alice` (and case-insensitive `alice`) succeeds even while `GH_TOKEN=ghp_...` is set!
    try FakeStore.set(gpa, "gh:github.com", "Alice", "gho_keyring_secret");
    {
        const cred = (try lookupStoredKeyringCredential(gpa, "github.com", null)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("Alice", cred.username);
        try std.testing.expectEqualStrings("gho_keyring_secret", cred.token);
        try std.testing.expect(!cred.from_env);
        try std.testing.expect(cred.stored_in_keyring);
    }
    {
        const cred = (try lookupStoredKeyringCredential(gpa, "github.com", "alice")).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("Alice", cred.username);
        try std.testing.expectEqualStrings("gho_keyring_secret", cred.token);
    }
}

test "null_backend (--disable) returns NoStorageAccess / exit 4 across import, export, login, and lookup without wiping hosts.yml" {
    const gpa = std.testing.allocator;
    const prev_backend = keyring_zig.currentBackend();
    defer keyring_zig.setDefaultBackend(prev_backend) catch {};
    try keyring_zig.setDefaultBackend(.null_backend);

    try std.testing.expectError(error.NoStorageAccess, liveSecretGet(gpa, "gh:github.com", "alice"));
    try std.testing.expectError(error.NoStorageAccess, liveSecretSet(gpa, "gh:github.com", "alice", "gho_tok"));
    try std.testing.expectError(error.NoStorageAccess, liveSecretDelete(gpa, "gh:github.com", "alice"));

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-config" });
    defer gpa.free(config_dir);
    const export_dir = try std.fs.path.join(gpa, &.{ root, "gh-export" });
    defer gpa.free(export_dir);

    const initial_hosts =
        \\github.com:
        \\    git_protocol: https
        \\    users:
        \\        alice:
        \\            oauth_token: gho_keep_plaintext_safe
        \\    user: alice
        \\    oauth_token: gho_keep_plaintext_safe
        \\
    ;
    try writePrivateFile(config_dir, hosts_filename, initial_hosts);

    setTestOverrides(null, config_dir);
    defer setTestOverrides(null, null);
    env_override_fn = struct {
        fn get(_: []const u8) ?[]const u8 {
            return null;
        }
    }.get;
    defer env_override_fn = null;

    var empty_in = Io.Reader.fixed("");
    var out = Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var err_out = Io.Writer.Allocating.init(gpa);
    defer err_out.deinit();

    // 1. `gh import` must return exit 4 and NOT scrub plaintext oauth_token from hosts.yml!
    try std.testing.expectEqual(@as(u8, 4), try runImport(gpa, null, &empty_in, &out.writer, &err_out.writer));

    // 2. `gh export` must return exit 4 and NOT export hosts.yml to export_dir!
    out.clearRetainingCapacity();
    err_out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 4), try runExport(gpa, export_dir, &out.writer, &err_out.writer));
    const exported_path = try std.fs.path.join(gpa, &.{ export_dir, hosts_filename });
    defer gpa.free(exported_path);
    try std.testing.expect(readFileIfExists(gpa, exported_path) == null);

    // 3. `gh login` must return exit 4 without modifying hosts.yml!
    out.clearRetainingCapacity();
    err_out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 4), try runLogin(gpa, .{ .hostname = "github.com", .mode = .device }, &out.writer, &err_out.writer));

    // 4. `saveUserCredential`, `lookupStoredCredential`, and `eraseStoredCredential` return NoStorageAccess!
    try std.testing.expectError(error.NoStorageAccess, saveUserCredential(gpa, "github.com", "alice", "gho_new"));
    try std.testing.expectError(error.NoStorageAccess, lookupStoredCredential(gpa, "github.com", null));
    try std.testing.expectError(error.NoStorageAccess, eraseStoredCredential(gpa, "github.com", null));

    const hosts_path = try std.fs.path.join(gpa, &.{ config_dir, hosts_filename });
    defer gpa.free(hosts_path);
    const after_hosts = readFileIfExists(gpa, hosts_path).?;
    defer gpa.free(after_hosts);
    try std.testing.expectEqualStrings(initial_hosts, after_hosts);
}

test "normalizeHostnameAlloc and formatHostsYaml reject control bytes, colons, and YAML injection" {
    const gpa = std.testing.allocator;

    for ([_][]const u8{
        "github.com\n    oauth_token: evil",
        "github.com\x00evil",
        "github.com\x1bevil",
        "github.com\x7f",
        "github.com:notaport",
        "github.com:",
        "github.com:443:80",
        "[::1]",
        "javascript:alert(1)",
        "ftp://github.com",
    }) |bad_host| {
        try std.testing.expectError(error.InvalidHostname, normalizeHostnameAlloc(gpa, bad_host));
    }

    var bad_user_host = HostConfig{ .hostname = "github.com", .active_user = "alice\n    oauth_token: evil" };
    defer bad_user_host.users.deinit(gpa);
    try bad_user_host.users.append(gpa, .{ .username = "alice\n    oauth_token: evil", .oauth_token = "gho_ok" });
    try std.testing.expectError(error.InvalidHostsYaml, formatHostsYaml(gpa, &.{bad_user_host}, .plaintext));

    var bad_tok_host = HostConfig{ .hostname = "github.com", .active_user = "alice" };
    defer bad_tok_host.users.deinit(gpa);
    try bad_tok_host.users.append(gpa, .{ .username = "alice", .oauth_token = "gho_ok\r\nevil.com:\n    oauth_token: injected" });
    try std.testing.expectError(error.InvalidHostsYaml, formatHostsYaml(gpa, &.{bad_tok_host}, .plaintext));

    var nul_tok_host = HostConfig{ .hostname = "github.com", .active_user = "alice" };
    defer nul_tok_host.users.deinit(gpa);
    try nul_tok_host.users.append(gpa, .{ .username = "alice", .oauth_token = "gho_ok\x00injected" });
    try std.testing.expectError(error.InvalidHostsYaml, formatHostsYaml(gpa, &.{nul_tok_host}, .plaintext));

    // Bounded stdin rejects streams exceeding max_bytes cleanly.
    var oversized = Io.Reader.fixed("github.com:\n    user: alice\n");
    var stderr = Io.Writer.Allocating.init(gpa);
    defer stderr.deinit();
    try std.testing.expect((try readBoundedImportStdin(gpa, &oversized, 8, &stderr.writer)) == null);
}

test "liveGetJsonWithToken and livePostFormJson reject HTTP 302 redirects" {
    const gpa = std.testing.allocator;
    const io = Io.Threaded.global_single_threaded.io();

    var address: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(0) };
    var server = try Io.net.IpAddress.listen(&address, io, .{ .reuse_address = true });
    defer server.deinit(io);

    const port = server.socket.address.getPort();
    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/api", .{port});
    defer gpa.free(url);

    const ServerThread = struct {
        fn serve(srv: *Io.net.Server, bound_port: u16) void {
            const thread_io = Io.Threaded.global_single_threaded.io();
            var redirect_buf: [256]u8 = undefined;
            const redirect_resp = std.fmt.bufPrint(
                &redirect_buf,
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{d}/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                .{bound_port},
            ) catch return;
            for (0..2) |_| {
                var stream = srv.accept(thread_io) catch return;
                defer stream.socket.close(thread_io);

                var read_buf: [2048]u8 = undefined;
                var reader = stream.reader(thread_io, &read_buf);
                while (true) {
                    const line = reader.interface.takeDelimiterExclusive('\n') catch break;
                    if (std.mem.trimEnd(u8, line, "\r").len == 0) break;
                }

                var write_buf: [512]u8 = undefined;
                var writer = stream.writer(thread_io, &write_buf);
                writer.interface.writeAll(redirect_resp) catch {};
                writer.interface.flush() catch {};
            }
        }
    };

    const thread = try std.Thread.spawn(.{}, ServerThread.serve, .{ &server, port });
    defer thread.join();

    try std.testing.expectError(error.NetworkFailure, liveGetJsonWithToken(gpa, url, "gho_secret"));
    try std.testing.expectError(error.NetworkFailure, livePostFormJson(gpa, url, "client_id=abc"));
}

test "parseRfc3339EpochSeconds, formatRfc3339Utc, and refreshable JSON codecs round-trip" {
    const gpa = std.testing.allocator;

    // 1. RFC 3339 parsing & formatting across UTC, fractional nanos, timezone offsets, and leap days.
    try std.testing.expectEqual(@as(?i64, 0), parseRfc3339EpochSeconds("1970-01-01T00:00:00Z"));
    try std.testing.expectEqual(@as(?i64, 1797810609), parseRfc3339EpochSeconds("2026-12-20T23:50:09Z"));
    try std.testing.expectEqual(@as(?i64, 1797810609), parseRfc3339EpochSeconds("2026-12-20T23:50:09.987654321Z"));
    try std.testing.expectEqual(@as(?i64, 1797810609), parseRfc3339EpochSeconds("2026-12-20T17:50:09-06:00"));
    try std.testing.expectEqual(@as(?i64, 1797810609), parseRfc3339EpochSeconds("2026-12-21T01:50:09+02:00"));
    try std.testing.expect(parseRfc3339EpochSeconds("2024-02-29T12:00:00Z") != null);
    try std.testing.expectEqual(@as(?i64, null), parseRfc3339EpochSeconds("2026-02-29T12:00:00Z"));
    try std.testing.expectEqual(@as(?i64, null), parseRfc3339EpochSeconds("not-a-timestamp"));
    try std.testing.expectEqual(@as(?i64, null), parseRfc3339EpochSeconds("2026-12-20T23:50:09"));

    var iso_buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("2026-12-20T23:50:09Z", formatRfc3339Utc(1797810609, &iso_buf));

    // 2. Refreshable JSON encode/decode matching `gh`'s `refreshableTokenRecord`.
    const orig: RefreshableTokenRecord = .{
        .access_token = "gho_access_1",
        .refresh_token = "ghr_refresh_1",
        .expires_in = 28800,
        .refresh_token_expires_in = 15897600,
        .expires_at = 1797810609,
        .refresh_token_expires_at = 1813506609,
    };
    const json = try formatRefreshableJson(gpa, orig);
    defer gpa.free(json);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"access_token\":\"gho_access_1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"refresh_token\":\"ghr_refresh_1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"expires_at\":\"2026-12-20T23:50:09Z\"") != null);

    const decoded = try parseRefreshableJson(gpa, json);
    defer decoded.deinit(gpa);
    try std.testing.expectEqualStrings("gho_access_1", decoded.access_token);
    try std.testing.expectEqualStrings("ghr_refresh_1", decoded.refresh_token);
    try std.testing.expectEqual(@as(?i64, 28800), decoded.expires_in);
    try std.testing.expectEqual(@as(?i64, 15897600), decoded.refresh_token_expires_in);
    try std.testing.expectEqual(@as(?i64, 1797810609), decoded.expires_at);
    try std.testing.expectEqual(@as(?i64, 1813506609), decoded.refresh_token_expires_at);

    try std.testing.expectError(error.InvalidRefreshableRecord, parseRefreshableJson(gpa, "{\"access_token\":\"gho_only\"}"));
    try std.testing.expectError(error.InvalidRefreshableRecord, parseRefreshableJson(gpa, "not-json"));
}

test "parseHostsYaml and formatHostsYaml round-trip nested refreshable_oauth_token and omit host oauth_token" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const yaml_in =
        \\example.ghe.com:
        \\    git_protocol: https
        \\    users:
        \\        alice:
        \\            refreshable_oauth_token:
        \\                access_token: gho_ent_access
        \\                refresh_token: ghr_ent_refresh
        \\                expires_in: 28800
        \\                expires_at: 2026-12-20T23:50:09Z
        \\                refresh_token_expires_in: 15897600
        \\                refresh_token_expires_at: 2027-06-20T15:50:09Z
        \\        backup:
        \\            oauth_token: gho_backup_static
        \\    user: alice
        \\
    ;
    const parsed = try parseHostsYaml(a, yaml_in);
    try std.testing.expectEqual(@as(usize, 1), parsed.items.len);
    const host = parsed.items[0];
    try std.testing.expectEqualStrings("example.ghe.com", host.hostname);
    try std.testing.expectEqual(@as(usize, 2), host.users.items.len);
    const rec = host.users.items[0].refreshable_oauth_token.?;
    try std.testing.expectEqualStrings("gho_ent_access", rec.access_token);
    try std.testing.expectEqualStrings("ghr_ent_refresh", rec.refresh_token);
    try std.testing.expectEqual(@as(?i64, 28800), rec.expires_in);
    try std.testing.expectEqual(@as(?i64, 1797810609), rec.expires_at);
    try std.testing.expectEqualStrings("gho_backup_static", host.users.items[1].oauth_token.?);

    const plaintext = try formatHostsYaml(a, parsed.items, .plaintext);
    try std.testing.expect(std.mem.indexOf(u8, plaintext, "refreshable_oauth_token:\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, plaintext, "access_token: gho_ent_access\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, plaintext, "refresh_token: ghr_ent_refresh\n") != null);
    // Active user is refreshable -> no host-level `    oauth_token:`.
    try std.testing.expect(std.mem.indexOf(u8, plaintext, "\n    oauth_token:") == null);

    const keyring_only = try formatHostsYaml(a, parsed.items, .keyring);
    try std.testing.expect(std.mem.indexOf(u8, keyring_only, "refreshable_oauth_token") == null);
    try std.testing.expect(std.mem.indexOf(u8, keyring_only, "gho_ent_access") == null);
    try std.testing.expect(std.mem.indexOf(u8, keyring_only, "gho_backup_static") == null);
}

test "saveRefreshableUserCredential enforces mutual exclusivity, storeGitCredential preserves refreshable slot, and erase clears both" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-cfg" });
    defer gpa.free(config_dir);
    const state_dir = try std.fs.path.join(gpa, &.{ root, "gh-state" });
    defer gpa.free(state_dir);

    setTestOverrides(FakeStore.store, config_dir);
    defer setTestOverrides(null, null);
    setRefreshTestOverrides(state_dir, struct {
        fn now() i64 {
            return 1797800000;
        }
    }.now, null);

    // 1. Seed a legacy non-expiring credential, then save a refreshable credential -> legacy slots purged!
    try std.testing.expect(try saveUserCredential(gpa, "example.ghe.com", "alice", "gho_old_legacy"));
    const saved_ref = try saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_ref_at_1",
        .refresh_token = "ghr_ref_rt_1",
        .expires_in = 28800,
        .expires_at = 1797828800,
    });
    try std.testing.expect(saved_ref);
    try std.testing.expectError(error.EntryNotFound, FakeStore.get(gpa, "gh:example.ghe.com", "alice"));
    try std.testing.expectError(error.EntryNotFound, FakeStore.get(gpa, "gh:example.ghe.com", ""));
    const raw_ref = try FakeStore.get(gpa, "gh:_refreshable:example.ghe.com", "alice");
    defer gpa.free(raw_ref);
    try std.testing.expect(std.mem.indexOf(u8, raw_ref, "ghr_ref_rt_1") != null);

    // 2. `storeGitCredential` receiving either the matching OR an older stale access token MUST preserve `gh:_refreshable:<host>`!
    try storeGitCredential(gpa, "example.ghe.com", "alice", "gho_ref_at_1");
    try storeGitCredential(gpa, "example.ghe.com", "alice", "gho_stale_pre_rotation");
    try std.testing.expectError(error.EntryNotFound, FakeStore.get(gpa, "gh:example.ghe.com", "alice"));
    const still_ref = try FakeStore.get(gpa, "gh:_refreshable:example.ghe.com", "alice");
    defer gpa.free(still_ref);
    try std.testing.expect(std.mem.indexOf(u8, still_ref, "ghr_ref_rt_1") != null);

    // 2b. `eraseGitCredential` with a stale rejected password leaves the newer refreshable record intact.
    try std.testing.expect(!try eraseGitCredential(gpa, "example.ghe.com", "alice", "gho_stale_pre_rotation"));
    const still_ref2 = try FakeStore.get(gpa, "gh:_refreshable:example.ghe.com", "alice");
    defer gpa.free(still_ref2);
    try std.testing.expect(std.mem.indexOf(u8, still_ref2, "ghr_ref_rt_1") != null);

    // 3. Saving a non-expiring credential purges `gh:_refreshable:<host>` so both forms never coexist.
    try std.testing.expect(try saveUserCredential(gpa, "example.ghe.com", "alice", "gho_new_static"));
    try std.testing.expectError(error.EntryNotFound, FakeStore.get(gpa, "gh:_refreshable:example.ghe.com", "alice"));

    // 4. Saving refreshable again and calling `eraseStoredCredential` removes `gh:_refreshable:<host>`.
    _ = try saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_ref_at_2",
        .refresh_token = "ghr_ref_rt_2",
        .expires_in = 28800,
        .expires_at = 1797828800,
    });
    try std.testing.expect(try eraseStoredCredential(gpa, "example.ghe.com", null));
    try std.testing.expectError(error.EntryNotFound, FakeStore.get(gpa, "gh:_refreshable:example.ghe.com", "alice"));
}

test "refreshable lookup auto-refreshes within leeway, handles peer rotation, lock timeout, RFC 6749 retention, and bad_refresh_token" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-cfg" });
    defer gpa.free(config_dir);
    const state_dir = try std.fs.path.join(gpa, &.{ root, "gh-state" });
    defer gpa.free(state_dir);

    const MockRefresh = struct {
        var now_ts: i64 = 1797800000;
        var post_calls: usize = 0;
        var mode: enum { rotate, omit_rt, bad_rt, net_fail, bad_rt_peer_rotated } = .rotate;
        var lock_outcome: RefreshLockOutcome = .acquired;
        var peer_refresh_on_lock: bool = false;

        fn nowFn() i64 {
            return now_ts;
        }

        fn lockFn(_: []const u8) RefreshLockOutcome {
            if (peer_refresh_on_lock) {
                peer_refresh_on_lock = false;
                const fresh_json =
                    "{\"access_token\":\"gho_peer_refreshed\",\"refresh_token\":\"ghr_peer_rt\",\"expires_in\":28800,\"expires_at\":\"2026-12-21T08:00:00Z\"}";
                FakeStore.set(gpa, "gh:_refreshable:example.ghe.com", "alice", fresh_json) catch {};
            }
            return lock_outcome;
        }

        fn postFormJson(alloc: Allocator, url: []const u8, body: []const u8) AuthError![]u8 {
            post_calls += 1;
            if (!std.mem.eql(u8, "https://example.ghe.com/login/oauth/access_token", url)) return error.AuthenticationFailed;
            if (std.mem.indexOf(u8, body, "grant_type=refresh_token") == null) return error.AuthenticationFailed;
            return switch (mode) {
                .rotate => alloc.dupe(
                    u8,
                    "{\"access_token\":\"gho_rotated_2\",\"refresh_token\":\"ghr_rotated_2\",\"expires_in\":28800,\"refresh_token_expires_in\":15897600}",
                ),
                .omit_rt => alloc.dupe(
                    u8,
                    "{\"access_token\":\"gho_rotated_3\",\"expires_in\":28800}",
                ),
                .bad_rt => alloc.dupe(
                    u8,
                    "{\"error\":\"bad_refresh_token\",\"error_description\":\"The refresh token passed is incorrect or expired.\"}",
                ),
                .bad_rt_peer_rotated => blk: {
                    const peer_json =
                        "{\"access_token\":\"gho_peer_won_race\",\"refresh_token\":\"ghr_peer_won_rt\",\"expires_in\":28800,\"expires_at\":\"2026-12-21T08:00:00Z\"}";
                    FakeStore.set(gpa, "gh:_refreshable:example.ghe.com", "alice", peer_json) catch {};
                    break :blk alloc.dupe(u8, "{\"error\":\"invalid_grant\"}");
                },
                .net_fail => error.NetworkFailure,
            };
        }

        fn getJsonWithToken(_: Allocator, _: []const u8, _: []const u8) AuthError![]u8 {
            return error.AuthenticationFailed;
        }
    };

    setTestOverrides(FakeStore.store, config_dir);
    defer setTestOverrides(null, null);
    setRefreshTestOverrides(state_dir, MockRefresh.nowFn, MockRefresh.lockFn);
    setHttpTransportTestOverride(.{
        .postFormJson = MockRefresh.postFormJson,
        .getJsonWithToken = MockRefresh.getJsonWithToken,
    });
    defer setHttpTransportTestOverride(null);

    // Seed two users so we can verify bad_refresh_token only deletes the target user.
    _ = try saveUserCredential(gpa, "example.ghe.com", "otheruser", "gho_other_keep");
    _ = try saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_initial_1",
        .refresh_token = "ghr_initial_1",
        .expires_in = 28800,
        .expires_at = MockRefresh.now_ts + 3600, // 1h remaining (> 10m leeway)
    });

    // 1. Fresh token (>10m left) -> 0 HTTP calls.
    MockRefresh.post_calls = 0;
    {
        const cred = (try lookupStoredCredential(gpa, "example.ghe.com", null)).?;
        defer cred.deinit(gpa);
        try std.testing.expect(cred.refreshable);
        try std.testing.expectEqualStrings("gho_initial_1", cred.token);
        try std.testing.expectEqual(@as(usize, 0), MockRefresh.post_calls);
    }

    // 2. Inside 10m leeway, peer already refreshed while waiting on lock -> 0 HTTP calls!
    MockRefresh.now_ts += 3600 - 300; // 5m remaining
    MockRefresh.peer_refresh_on_lock = true;
    {
        const cred = (try lookupStoredCredential(gpa, "example.ghe.com", null)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("gho_peer_refreshed", cred.token);
        try std.testing.expectEqual(@as(usize, 0), MockRefresh.post_calls);
    }

    // 3. Lock timeout with >2m remaining -> skips exchange and returns valid current token.
    _ = try saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_timeout_still_valid",
        .refresh_token = "ghr_timeout_rt",
        .expires_in = 28800,
        .expires_at = MockRefresh.now_ts + 300, // 5m remaining (> 2m lockTimeoutRefreshLeeway)
    });
    MockRefresh.lock_outcome = .timed_out;
    {
        const cred = (try lookupStoredCredential(gpa, "example.ghe.com", null)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("gho_timeout_still_valid", cred.token);
        try std.testing.expectEqual(@as(usize, 0), MockRefresh.post_calls);
    }
    MockRefresh.lock_outcome = .acquired;

    // 4. Normal rotation persists new access_token & refresh_token back to keyring.
    MockRefresh.mode = .rotate;
    {
        const cred = (try lookupStoredCredential(gpa, "example.ghe.com", null)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("gho_rotated_2", cred.token);
        try std.testing.expectEqual(@as(usize, 1), MockRefresh.post_calls);
        try std.testing.expectEqual(@as(?i64, MockRefresh.now_ts + 28800), cred.expires_at);
    }

    // 5. Server omits refresh_token -> RFC 6749 retains `ghr_rotated_2`.
    MockRefresh.now_ts += 28800 - 60;
    MockRefresh.mode = .omit_rt;
    {
        const cred = (try lookupStoredCredential(gpa, "example.ghe.com", null)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("gho_rotated_3", cred.token);
        const stored = try FakeStore.get(gpa, "gh:_refreshable:example.ghe.com", "alice");
        defer gpa.free(stored);
        const rec = try parseRefreshableJson(gpa, stored);
        defer rec.deinit(gpa);
        try std.testing.expectEqualStrings("ghr_rotated_2", rec.refresh_token);
    }

    // 6. Transient NetworkFailure while now < expires_at returns existing valid token; once >= expires_at propagates error.
    MockRefresh.now_ts += 28800 - 120; // 2m remaining
    MockRefresh.mode = .net_fail;
    {
        const cred = (try lookupStoredCredential(gpa, "example.ghe.com", null)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("gho_rotated_3", cred.token);
    }
    MockRefresh.now_ts += 300; // past expires_at
    try std.testing.expectError(error.NetworkFailure, lookupStoredCredential(gpa, "example.ghe.com", null));

    // 7. Peer rotated under a different state dir -> adopted even when `lock.isHeld()` is true!
    MockRefresh.lock_outcome = .acquired;
    MockRefresh.mode = .bad_rt_peer_rotated;
    {
        const cred = (try lookupStoredCredential(gpa, "example.ghe.com", null)).?;
        defer cred.deinit(gpa);
        try std.testing.expectEqualStrings("gho_peer_won_race", cred.token);
    }

    // 8. Locked (`lock_held`) + `bad_refresh_token` -> deletes only `alice`, preserves `otheruser`, returns RefreshTokenExpired!
    _ = try saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_dead",
        .refresh_token = "ghr_dead",
        .expires_in = 28800,
        .expires_at = MockRefresh.now_ts - 10,
    });
    MockRefresh.lock_outcome = .acquired;
    MockRefresh.mode = .bad_rt;
    try std.testing.expectError(error.RefreshTokenExpired, lookupStoredCredential(gpa, "example.ghe.com", null));
    try std.testing.expectError(error.EntryNotFound, FakeStore.get(gpa, "gh:_refreshable:example.ghe.com", "alice"));
    const other = (try lookupStoredCredential(gpa, "example.ghe.com", "otheruser")).?;
    defer other.deinit(gpa);
    try std.testing.expectEqualStrings("gho_other_keep", other.token);
}

test "loginOAuth --expiring sends offline_access and stores refreshable credentials; export/import and diagnose handle refreshable accounts" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-cfg" });
    defer gpa.free(config_dir);
    const state_dir = try std.fs.path.join(gpa, &.{ root, "gh-state" });
    defer gpa.free(state_dir);
    const export_default_dir = try std.fs.path.join(gpa, &.{ root, "exp-default" });
    defer gpa.free(export_default_dir);
    const export_full_dir = try std.fs.path.join(gpa, &.{ root, "exp-full" });
    defer gpa.free(export_full_dir);

    const LoginMocks = struct {
        var now_ts: i64 = 1797800000;
        var saw_offline_access: bool = false;
        var refresh_calls: usize = 0;

        fn nowFn() i64 {
            return now_ts;
        }

        fn postFormJson(alloc: Allocator, url: []const u8, body: []const u8) AuthError![]u8 {
            if (std.mem.endsWith(u8, url, "/login/device/code")) {
                saw_offline_access = std.mem.indexOf(u8, body, "offline_access") != null;
                return alloc.dupe(
                    u8,
                    "{\"device_code\":\"dev_ref\",\"user_code\":\"ABCD-1234\",\"verification_uri\":\"https://example.ghe.com/login/device\",\"expires_in\":900,\"interval\":1}",
                );
            }
            if (std.mem.indexOf(u8, body, "grant_type=refresh_token") != null) {
                refresh_calls += 1;
                return alloc.dupe(
                    u8,
                    "{\"access_token\":\"gho_export_refreshed\",\"refresh_token\":\"ghr_export_refreshed\",\"expires_in\":28800,\"refresh_token_expires_in\":15897600}",
                );
            }
            return alloc.dupe(
                u8,
                "{\"access_token\":\"gho_login_exp\",\"refresh_token\":\"ghr_login_exp\",\"expires_in\":28800,\"refresh_token_expires_in\":15897600}",
            );
        }

        fn getJsonWithToken(alloc: Allocator, url: []const u8, _: []const u8) AuthError![]u8 {
            if (!std.mem.eql(u8, "https://api.example.ghe.com/user", url)) return error.AuthenticationFailed;
            return alloc.dupe(u8, "{\"login\":\"alice\"}");
        }

        fn openBrowser(_: Allocator, _: *Io.Writer, _: []const u8) AuthError!void {}

        fn noSleep(_: u32) void {}
    };

    LoginMocks.saw_offline_access = false;
    LoginMocks.refresh_calls = 0;

    setTestOverrides(FakeStore.store, config_dir);
    defer setTestOverrides(null, null);
    setRefreshTestOverrides(state_dir, LoginMocks.nowFn, null);
    setHttpTransportTestOverride(.{
        .postFormJson = LoginMocks.postFormJson,
        .getJsonWithToken = LoginMocks.getJsonWithToken,
    });
    defer setHttpTransportTestOverride(null);
    browser_open_override = LoginMocks.openBrowser;
    defer browser_open_override = null;
    poll_sleep_override = LoginMocks.noSleep;
    defer poll_sleep_override = null;

    var stdout = Io.Writer.Allocating.init(gpa);
    defer stdout.deinit();
    var stderr = Io.Writer.Allocating.init(gpa);
    defer stderr.deinit();

    // 1. `keyring gh login -h example.ghe.com --device --expiring`
    const login_code = try runLogin(gpa, .{
        .hostname = "example.ghe.com",
        .mode = .device,
        .expiring = true,
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), login_code);
    try std.testing.expect(LoginMocks.saw_offline_access);
    try std.testing.expect(std.mem.indexOf(u8, stdout.written(), "refreshable, expires ") != null);
    try std.testing.expectError(error.EntryNotFound, FakeStore.get(gpa, "gh:example.ghe.com", "alice"));

    // 2. `diagnoseHosts` reports refreshable expiry without calling HTTP.
    stdout.clearRetainingCapacity();
    try diagnoseHosts(gpa, &stdout.writer);
    try std.testing.expect(std.mem.indexOf(u8, stdout.written(), "gh host example.ghe.com: active user alice (token: refreshable, expires ") != null);
    try std.testing.expectEqual(@as(usize, 0), LoginMocks.refresh_calls);

    // 3a. Refuses to export onto the active GH config directory (would overwrite active hosts.yml).
    stdout.clearRetainingCapacity();
    stderr.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 2), try runExportWithOptions(gpa, .{
        .dir = config_dir,
        .include_refresh_tokens = false,
    }, &stdout.writer, &stderr.writer));
    try std.testing.expect(std.mem.indexOf(u8, stderr.written(), "refusing to overwrite active GitHub CLI config") != null);

    // 3. Advance clock into 10m leeway -> default `gh export` refreshes and exports access token ONLY (no refresh_token in YAML!).
    LoginMocks.now_ts += 28800 - 120;
    stdout.clearRetainingCapacity();
    stderr.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try runExportWithOptions(gpa, .{
        .dir = export_default_dir,
        .include_refresh_tokens = false,
    }, &stdout.writer, &stderr.writer));
    try std.testing.expectEqual(@as(usize, 1), LoginMocks.refresh_calls);
    try std.testing.expect(std.mem.indexOf(u8, stdout.written(), "(access token only, expires ") != null);
    try std.testing.expect(std.mem.indexOf(u8, stderr.written(), "--include-refresh-tokens") != null);

    const default_exported_path = try std.fs.path.join(gpa, &.{ export_default_dir, hosts_filename });
    defer gpa.free(default_exported_path);
    const default_yaml = try Io.Dir.cwd().readFileAlloc(io, default_exported_path, gpa, .limited(64 * 1024));
    defer gpa.free(default_yaml);
    try std.testing.expect(std.mem.indexOf(u8, default_yaml, "oauth_token: gho_export_refreshed") != null);
    try std.testing.expect(std.mem.indexOf(u8, default_yaml, "refreshable_oauth_token") == null);
    try std.testing.expect(std.mem.indexOf(u8, default_yaml, "ghr_export_refreshed") == null);

    // 4. `gh export --include-refresh-tokens` exports full `refreshable_oauth_token` + rotation warning, then `gh import` round-trips it!
    stdout.clearRetainingCapacity();
    stderr.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try runExportWithOptions(gpa, .{
        .dir = export_full_dir,
        .include_refresh_tokens = true,
    }, &stdout.writer, &stderr.writer));
    try std.testing.expect(std.mem.indexOf(u8, stderr.written(), "single-use rotating refresh token") != null);

    const full_exported_path = try std.fs.path.join(gpa, &.{ export_full_dir, hosts_filename });
    defer gpa.free(full_exported_path);
    const full_yaml = try Io.Dir.cwd().readFileAlloc(io, full_exported_path, gpa, .limited(64 * 1024));
    defer gpa.free(full_yaml);
    try std.testing.expect(std.mem.indexOf(u8, full_yaml, "refreshable_oauth_token:") != null);
    try std.testing.expect(std.mem.indexOf(u8, full_yaml, "refresh_token: ghr_export_refreshed") != null);
    try std.testing.expect(std.mem.indexOf(u8, full_yaml, "\n    oauth_token:") == null);

    // Import into a clean keyring that previously held a stale legacy token -> legacy slot purged, refreshable restored!
    FakeStore.reset(gpa);
    try FakeStore.set(gpa, "gh:example.ghe.com", "alice", "gho_stale_to_purge");
    try FakeStore.set(gpa, "gh:example.ghe.com", "", "gho_stale_to_purge");
    stdout.clearRetainingCapacity();
    stderr.clearRetainingCapacity();
    var empty_in = Io.Reader.fixed("");
    try std.testing.expectEqual(@as(u8, 0), try runImport(gpa, export_full_dir, &empty_in, &stdout.writer, &stderr.writer));
    try std.testing.expect(std.mem.indexOf(u8, stdout.written(), "(refreshable)") != null);
    try std.testing.expectError(error.EntryNotFound, FakeStore.get(gpa, "gh:example.ghe.com", "alice"));
    try std.testing.expectError(error.EntryNotFound, FakeStore.get(gpa, "gh:example.ghe.com", ""));
    const imported_raw = try FakeStore.get(gpa, "gh:_refreshable:example.ghe.com", "alice");
    defer gpa.free(imported_raw);
    try std.testing.expect(std.mem.indexOf(u8, imported_raw, "ghr_export_refreshed") != null);
}

test "refreshable plaintext hosts.yml fallback refreshes in place, Locked fails closed, and post-refresh persist failure propagates StorageFailure" {
    const gpa = std.testing.allocator;
    FakeStore.reset(gpa);
    defer FakeStore.reset(gpa);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = Io.Threaded.global_single_threaded.io();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(io, &root_buf);
    const root = root_buf[0..root_len];

    const config_dir = try std.fs.path.join(gpa, &.{ root, "gh-cfg" });
    defer gpa.free(config_dir);
    const state_dir = try std.fs.path.join(gpa, &.{ root, "gh-state" });
    defer gpa.free(state_dir);

    const NoAccessStore = struct {
        fn get(_: Allocator, _: []const u8, _: []const u8) SecretError![]u8 {
            return error.NoStorageAccess;
        }
        fn set(_: Allocator, _: []const u8, _: []const u8, _: []const u8) SecretError!void {
            return error.NoStorageAccess;
        }
        fn delete(_: Allocator, _: []const u8, _: []const u8) SecretError!void {
            return error.NoStorageAccess;
        }
        const store: SecretStore = .{ .get = get, .set = set, .delete = delete };
    };

    const LockedStore = struct {
        fn get(_: Allocator, _: []const u8, _: []const u8) SecretError![]u8 {
            return error.Locked;
        }
        fn set(_: Allocator, _: []const u8, _: []const u8, _: []const u8) SecretError!void {
            return error.Locked;
        }
        fn delete(_: Allocator, _: []const u8, _: []const u8) SecretError!void {
            return error.Locked;
        }
        const store: SecretStore = .{ .get = get, .set = set, .delete = delete };
    };

    const FailOnSetStore = struct {
        fn get(alloc: Allocator, svc: []const u8, acc: []const u8) SecretError![]u8 {
            return FakeStore.get(alloc, svc, acc);
        }
        fn set(_: Allocator, _: []const u8, _: []const u8, _: []const u8) SecretError!void {
            return error.StorageFailure;
        }
        fn delete(alloc: Allocator, svc: []const u8, acc: []const u8) SecretError!void {
            return FakeStore.delete(alloc, svc, acc);
        }
        const store: SecretStore = .{ .get = get, .set = set, .delete = delete };
    };

    const MockPlainRefresh = struct {
        var now_ts: i64 = 1797800000;
        fn nowFn() i64 {
            return now_ts;
        }
        fn postFormJson(alloc: Allocator, _: []const u8, _: []const u8) AuthError![]u8 {
            return alloc.dupe(
                u8,
                "{\"access_token\":\"gho_yaml_rotated\",\"refresh_token\":\"ghr_yaml_rotated\",\"expires_in\":28800}",
            );
        }
        fn getJsonWithToken(_: Allocator, _: []const u8, _: []const u8) AuthError![]u8 {
            return error.AuthenticationFailed;
        }
    };

    setRefreshTestOverrides(state_dir, MockPlainRefresh.nowFn, null);
    defer setTestOverrides(null, null);
    setHttpTransportTestOverride(.{
        .postFormJson = MockPlainRefresh.postFormJson,
        .getJsonWithToken = MockPlainRefresh.getJsonWithToken,
    });
    defer setHttpTransportTestOverride(null);

    // 1. Locked keyring MUST fail closed without creating plaintext hosts.yml.
    setTestOverrides(LockedStore.store, config_dir);
    try std.testing.expectError(error.Locked, saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_locked_at",
        .refresh_token = "ghr_locked_rt",
        .expires_in = 28800,
        .expires_at = MockPlainRefresh.now_ts + 28800,
    }));
    const hosts_path = try std.fs.path.join(gpa, &.{ config_dir, hosts_filename });
    defer gpa.free(hosts_path);
    try std.testing.expect(readFileIfExists(gpa, hosts_path) == null);

    // 2. NoStorageAccess falls back to plaintext `hosts.yml` and refreshes in place back to `hosts.yml`.
    setTestOverrides(NoAccessStore.store, config_dir);
    const stored_in_kr = try saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_yaml_initial",
        .refresh_token = "ghr_yaml_initial",
        .expires_in = 28800,
        .expires_at = MockPlainRefresh.now_ts + 60, // inside 10m leeway
    });
    try std.testing.expect(!stored_in_kr);
    const cred = (try lookupStoredCredential(gpa, "example.ghe.com", null)).?;
    defer cred.deinit(gpa);
    try std.testing.expectEqualStrings("gho_yaml_rotated", cred.token);
    try std.testing.expect(!cred.stored_in_keyring);

    const updated_yaml = try Io.Dir.cwd().readFileAlloc(io, hosts_path, gpa, .limited(64 * 1024));
    defer gpa.free(updated_yaml);
    try std.testing.expect(std.mem.indexOf(u8, updated_yaml, "access_token: gho_yaml_rotated") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated_yaml, "refresh_token: ghr_yaml_rotated") != null);

    // 3. Keyring persistence failure after refresh fails closed with StorageFailure,
    //    and a failed keyring overwrite whose stale refreshable entry survives deletion fails closed.
    setTestOverrides(FakeStore.store, config_dir);
    _ = try saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_before_fail",
        .refresh_token = "ghr_before_fail",
        .expires_in = 28800,
        .expires_at = MockPlainRefresh.now_ts + 60,
    });
    setTestOverrides(FailOnSetStore.store, config_dir);
    try std.testing.expectError(error.StorageFailure, lookupStoredCredential(gpa, "example.ghe.com", null));

    const StickyStaleStore = struct {
        fn get(alloc: Allocator, svc: []const u8, acc: []const u8) SecretError![]u8 {
            return FakeStore.get(alloc, svc, acc);
        }
        fn set(_: Allocator, _: []const u8, _: []const u8, _: []const u8) SecretError!void {
            return error.StorageFailure;
        }
        fn delete(_: Allocator, _: []const u8, _: []const u8) SecretError!void {
            return error.StorageFailure;
        }
        const store: SecretStore = .{ .get = get, .set = set, .delete = delete };
    };
    setTestOverrides(StickyStaleStore.store, config_dir);
    try std.testing.expectError(error.StorageFailure, saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_would_be_shadowed",
        .refresh_token = "ghr_would_be_shadowed",
        .expires_in = 28800,
        .expires_at = MockPlainRefresh.now_ts + 28800,
    }));

    // 4. `lookupStoredKeyringCredentialWithPolicy(.none)` reads `gh:_refreshable:<host>` without
    //    HTTP refresh (used by `copilot status`), while `.auto` refreshes it, and plaintext YAML
    //    refreshable records are never returned by keyring-only lookup.
    setTestOverrides(FakeStore.store, config_dir);
    const KeyringOnlyMock = struct {
        var calls: usize = 0;
        fn postFormJson(alloc: Allocator, _: []const u8, _: []const u8) AuthError![]u8 {
            calls += 1;
            return alloc.dupe(
                u8,
                "{\"access_token\":\"gho_kr_auto_refreshed\",\"refresh_token\":\"ghr_kr_rt2\",\"expires_in\":28800}",
            );
        }
        fn getJsonWithToken(_: Allocator, _: []const u8, _: []const u8) AuthError![]u8 {
            return error.AuthenticationFailed;
        }
    };
    KeyringOnlyMock.calls = 0;
    setHttpTransportTestOverride(.{
        .postFormJson = KeyringOnlyMock.postFormJson,
        .getJsonWithToken = KeyringOnlyMock.getJsonWithToken,
    });
    _ = try saveRefreshableUserCredential(gpa, "example.ghe.com", "alice", .{
        .access_token = "gho_kr_before",
        .refresh_token = "ghr_kr_rt1",
        .expires_in = 28800,
        .expires_at = MockPlainRefresh.now_ts + 60,
    });
    {
        const no_ref = (try lookupStoredKeyringCredentialWithPolicy(gpa, "example.ghe.com", "alice", .none)).?;
        defer no_ref.deinit(gpa);
        try std.testing.expect(no_ref.refreshable);
        try std.testing.expectEqualStrings("gho_kr_before", no_ref.token);
        try std.testing.expectEqual(@as(usize, 0), KeyringOnlyMock.calls);
    }
    {
        const auto_ref = (try lookupStoredKeyringCredential(gpa, "example.ghe.com", "alice")).?;
        defer auto_ref.deinit(gpa);
        try std.testing.expect(auto_ref.refreshable);
        try std.testing.expectEqualStrings("gho_kr_auto_refreshed", auto_ref.token);
        try std.testing.expectEqual(@as(usize, 1), KeyringOnlyMock.calls);
    }
}
