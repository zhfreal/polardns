//! Web Rule Fetcher and Background Refresh Manager for PolarDNS.
//!
//! Downloads remote routing / adblock rule files over HTTP/HTTPS, atomically
//! replacing destination files. Runs periodic background refresh timers per rule.

const std = @import("std");
const build_info = @import("build_info");
const config = @import("config.zig");

pub fn getFileMtime(path: []const u8) ?i64 {
    var path_z: [512:0]u8 = undefined;
    if (path.len >= path_z.len) return null;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    var sx: std.os.linux.Statx = undefined;
    const rc = std.os.linux.statx(std.os.linux.AT.FDCWD, &path_z, 0, .{ .MTIME = true }, &sx);
    if (std.posix.errno(rc) != .SUCCESS) return null;
    return sx.mtime.sec;
}

pub fn makePath(path: []const u8) !void {
    if (std.fs.path.dirname(path)) |dir| {
        if (dir.len > 0) {
            var i: usize = 0;
            while (i < dir.len) : (i += 1) {
                if (dir[i] == '/' and i > 0) {
                    var sub: [512:0]u8 = undefined;
                    if (i >= sub.len) return error.NameTooLong;
                    @memcpy(sub[0..i], dir[0..i]);
                    sub[i] = 0;
                    _ = std.os.linux.mkdir(&sub, 0o755);
                }
            }
            var full: [512:0]u8 = undefined;
            if (dir.len >= full.len) return error.NameTooLong;
            @memcpy(full[0..dir.len], dir);
            full[dir.len] = 0;
            _ = std.os.linux.mkdir(&full, 0o755);
        }
    }
}

pub fn removeFile(path: []const u8) void {
    var path_z: [512:0]u8 = undefined;
    if (path.len >= path_z.len) return;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;
    _ = std.os.linux.unlink(&path_z);
}

pub fn atomicRename(old_path: []const u8, new_path: []const u8) !void {
    var old_z: [512:0]u8 = undefined;
    var new_z: [512:0]u8 = undefined;
    if (old_path.len >= old_z.len or new_path.len >= new_z.len) return error.NameTooLong;
    @memcpy(old_z[0..old_path.len], old_path);
    old_z[old_path.len] = 0;
    @memcpy(new_z[0..new_path.len], new_path);
    new_z[new_path.len] = 0;

    const rc = std.os.linux.rename(&old_z, &new_z);
    if (std.posix.errno(rc) != .SUCCESS) return error.RenameFailed;
}

pub fn writeFileAtomic(tmp_path: []const u8, final_path: []const u8, data: []const u8) !void {
    try makePath(tmp_path);

    var path_z: [512:0]u8 = undefined;
    if (tmp_path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..tmp_path.len], tmp_path);
    path_z[tmp_path.len] = 0;

    const res = std.os.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.OpenFileFailed;
    const fd: i32 = @intCast(signed_res);

    var written: usize = 0;
    while (written < data.len) {
        const rc = std.os.linux.write(fd, data[written..].ptr, data.len - written);
        const signed: isize = @bitCast(rc);
        if (signed <= 0) {
            _ = std.os.linux.close(fd);
            removeFile(tmp_path);
            return error.WriteFailed;
        }
        written += @intCast(signed);
    }

    _ = std.os.linux.fsync(fd);
    _ = std.os.linux.close(fd);

    try atomicRename(tmp_path, final_path);
}

pub fn createEmptyFile(path: []const u8) !void {
    try makePath(path);
    var path_z: [512:0]u8 = undefined;
    if (path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    const res = std.os.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const signed_res: isize = @bitCast(res);
    if (signed_res >= 0) {
        _ = std.os.linux.close(@intCast(signed_res));
    }
}

pub fn fetchRule(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    url: []const u8,
    path: []const u8,
    user_agent: []const u8,
) !void {
    var aw = std.Io.Writer.Allocating.init(allocator);
    defer aw.deinit();

    const result = client.fetch(.{
        .location = .{ .url = url },
        .response_writer = &aw.writer,
        .headers = .{
            .user_agent = .{ .override = user_agent },
        },
    }) catch |err| {
        return err;
    };

    if (result.status != .ok) {
        return error.BadHttpStatus;
    }

    const downloaded_data = aw.writer.buffer[0..aw.writer.end];

    var tmp_buf: [512]u8 = undefined;
    const tmp_path = try std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{path});

    try writeFileAtomic(tmp_path, path, downloaded_data);
}

pub fn nowSeconds() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    return ts.sec;
}

pub fn checkAndFetchStartup(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    rule: config.WebRule,
    user_agent: []const u8,
) void {
    const mtime_opt = getFileMtime(rule.path);
    const exists = (mtime_opt != null);

    const now = nowSeconds();
    const should_fetch = if (!exists)
        true
    else blk: {
        const mtime = mtime_opt.?;
        const elapsed = if (now >= mtime) @as(u64, @intCast(now - mtime)) else 0;
        break :blk (elapsed >= rule.refresh);
    };

    if (should_fetch) {
        std.debug.print("Fetching initial/stale web rule from '{s}' to '{s}'...\n", .{ rule.url, rule.path });
        fetchRule(allocator, client, rule.url, rule.path, user_agent) catch |err| {
            if (!exists) {
                std.debug.print("Error: Failed to fetch initial rules from '{s}': {}. Creating an empty rule file to allow startup.\n", .{ rule.url, err });
                createEmptyFile(rule.path) catch |create_err| {
                    std.debug.print("Error: Failed to create empty rule placeholder '{s}': {}\n", .{ rule.path, create_err });
                };
            } else {
                std.debug.print("Warning: Failed to fetch fresh rules from '{s}': {}. Falling back to cached local rules.\n", .{ rule.url, err });
            }
        };
    }
}

pub const WebRuleWorker = struct {
    allocator: std.mem.Allocator,
    rules: []config.WebRule,
    user_agent: []const u8,
    running: std.atomic.Value(bool),
    thread: ?std.Thread = null,

    pub fn start(allocator: std.mem.Allocator, rules: []const config.WebRule, user_agent: []const u8) !*WebRuleWorker {
        const self = try allocator.create(WebRuleWorker);
        const rules_copy = try allocator.alloc(config.WebRule, rules.len);
        for (rules, 0..) |r, i| {
            rules_copy[i] = .{
                .tag = try allocator.dupe(u8, r.tag),
                .url = try allocator.dupe(u8, r.url),
                .path = try allocator.dupe(u8, r.path),
                .refresh = r.refresh,
            };
        }
        const ua_copy = try allocator.dupe(u8, user_agent);

        self.* = .{
            .allocator = allocator,
            .rules = rules_copy,
            .user_agent = ua_copy,
            .running = std.atomic.Value(bool).init(true),
        };

        self.thread = try std.Thread.spawn(.{}, workerLoop, .{self});
        return self;
    }

    pub fn stop(self: *WebRuleWorker) void {
        self.running.store(false, .release);
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    pub fn deinit(self: *WebRuleWorker) void {
        self.stop();
        for (self.rules) |r| {
            self.allocator.free(r.tag);
            self.allocator.free(r.url);
            self.allocator.free(r.path);
        }
        self.allocator.free(self.rules);
        self.allocator.free(self.user_agent);
        self.allocator.destroy(self);
    }

    fn workerLoop(self: *WebRuleWorker) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        var client = std.http.Client{
            .allocator = self.allocator,
            .io = io,
        };
        defer client.deinit();

        var last_refresh = self.allocator.alloc(i64, self.rules.len) catch return;
        defer self.allocator.free(last_refresh);
        const start_time = nowSeconds();
        for (last_refresh) |*lr| {
            lr.* = start_time;
        }

        while (self.running.load(.acquire)) {
            // Check once per second
            const req: std.posix.timespec = .{ .sec = 1, .nsec = 0 };
            _ = std.posix.system.nanosleep(&req, null);
            if (!self.running.load(.acquire)) break;

            const now = nowSeconds();
            for (self.rules, 0..) |r, i| {
                if (now - last_refresh[i] >= @as(i64, @intCast(r.refresh))) {
                    last_refresh[i] = now;
                    std.debug.print("Scheduled background refresh of rule from '{s}' to '{s}'\n", .{ r.url, r.path });
                    fetchRule(self.allocator, &client, r.url, r.path, self.user_agent) catch |err| {
                        std.debug.print("Error: Failed to refresh rules from '{s}': {}\n", .{ r.url, err });
                        continue;
                    };
                    std.debug.print("Successfully refreshed rules from '{s}'\n", .{ r.url });
                }
            }
        }
    }
};

var global_web_rule_worker: ?*WebRuleWorker = null;

pub fn initAndSpawn(allocator: std.mem.Allocator, rules: []const config.WebRule, user_agent: []const u8) !void {
    if (!build_info.enable_web_rule) return;
    if (rules.len == 0) return;

    const io = std.Io.Threaded.global_single_threaded.io();
    var client = std.http.Client{
        .allocator = allocator,
        .io = io,
    };
    defer client.deinit();

    // 1. Startup fetch for all rules
    for (rules) |rule| {
        checkAndFetchStartup(allocator, &client, rule, user_agent);
    }

    // 2. Start background worker for periodic refreshes
    global_web_rule_worker = try WebRuleWorker.start(allocator, rules, user_agent);
}

pub fn deinitGlobal() void {
    if (global_web_rule_worker) |w| {
        w.deinit();
        global_web_rule_worker = null;
    }
}

test "web_rule file utils" {
    if (!build_info.enable_web_rule) return;
    const test_path = "/tmp/polardns_test_webrule/sub/rules.txt";
    const test_tmp = "/tmp/polardns_test_webrule/sub/rules.txt.tmp";

    defer {
        removeFile(test_tmp);
        removeFile(test_path);
    }

    // Test atomic write
    const sample_data = "domain:example.com\n+.google.com\n";
    try writeFileAtomic(test_tmp, test_path, sample_data);

    // Verify mtime
    const mt = getFileMtime(test_path);
    try std.testing.expect(mt != null);
    try std.testing.expect(mt.? > 1000000);

    // Verify contents
    var path_z: [512:0]u8 = undefined;
    @memcpy(path_z[0..test_path.len], test_path);
    path_z[test_path.len] = 0;
    const res = std.os.linux.open(&path_z, .{ .ACCMODE = .RDONLY }, 0);
    const fd: i32 = @intCast(res);
    try std.testing.expect(fd >= 0);
    defer _ = std.os.linux.close(fd);

    var buf: [128]u8 = undefined;
    const bytes_read = std.os.linux.read(fd, &buf, buf.len);
    try std.testing.expectEqualStrings(sample_data, buf[0..@intCast(bytes_read)]);
}

test "web_rule startup placeholder creation on failure" {
    if (!build_info.enable_web_rule) return;
    const missing_path = "/tmp/polardns_test_webrule/missing/rule.txt";
    defer removeFile(missing_path);

    const io = std.Io.Threaded.global_single_threaded.io();
    var client = std.http.Client{
        .allocator = std.testing.allocator,
        .io = io,
    };
    defer client.deinit();

    const rule = config.WebRule{
        .tag = "direct",
        .url = "http://127.0.0.1:54321/nonexistent.txt",
        .path = missing_path,
        .refresh = 3600,
    };

    checkAndFetchStartup(std.testing.allocator, &client, rule, "PolarDNS-Test/1.0");

    // Placeholder file must now exist
    const mt = getFileMtime(missing_path);
    try std.testing.expect(mt != null);
}

test "web_rule fetchRule local server" {
    if (!build_info.enable_web_rule) return;
    const sock_rc = std.os.linux.socket(std.os.linux.AF.INET, std.os.linux.SOCK.STREAM, 0);
    const sock: i32 = @intCast(sock_rc);
    try std.testing.expect(sock >= 0);
    defer _ = std.os.linux.close(sock);

    var sa: std.os.linux.sockaddr.in = .{
        .family = std.os.linux.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001), // 127.0.0.1
    };
    const b_rc = std.os.linux.bind(sock, @ptrCast(&sa), @sizeOf(std.os.linux.sockaddr.in));
    try std.testing.expectEqual(@as(usize, 0), b_rc);
    const l_rc = std.os.linux.listen(sock, 1);
    try std.testing.expectEqual(@as(usize, 0), l_rc);

    var actual_sa: std.os.linux.sockaddr.in = undefined;
    var len: std.os.linux.socklen_t = @sizeOf(std.os.linux.sockaddr.in);
    const g_rc = std.os.linux.getsockname(sock, @ptrCast(&actual_sa), &len);
    try std.testing.expectEqual(@as(usize, 0), g_rc);
    const port = std.mem.bigToNative(u16, actual_sa.port);

    const thread = try std.Thread.spawn(.{}, struct {
        fn serve(server_fd: i32) void {
            const client_rc = std.os.linux.accept(server_fd, null, null);
            const client_fd: i32 = @intCast(client_rc);
            if (client_fd < 0) return;
            defer _ = std.os.linux.close(client_fd);

            var buf: [512]u8 = undefined;
            _ = std.os.linux.read(client_fd, &buf, buf.len);

            const resp = "HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n+.test.com\n1.2.3.4";
            _ = std.os.linux.write(client_fd, resp, resp.len);
        }
    }.serve, .{sock});
    defer thread.join();

    const io = std.Io.Threaded.global_single_threaded.io();
    var client = std.http.Client{
        .allocator = std.testing.allocator,
        .io = io,
    };
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/rules.txt", .{port});
    const dest_path = "/tmp/polardns_test_webrule/downloaded.txt";
    defer removeFile(dest_path);

    try fetchRule(std.testing.allocator, &client, url, dest_path, "PolarDNS/1.23.0");

    const mt = getFileMtime(dest_path);
    try std.testing.expect(mt != null);

    var path_z: [512:0]u8 = undefined;
    @memcpy(path_z[0..dest_path.len], dest_path);
    path_z[dest_path.len] = 0;
    const res = std.os.linux.open(&path_z, .{ .ACCMODE = .RDONLY }, 0);
    const fd: i32 = @intCast(res);
    try std.testing.expect(fd >= 0);
    defer _ = std.os.linux.close(fd);

    var read_buf: [64]u8 = undefined;
    const n = std.os.linux.read(fd, &read_buf, read_buf.len);
    try std.testing.expectEqualStrings("+.test.com\n1.2.3.4", read_buf[0..@intCast(n)]);
}
