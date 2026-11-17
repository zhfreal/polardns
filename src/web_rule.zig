//! Web Rule Fetcher and Background Refresh Manager for PolarDNS.
//!
//! Downloads remote routing / adblock rule files over HTTP/HTTPS, atomically
//! replacing destination files. Runs periodic background refresh timers per rule.

const std = @import("std");
const build_info = @import("build_info");
const config = @import("config.zig");

pub const MAX_RULE_DOWNLOAD_SIZE: usize = 10 * 1024 * 1024;
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 30_000;
const PATH_BUF_CAP: usize = std.fs.max_path_bytes;

pub fn getFileMtime(path: []const u8) ?i64 {
    var path_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (path.len >= path_z.len) return null;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    var sx: std.os.linux.Statx = undefined;
    const rc = std.os.linux.statx(std.os.linux.AT.FDCWD, &path_z, 0, .{ .MTIME = true }, &sx);
    if (std.os.linux.errno(rc) != .SUCCESS) return null;
    return sx.mtime.sec;
}

pub fn makePath(path: []const u8) !void {
    if (std.fs.path.dirname(path)) |dir| {
        if (dir.len > 0) {
            if (dir.len >= PATH_BUF_CAP) return error.NameTooLong;
            var sub: [PATH_BUF_CAP:0]u8 = undefined;
            var i: usize = 0;
            while (i < dir.len) : (i += 1) {
                if (dir[i] == '/' and i > 0) {
                    @memcpy(sub[0..i], dir[0..i]);
                    sub[i] = 0;
                    _ = std.os.linux.mkdir(&sub, 0o755);
                }
            }
            @memcpy(sub[0..dir.len], dir);
            sub[dir.len] = 0;
            _ = std.os.linux.mkdir(&sub, 0o755);
        }
    }
}

fn makePathAlloc(allocator: std.mem.Allocator, path: []const u8) !void {
    if (std.fs.path.dirname(path)) |dir| {
        if (dir.len > 0) {
            const sub = try allocator.allocSentinel(u8, dir.len, 0);
            defer allocator.free(sub);
            @memcpy(sub[0..dir.len], dir);
            var i: usize = 0;
            while (i < dir.len) : (i += 1) {
                if (dir[i] == '/' and i > 0) {
                    sub[i] = 0;
                    _ = std.os.linux.mkdir(sub.ptr, 0o755);
                    sub[i] = '/';
                }
            }
            _ = std.os.linux.mkdir(sub.ptr, 0o755);
        }
    }
}

pub fn removeFile(path: []const u8) void {
    var path_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (path.len >= path_z.len) return;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;
    _ = std.os.linux.unlink(&path_z);
}

fn dupeZ(allocator: std.mem.Allocator, s: []const u8) ![:0]u8 {
    const buf = try allocator.allocSentinel(u8, s.len, 0);
    @memcpy(buf[0..s.len], s);
    return buf;
}

fn removeFileAlloc(allocator: std.mem.Allocator, path: []const u8) void {
    const path_z = dupeZ(allocator, path) catch {
        removeFile(path);
        return;
    };
    defer allocator.free(path_z);
    _ = std.os.linux.unlink(path_z.ptr);
}

pub fn atomicRename(old_path: []const u8, new_path: []const u8) !void {
    var old_z: [PATH_BUF_CAP:0]u8 = undefined;
    var new_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (old_path.len >= old_z.len or new_path.len >= new_z.len) return error.NameTooLong;
    @memcpy(old_z[0..old_path.len], old_path);
    old_z[old_path.len] = 0;
    @memcpy(new_z[0..new_path.len], new_path);
    new_z[new_path.len] = 0;

    const rc = std.os.linux.rename(&old_z, &new_z);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.RenameFailed;
}

fn atomicRenameAlloc(allocator: std.mem.Allocator, old_path: []const u8, new_path: []const u8) !void {
    const old_z = try dupeZ(allocator, old_path);
    defer allocator.free(old_z);
    const new_z = try dupeZ(allocator, new_path);
    defer allocator.free(new_z);

    const rc = std.os.linux.rename(old_z.ptr, new_z.ptr);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.RenameFailed;
}

fn writeAllFd(fd: i32, data: []const u8) !void {
    var written: usize = 0;
    while (written < data.len) {
        const rc = std.os.linux.write(fd, data[written..].ptr, data.len - written);
        const signed: isize = @bitCast(rc);
        if (signed < 0) {
            if (std.os.linux.errno(rc) == .INTR) continue;
            return error.WriteFailed;
        }
        if (signed == 0) return error.WriteFailed;
        written += @intCast(signed);
    }
}

pub fn writeFileAtomic(tmp_path: []const u8, final_path: []const u8, data: []const u8) !void {
    try makePath(tmp_path);

    var path_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (tmp_path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..tmp_path.len], tmp_path);
    path_z[tmp_path.len] = 0;

    const res = std.os.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.OpenFileFailed;
    const fd: i32 = @intCast(signed_res);

    writeAllFd(fd, data) catch |err| {
        _ = std.os.linux.close(fd);
        removeFile(tmp_path);
        return err;
    };

    _ = std.os.linux.fsync(fd);
    _ = std.os.linux.close(fd);

    try atomicRename(tmp_path, final_path);
}

pub fn createEmptyFile(path: []const u8) !void {
    try makePath(path);
    var path_z: [PATH_BUF_CAP:0]u8 = undefined;
    if (path.len >= path_z.len) return error.NameTooLong;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;

    const res = std.os.linux.open(&path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const signed_res: isize = @bitCast(res);
    if (signed_res >= 0) {
        _ = std.os.linux.close(@intCast(signed_res));
    }
}

const TimeoutWatchdog = struct {
    mutex: std.atomic.Mutex = .unlocked,
    fd: ?std.posix.socket_t = null,
    ev_fd: i32 = -1,
    timed_out: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    thread: ?std.Thread = null,
    timeout_ms: u64 = 0,

    fn lock(self: *TimeoutWatchdog) void {
        while (!self.mutex.tryLock()) {
            std.atomic.spinLoopHint();
        }
    }

    fn arm(self: *TimeoutWatchdog, sock_fd: std.posix.socket_t, timeout_ms: u64) void {
        if (timeout_ms == 0) return;
        const ev_rc = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
        if (std.os.linux.errno(ev_rc) != .SUCCESS) return;
        self.ev_fd = @intCast(ev_rc);
        self.timeout_ms = timeout_ms;
        self.lock();
        self.fd = sock_fd;
        self.mutex.unlock();

        self.thread = std.Thread.spawn(.{}, run, .{self}) catch {
            _ = std.os.linux.close(self.ev_fd);
            self.ev_fd = -1;
            return;
        };
    }

    fn updateFd(self: *TimeoutWatchdog, sock_fd: std.posix.socket_t) void {
        self.lock();
        self.fd = sock_fd;
        self.mutex.unlock();
    }

    fn run(self: *TimeoutWatchdog) void {
        var pfds = [_]std.os.linux.pollfd{
            .{ .fd = self.ev_fd, .events = std.os.linux.POLL.IN, .revents = 0 },
        };
        const ms: i32 = @intCast(@min(self.timeout_ms, @as(u64, std.math.maxInt(i32))));
        const rc = std.os.linux.poll(&pfds, 1, ms);
        const signed: isize = @bitCast(rc);
        if (signed == 0) {
            self.lock();
            const target_fd = self.fd;
            self.mutex.unlock();
            if (target_fd) |sock_fd| {
                self.timed_out.store(true, .release);
                _ = std.posix.system.shutdown(sock_fd, std.posix.SHUT.RDWR);
            }
        }
    }

    fn disarm(self: *TimeoutWatchdog) void {
        self.lock();
        self.fd = null;
        self.mutex.unlock();

        if (self.ev_fd >= 0) {
            const val: u64 = 1;
            _ = std.os.linux.write(self.ev_fd, std.mem.asBytes(&val), @sizeOf(u64));
        }
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        if (self.ev_fd >= 0) {
            _ = std.os.linux.close(self.ev_fd);
            self.ev_fd = -1;
        }
    }
};

pub fn initClientProxies(client: *std.http.Client, arena: std.mem.Allocator) void {
    var env_map = std.process.Environ.Map.init(arena);
    const proxy_vars = [_][:0]const u8{
        "http_proxy", "HTTP_PROXY",
        "https_proxy", "HTTPS_PROXY",
        "all_proxy", "ALL_PROXY",
    };
    for (proxy_vars) |name| {
        if (std.c.getenv(name.ptr)) |val| {
            env_map.put(name, std.mem.span(val)) catch continue;
        }
    }
    client.initDefaultProxies(arena, &env_map) catch {};
}

pub fn fetchRule(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    url: []const u8,
    path: []const u8,
    user_agent: []const u8,
) !void {
    return fetchRuleWithOptions(allocator, client, url, path, user_agent, DEFAULT_HTTP_TIMEOUT_MS, MAX_RULE_DOWNLOAD_SIZE);
}

pub fn fetchRuleWithOptions(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    url: []const u8,
    path: []const u8,
    user_agent: []const u8,
    timeout_ms: u64,
    max_bytes: usize,
) !void {
    const uri = try std.Uri.parse(url);
    var req = try client.request(.GET, uri, .{
        .redirect_behavior = @enumFromInt(3),
        .headers = .{
            .user_agent = .{ .override = user_agent },
        },
    });
    defer req.deinit();

    var watchdog: TimeoutWatchdog = .{};
    defer watchdog.disarm();
    if (req.connection) |conn| {
        watchdog.arm(conn.stream_writer.stream.socket.handle, timeout_ms);
    }

    req.sendBodiless() catch |err| {
        if (req.connection) |conn| conn.closing = true;
        if (watchdog.timed_out.load(.acquire)) return error.Timeout;
        return err;
    };

    const redirect_buffer = try allocator.alloc(u8, 8 * 1024);
    defer allocator.free(redirect_buffer);

    var response = req.receiveHead(redirect_buffer) catch |err| {
        if (req.connection) |conn| conn.closing = true;
        if (watchdog.timed_out.load(.acquire)) return error.Timeout;
        return err;
    };

    if (req.connection) |conn| {
        watchdog.updateFd(conn.stream_writer.stream.socket.handle);
    }

    if (response.head.status != .ok) {
        return error.BadHttpStatus;
    }

    if (response.head.content_length) |cl| {
        if (cl > max_bytes) {
            if (req.connection) |conn| conn.closing = true;
            return error.ResponseTooLarge;
        }
    }

    const tmp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{path});
    defer allocator.free(tmp_path);

    try makePathAlloc(allocator, tmp_path);

    const tmp_path_z = try dupeZ(allocator, tmp_path);
    defer allocator.free(tmp_path_z);

    const res = std.os.linux.open(tmp_path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    const signed_res: isize = @bitCast(res);
    if (signed_res < 0) return error.OpenFileFailed;
    const fd: i32 = @intCast(signed_res);
    var fd_open = true;
    errdefer {
        if (fd_open) _ = std.os.linux.close(fd);
        removeFileAlloc(allocator, tmp_path);
    }

    const decompress_buffer: []u8 = switch (response.head.content_encoding) {
        .identity => &.{},
        .zstd => try allocator.alloc(u8, std.compress.zstd.default_window_len),
        .deflate, .gzip => try allocator.alloc(u8, std.compress.flate.max_window_len),
        .compress => return error.UnsupportedCompressionMethod,
    };
    defer if (decompress_buffer.len > 0) allocator.free(decompress_buffer);

    var transfer_buffer: [4096]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const reader = response.readerDecompressing(&transfer_buffer, &decompress, decompress_buffer);

    var chunk: [8192]u8 = undefined;
    var total_bytes: usize = 0;
    while (true) {
        const n = reader.readSliceShort(&chunk) catch |err| switch (err) {
            error.ReadFailed => {
                if (req.connection) |conn| conn.closing = true;
                if (watchdog.timed_out.load(.acquire)) return error.Timeout;
                return response.bodyErr() orelse error.ReadFailed;
            },
        };
        if (n == 0) {
            if (watchdog.timed_out.load(.acquire)) {
                if (req.connection) |conn| conn.closing = true;
                return error.Timeout;
            }
            break;
        }
        if (total_bytes + n > max_bytes) {
            if (req.connection) |conn| conn.closing = true;
            return error.ResponseTooLarge;
        }
        try writeAllFd(fd, chunk[0..n]);
        total_bytes += n;
    }

    _ = std.os.linux.fsync(fd);
    _ = std.os.linux.close(fd);
    fd_open = false;

    try atomicRenameAlloc(allocator, tmp_path, path);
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
    else if (rule.refresh == 0)
        false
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
        var proxy_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer proxy_arena.deinit();

        var client = std.http.Client{
            .allocator = self.allocator,
            .io = io,
        };
        defer client.deinit();
        initClientProxies(&client, proxy_arena.allocator());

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
                if (r.refresh == 0) continue;
                if (now - last_refresh[i] >= @as(i64, @intCast(r.refresh))) {
                    last_refresh[i] = now;
                    std.debug.print("Scheduled background refresh of rule from '{s}' to '{s}'\n", .{ r.url, r.path });
                    fetchRule(self.allocator, &client, r.url, r.path, self.user_agent) catch |err| {
                        std.debug.print("Error: Failed to refresh rules from '{s}': {}\n", .{ r.url, err });
                        continue;
                    };
                    std.debug.print("Successfully refreshed rules from '{s}'\n", .{r.url});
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
    var proxy_arena = std.heap.ArenaAllocator.init(allocator);
    defer proxy_arena.deinit();

    var client = std.http.Client{
        .allocator = allocator,
        .io = io,
    };
    defer client.deinit();
    initClientProxies(&client, proxy_arena.allocator());

    // 1. Startup fetch for all rules
    for (rules) |rule| {
        checkAndFetchStartup(allocator, &client, rule, user_agent);
    }

    // 2. Start background worker for periodic refreshes if any rule has refresh > 0
    var has_periodic = false;
    for (rules) |rule| {
        if (rule.refresh > 0) {
            has_periodic = true;
            break;
        }
    }
    if (has_periodic) {
        global_web_rule_worker = try WebRuleWorker.start(allocator, rules, user_agent);
    }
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

test "web_rule size cap, timeout, long path, and refresh=0 guard" {
    if (!build_info.enable_web_rule) return;
    try std.testing.expectEqual(@as(usize, 10 * 1024 * 1024), MAX_RULE_DOWNLOAD_SIZE);

    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    // 1. Streaming size cap rejects oversized response and cleans up .tmp
    {
        const sock_rc = std.os.linux.socket(std.os.linux.AF.INET, std.os.linux.SOCK.STREAM, 0);
        const sock: i32 = @intCast(sock_rc);
        try std.testing.expect(sock >= 0);
        defer _ = std.os.linux.close(sock);

        var sa: std.os.linux.sockaddr.in = .{
            .family = std.os.linux.AF.INET,
            .port = 0,
            .addr = std.mem.nativeToBig(u32, 0x7f000001),
        };
        try std.testing.expectEqual(@as(usize, 0), std.os.linux.bind(sock, @ptrCast(&sa), @sizeOf(std.os.linux.sockaddr.in)));
        try std.testing.expectEqual(@as(usize, 0), std.os.linux.listen(sock, 1));

        var actual_sa: std.os.linux.sockaddr.in = undefined;
        var len: std.os.linux.socklen_t = @sizeOf(std.os.linux.sockaddr.in);
        try std.testing.expectEqual(@as(usize, 0), std.os.linux.getsockname(sock, @ptrCast(&actual_sa), &len));
        const port = std.mem.bigToNative(u16, actual_sa.port);

        const thread = try std.Thread.spawn(.{}, struct {
            fn serve(server_fd: i32) void {
                const client_rc = std.os.linux.accept(server_fd, null, null);
                const client_fd: i32 = @intCast(client_rc);
                if (client_fd < 0) return;
                defer _ = std.os.linux.close(client_fd);
                var buf: [512]u8 = undefined;
                _ = std.os.linux.read(client_fd, &buf, buf.len);
                // Chunked transfer exceeding 16 bytes
                const resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n15\r\n012345678901234567890\r\n0\r\n\r\n";
                _ = std.os.linux.write(client_fd, resp, resp.len);
            }
        }.serve, .{sock});
        defer thread.join();

        var client = std.http.Client{ .allocator = allocator, .io = io };
        defer client.deinit();

        var url_buf: [128]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/big.txt", .{port});
        const dest_path = "/tmp/polardns_test_webrule/oversize.txt";
        const tmp_path = "/tmp/polardns_test_webrule/oversize.txt.tmp";
        defer {
            removeFile(dest_path);
            removeFile(tmp_path);
        }

        try std.testing.expectError(error.ResponseTooLarge, fetchRuleWithOptions(allocator, &client, url, dest_path, "PolarDNS/1.0", 5000, 16));
        try std.testing.expect(getFileMtime(dest_path) == null);
        try std.testing.expect(getFileMtime(tmp_path) == null);
    }

    // 2. HTTP timeout triggers on stalled server
    {
        const sock_rc = std.os.linux.socket(std.os.linux.AF.INET, std.os.linux.SOCK.STREAM, 0);
        const sock: i32 = @intCast(sock_rc);
        try std.testing.expect(sock >= 0);
        defer _ = std.os.linux.close(sock);

        var sa: std.os.linux.sockaddr.in = .{
            .family = std.os.linux.AF.INET,
            .port = 0,
            .addr = std.mem.nativeToBig(u32, 0x7f000001),
        };
        try std.testing.expectEqual(@as(usize, 0), std.os.linux.bind(sock, @ptrCast(&sa), @sizeOf(std.os.linux.sockaddr.in)));
        try std.testing.expectEqual(@as(usize, 0), std.os.linux.listen(sock, 1));

        var actual_sa: std.os.linux.sockaddr.in = undefined;
        var len: std.os.linux.socklen_t = @sizeOf(std.os.linux.sockaddr.in);
        try std.testing.expectEqual(@as(usize, 0), std.os.linux.getsockname(sock, @ptrCast(&actual_sa), &len));
        const port = std.mem.bigToNative(u16, actual_sa.port);

        const thread = try std.Thread.spawn(.{}, struct {
            fn serve(server_fd: i32) void {
                const client_rc = std.os.linux.accept(server_fd, null, null);
                const client_fd: i32 = @intCast(client_rc);
                if (client_fd < 0) return;
                defer _ = std.os.linux.close(client_fd);
                var buf: [512]u8 = undefined;
                _ = std.os.linux.read(client_fd, &buf, buf.len);
                // Stall for 600ms without responding
                const ts: std.posix.timespec = .{ .sec = 0, .nsec = 600 * 1000 * 1000 };
                _ = std.posix.system.nanosleep(&ts, null);
            }
        }.serve, .{sock});
        defer thread.join();

        var client = std.http.Client{ .allocator = allocator, .io = io };
        defer client.deinit();

        var url_buf: [128]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/slow.txt", .{port});
        const dest_path = "/tmp/polardns_test_webrule/slow.txt";
        defer removeFile(dest_path);

        try std.testing.expectError(error.Timeout, fetchRuleWithOptions(allocator, &client, url, dest_path, "PolarDNS/1.0", 100, MAX_RULE_DOWNLOAD_SIZE));
    }

    // 3. Long path > 512 bytes
    {
        const seg_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const seg_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const seg_c = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        const seg_d = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        const long_dir = "/tmp/polardns_test_webrule/" ++ seg_a ++ "/" ++ seg_b ++ "/" ++ seg_c ++ "/" ++ seg_d;
        const long_file = long_dir ++ "/rule.txt";
        const long_tmp = long_file ++ ".tmp";
        defer {
            removeFile(long_file);
            removeFile(long_tmp);
        }
        try writeFileAtomic(long_tmp, long_file, "example.com\n");
        try std.testing.expect(getFileMtime(long_file) != null);
    }

    // 4. checkAndFetchStartup skips existing file when refresh == 0
    {
        const existing_path = "/tmp/polardns_test_webrule/norefresh.txt";
        const existing_tmp = existing_path ++ ".tmp";
        defer removeFile(existing_path);
        try writeFileAtomic(existing_tmp, existing_path, "kept.example\n");

        var client = std.http.Client{ .allocator = allocator, .io = io };
        defer client.deinit();

        const rule = config.WebRule{
            .tag = "direct",
            .url = "http://127.0.0.1:54321/should-not-fetch",
            .path = existing_path,
            .refresh = 0,
        };
        checkAndFetchStartup(allocator, &client, rule, "PolarDNS/1.0");
        try std.testing.expect(getFileMtime(existing_path) != null);
    }

    // 5. HTTP proxy via HTTP_PROXY env var
    {
        const sock_rc = std.os.linux.socket(std.os.linux.AF.INET, std.os.linux.SOCK.STREAM, 0);
        const sock: i32 = @intCast(sock_rc);
        try std.testing.expect(sock >= 0);
        defer _ = std.os.linux.close(sock);

        var sa: std.os.linux.sockaddr.in = .{
            .family = std.os.linux.AF.INET,
            .port = 0,
            .addr = std.mem.nativeToBig(u32, 0x7f000001),
        };
        try std.testing.expectEqual(@as(usize, 0), std.os.linux.bind(sock, @ptrCast(&sa), @sizeOf(std.os.linux.sockaddr.in)));
        try std.testing.expectEqual(@as(usize, 0), std.os.linux.listen(sock, 1));

        var actual_sa: std.os.linux.sockaddr.in = undefined;
        var len: std.os.linux.socklen_t = @sizeOf(std.os.linux.sockaddr.in);
        try std.testing.expectEqual(@as(usize, 0), std.os.linux.getsockname(sock, @ptrCast(&actual_sa), &len));
        const proxy_port = std.mem.bigToNative(u16, actual_sa.port);

        const thread = try std.Thread.spawn(.{}, struct {
            fn serveProxy(server_fd: i32) void {
                const client_rc = std.os.linux.accept(server_fd, null, null);
                const client_fd: i32 = @intCast(client_rc);
                if (client_fd < 0) return;
                defer _ = std.os.linux.close(client_fd);
                var buf: [1024]u8 = undefined;
                const r = std.os.linux.read(client_fd, &buf, buf.len);
                const rn: isize = @bitCast(r);
                if (rn <= 0) return;
                const req_str = buf[0..@intCast(rn)];
                if (std.mem.startsWith(u8, req_str, "CONNECT rules.example.invalid:80")) {
                    const est: []const u8 = "HTTP/1.1 200 Connection Established\r\n\r\n";
                    _ = std.os.linux.write(client_fd, est.ptr, est.len);
                    // Now read tunneled GET request
                    const r2 = std.os.linux.read(client_fd, &buf, buf.len);
                    const rn2: isize = @bitCast(r2);
                    if (rn2 <= 0) return;
                    const req2 = buf[0..@intCast(rn2)];
                    const resp: []const u8 = if (std.mem.startsWith(u8, req2, "GET /list.txt"))
                        "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nproxy.rule\n"
                    else
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    _ = std.os.linux.write(client_fd, resp.ptr, resp.len);
                }
            }
        }.serveProxy, .{sock});
        defer thread.join();

        const c_env = struct {
            extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
            extern "c" fn unsetenv(name: [*:0]const u8) c_int;
        };
        var proxy_url_buf: [64]u8 = undefined;
        const proxy_url = try std.fmt.bufPrint(&proxy_url_buf, "http://127.0.0.1:{d}\x00", .{proxy_port});
        _ = c_env.setenv("HTTP_PROXY", @ptrCast(proxy_url.ptr), 1);
        defer _ = c_env.unsetenv("HTTP_PROXY");

        var proxy_arena = std.heap.ArenaAllocator.init(allocator);
        defer proxy_arena.deinit();
        var client = std.http.Client{ .allocator = allocator, .io = io };
        defer client.deinit();
        initClientProxies(&client, proxy_arena.allocator());
        try std.testing.expect(client.http_proxy != null);

        const dest_path = "/tmp/polardns_test_webrule/proxied.txt";
        defer removeFile(dest_path);
        try fetchRule(allocator, &client, "http://rules.example.invalid/list.txt", dest_path, "PolarDNS/1.0");
        try std.testing.expect(getFileMtime(dest_path) != null);
    }
}
