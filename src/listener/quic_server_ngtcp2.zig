//! QUIC DNS Server using ngtcp2 + wolfSSL + nghttp3.

const std = @import("std");
const os_compat = @import("../os_compat.zig");
const linux = os_compat.linux;
const posix = os_compat.posix;
const build_options = @import("build_options");
const enable_server_quic: bool = if (@hasDecl(build_options, "enable_server_h3")) build_options.enable_server_h3 else build_options.enable_quic;
const iface_watcher = @import("../iface_watcher.zig");
const SocketAddr = iface_watcher.SocketAddr;
const IpAddr = iface_watcher.IpAddr;
const udp = @import("udp.zig");
const utils = @import("../utils.zig");
const event_loop = @import("../event_loop.zig");
const tls_server = @import("tls_server.zig");
const timer = @import("../timer.zig");
const quic_c = @import("../quic_c_ngtcp2.zig");
const quic_server = @import("quic_server.zig");

pub const DNS_MAX_PACKET_SIZE = quic_server.DNS_MAX_PACKET_SIZE;
pub const STREAM_CLEANUP_INTERVAL_MS = quic_server.STREAM_CLEANUP_INTERVAL_MS;
pub const MAX_STREAMS_PER_CONN = quic_server.MAX_STREAMS_PER_CONN;
pub const DEFAULT_QUIC_IDLE_TIMEOUT_MS: u32 = 30_000;
pub const DEFAULT_QUIC_MAX_CONNS: usize = 1024;
pub const QuicAlpnMode = quic_server.QuicAlpnMode;
pub const QueryHandlerFn = quic_server.QueryHandlerFn;
pub const H3ResourceLimits = quic_server.H3ResourceLimits;

pub const QuicServer = if (enable_server_quic) struct {
    const QuicSniEntry = tls_server.SniEntry(quic_c.WOLFSSL_CTX, quic_c.wolfSSL_CTX_free);

    const QuicQueryJob = struct {
        server: *QuicServer,
        conn_id: u64,
        stream_id: i64,
        peer_addr: SocketAddr,
        query: []u8,
        resp_data: ?[]u8 = null,
    };

    fd: i32,
    stop_fd: i32,
    notify_fd: i32,
    addr: SocketAddr,
    iface: ?[]const u8,
    running: std.atomic.Value(bool),
    server_thread: ?std.Thread,
    worker_pool: *event_loop.TaskWorkerPool,
    owns_worker_pool: bool,
    handler: QueryHandlerFn,
    handler_ctx: *anyopaque,
    idle_timeout_ms: u32,
    max_client_connections: usize,
    limits: H3ResourceLimits,
    tls_config: tls_server.TlsServerConfig,
    mode: QuicAlpnMode,
    default_ctx: *quic_c.WOLFSSL_CTX,
    default_domains: std.ArrayListUnmanaged([]const u8) = .empty,
    sni_entries: std.ArrayListUnmanaged(QuicSniEntry) = .empty,
    c_server: ?*quic_c.polardns_quic_server_t = null,
    completed_lock: timer.SpinLock = .{},
    completed_jobs: std.ArrayListUnmanaged(*QuicQueryJob) = .empty,
    scratch_batch: std.ArrayListUnmanaged(*QuicQueryJob) = .empty,
    submitted_jobs: usize = 0,
    pending_worker_jobs: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    resp_pool_ptr: *udp.RespBufPool,
    owned_resp_pool: udp.RespBufPool = .{},
    recv_buf: []u8,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        buffer_size: usize,
        idle_timeout_ms: u32,
        tls_config: tls_server.TlsServerConfig,
        mode: QuicAlpnMode,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*QuicServer {
        return initWithCapacity(allocator, addr, iface, reuse_port, buffer_size, idle_timeout_ms, DEFAULT_QUIC_MAX_CONNS, tls_config, mode, handler, handler_ctx);
    }

    pub fn initWithCapacity(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        buffer_size: usize,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        tls_config: tls_server.TlsServerConfig,
        mode: QuicAlpnMode,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*QuicServer {
        return initWithPools(allocator, addr, iface, reuse_port, buffer_size, idle_timeout_ms, max_client_connections, tls_config, mode, null, handler, handler_ctx);
    }

    pub fn initWithPools(
        allocator: std.mem.Allocator,
        addr: SocketAddr,
        iface: ?[]const u8,
        reuse_port: bool,
        buffer_size: usize,
        idle_timeout_ms: u32,
        max_client_connections: usize,
        tls_config: tls_server.TlsServerConfig,
        mode: QuicAlpnMode,
        shared_pools: ?udp.SharedPools,
        handler: QueryHandlerFn,
        handler_ctx: *anyopaque,
    ) !*QuicServer {
        if (tls_config.cert_file == null and tls_config.cert_pairs.len == 0) {
            return error.NoCertificateConfigured;
        }

        const is_v6 = (addr.ip == .v6);
        const domain: u32 = if (is_v6) linux.AF.INET6 else linux.AF.INET;
        const sock_type: u32 = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;

        const fd_raw = linux.socket(domain, sock_type, 0);
        if (linux.errno(fd_raw) != .SUCCESS) return error.SocketCreationFailed;
        const fd: i32 = @intCast(fd_raw);
        errdefer _ = linux.close(fd);

        const stop_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(stop_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const stop_fd: i32 = @intCast(stop_raw);
        errdefer _ = linux.close(stop_fd);

        const notify_raw = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(notify_raw) != .SUCCESS) return error.EventFdCreateFailed;
        const notify_fd: i32 = @intCast(notify_raw);
        errdefer _ = linux.close(notify_fd);

        const io_addr = udp.toIoIpAddress(addr);
        utils.configureListenerSocket(fd, io_addr, iface, true, iface != null) catch {
            if (iface != null) return error.AddressNotAvailable;
        };
        utils.setReusePort(fd, reuse_port) catch {};

        if (buffer_size > 0) {
            const buf_sz: c_int = @intCast(@min(buffer_size, std.math.maxInt(c_int)));
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&buf_sz)) catch {};
            _ = posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&buf_sz)) catch {};
        }

        var sa_storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        const sa_len = udp.fillSockAddr(addr, &sa_storage);

        const bind_rc = linux.bind(fd, @ptrCast(&sa_storage), sa_len);
        const err = linux.errno(bind_rc);
        if (err != .SUCCESS) {
            return switch (err) {
                .ADDRINUSE => error.AddressInUse,
                .ADDRNOTAVAIL => error.AddressNotAvailable,
                .ACCES, .PERM => error.AccessDenied,
                else => error.BindFailed,
            };
        }

        var default_domains: std.ArrayListUnmanaged([]const u8) = .empty;
        errdefer {
            for (default_domains.items) |d| allocator.free(d);
            default_domains.deinit(allocator);
        }

        var sni_entries: std.ArrayListUnmanaged(QuicSniEntry) = .empty;
        errdefer {
            for (sni_entries.items) |*e| e.deinit(allocator);
            sni_entries.deinit(allocator);
        }

        const is_doh3_c: c_int = if (mode == .DoH3) 1 else 0;

        const default_ctx = quic_c.polardns_quic_server_ctx_new(
            is_doh3_c,
            null,
            quicSniCallback,
        ) orelse return error.WolfsslCtxNewFailed;
        errdefer quic_c.wolfSSL_CTX_free(default_ctx);

        var primary_loaded = false;
        if (tls_config.cert_file) |cf| {
            const kf = tls_config.key_file orelse cf;
            const cf_z = try tls_server.dupeZ(allocator, cf);
            defer allocator.free(cf_z);
            const kf_z = try tls_server.dupeZ(allocator, kf);
            defer allocator.free(kf_z);
            if (quic_c.polardns_quic_server_load_cert(default_ctx, cf_z, kf_z) == 0) {
                tls_server.extractCertDomains(allocator, cf, &default_domains) catch {};
                primary_loaded = true;
            }
        }

        for (tls_config.cert_pairs) |cp| {
            const kf = cp.key orelse cp.cert;
            const cf_z = try tls_server.dupeZ(allocator, cp.cert);
            defer allocator.free(cf_z);
            const kf_z = try tls_server.dupeZ(allocator, kf);
            defer allocator.free(kf_z);
            if (!primary_loaded) {
                if (quic_c.polardns_quic_server_load_cert(default_ctx, cf_z, kf_z) == 0) {
                    tls_server.extractCertDomains(allocator, cp.cert, &default_domains) catch {};
                    primary_loaded = true;
                }
                continue;
            }

            const pair_ctx = quic_c.polardns_quic_server_ctx_new(
                is_doh3_c,
                null,
                null,
            ) orelse continue;

            if (quic_c.polardns_quic_server_load_cert(pair_ctx, cf_z, kf_z) == 0) {
                var entry = QuicSniEntry{ .ctx = pair_ctx };
                tls_server.extractCertDomains(allocator, cp.cert, &entry.domains) catch {};
                sni_entries.append(allocator, entry) catch {
                    entry.deinit(allocator);
                };
            } else {
                quic_c.wolfSSL_CTX_free(pair_ctx);
            }
        }

        if (!primary_loaded) {
            return error.NoCertificateConfigured;
        }

        const limits = H3ResourceLimits.fromProfile(tls_config.h3_profile, tls_config.h3_low_memory);
        const owns_worker_pool = (shared_pools == null);
        const worker_pool = if (shared_pools) |sp| sp.worker_pool else try event_loop.TaskWorkerPool.init(allocator, 0);
        errdefer if (owns_worker_pool) worker_pool.deinit();

        const self = try allocator.create(QuicServer);
        errdefer allocator.destroy(self);
        const iface_copy: ?[]const u8 = if (iface) |i| try allocator.dupe(u8, i) else null;
        errdefer if (iface_copy) |ic| allocator.free(ic);
        const recv_buf = try allocator.alloc(u8, 65536);
        errdefer allocator.free(recv_buf);

        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .notify_fd = notify_fd,
            .addr = addr,
            .iface = iface_copy,
            .running = std.atomic.Value(bool).init(true),
            .server_thread = null,
            .worker_pool = worker_pool,
            .owns_worker_pool = owns_worker_pool,
            .handler = handler,
            .handler_ctx = handler_ctx,
            .idle_timeout_ms = if (idle_timeout_ms > 0) idle_timeout_ms else DEFAULT_QUIC_IDLE_TIMEOUT_MS,
            .max_client_connections = if (max_client_connections > 0) max_client_connections else 1024,
            .limits = limits,
            .tls_config = tls_config,
            .mode = mode,
            .default_ctx = default_ctx,
            .default_domains = default_domains,
            .sni_entries = sni_entries,
            .c_server = null,
            .resp_pool_ptr = if (shared_pools) |sp| sp.resp_pool else undefined,
            .owned_resp_pool = .{},
            .recv_buf = recv_buf,
            .allocator = allocator,
        };
        if (shared_pools == null) {
            self.resp_pool_ptr = &self.owned_resp_pool;
        }

        quic_c.polardns_quic_server_set_sni_arg(default_ctx, self);

        const native_fd = os_compat.nativeSocketForSsl(fd);
        if (native_fd < 0) return error.QuicServerInitFailed;
        const c_server = quic_c.polardns_quic_server_new(
            native_fd,
            is_doh3_c,
            default_ctx,
            self.idle_timeout_ms,
            onQueryCallback,
            self,
        ) orelse return error.QuicServerInitFailed;
        quic_c.polardns_quic_server_set_max_conns(c_server, self.max_client_connections);
        quic_c.polardns_quic_server_set_limits(
            c_server,
            limits.max_conn_data,
            limits.max_stream_data,
            MAX_STREAMS_PER_CONN,
            limits.max_header_list_size,
        );
        if (tls_config.doh_path.len > 0 and tls_config.doh_path.len < 256) {
            if (tls_server.dupeZ(allocator, tls_config.doh_path)) |path_z| {
                defer allocator.free(path_z);
                quic_c.polardns_quic_server_set_doh_path(c_server, path_z);
            } else |_| {}
        }
        self.c_server = c_server;
        errdefer {
            quic_c.polardns_quic_server_free(c_server);
            self.c_server = null;
        }

        self.server_thread = try std.Thread.spawn(.{ .stack_size = event_loop.getDefaultStackSize() }, serverLoop, .{self});
        return self;
    }

    pub fn deinit(self: *QuicServer) void {
        self.running.store(false, .release);
        const one: u64 = 1;
        _ = posix.system.write(self.stop_fd, std.mem.asBytes(&one).ptr, 8);
        if (self.server_thread) |t| t.join();

        if (self.owns_worker_pool) {
            self.worker_pool.deinitWithCleanup(cleanupPendingJob);
            self.owned_resp_pool.deinit(self.allocator);
        } else {
            self.drainSharedWorkerJobs();
        }

        self.completed_lock.lock();
        for (self.completed_jobs.items) |job| {
            self.freeQueryJob(job);
        }
        self.completed_jobs.deinit(self.allocator);
        self.completed_lock.unlock();
        self.scratch_batch.deinit(self.allocator);

        if (self.c_server) |cs| {
            quic_c.polardns_quic_server_free(cs);
            self.c_server = null;
        }

        for (self.sni_entries.items) |*e| e.deinit(self.allocator);
        self.sni_entries.deinit(self.allocator);

        for (self.default_domains.items) |d| self.allocator.free(d);
        self.default_domains.deinit(self.allocator);

        quic_c.wolfSSL_CTX_free(self.default_ctx);
        _ = linux.close(self.fd);
        _ = linux.close(self.stop_fd);
        _ = linux.close(self.notify_fd);
        self.allocator.free(self.recv_buf);
        if (self.iface) |i| self.allocator.free(i);
        self.allocator.destroy(self);
    }

    fn quicSniCallback(ssl: ?*quic_c.WOLFSSL, ad: ?*c_int, arg: ?*anyopaque) callconv(.c) c_int {
        if (ssl == null or arg == null) return 3; // SSL_TLSEXT_ERR_NOACK
        const server: *QuicServer = @ptrCast(@alignCast(arg.?));
        const sni_c = quic_c.wolfSSL_get_servername(ssl.?, 0);
        if (sni_c) |name_ptr| {
            const sni = std.mem.span(name_ptr);
            for (server.sni_entries.items) |entry| {
                if (entry.matches(sni)) {
                    _ = quic_c.wolfSSL_set_SSL_CTX(ssl.?, entry.ctx);
                    return 0; // SSL_TLSEXT_ERR_OK
                }
            }
            if (tls_server.matchesDomainList(server.default_domains.items, sni)) {
                return 0;
            }
            if (server.tls_config.strict_sni) {
                if (ad) |a| a.* = 112; // unrecognized_name alert
                return 2; // SSL_TLSEXT_ERR_ALERT_FATAL
            }
            return 0;
        } else {
            if (server.tls_config.strict_sni) {
                if (ad) |a| a.* = 112;
                return 2;
            }
            return 0;
        }
    }

    fn onQueryCallback(
        conn_id: u64,
        stream_id: i64,
        query_ptr: [*]const u8,
        query_len: usize,
        peer_addr_ptr: *const posix.sockaddr,
        peer_addrlen: posix.socklen_t,
        user_data: ?*anyopaque,
    ) callconv(.c) void {
        const self: *QuicServer = @ptrCast(@alignCast(user_data.?));
        var sa_copy: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        const copy_len: usize = @min(@as(usize, peer_addrlen), @sizeOf(linux.sockaddr.storage));
        const src_bytes: [*]const u8 = @ptrCast(peer_addr_ptr);
        const dst_bytes: [*]u8 = @ptrCast(&sa_copy);
        @memcpy(dst_bytes[0..copy_len], src_bytes[0..copy_len]);
        if (comptime os_compat.is_macos) {
            os_compat.fromNativeSockaddr(&sa_copy, @intCast(copy_len));
        }
        const peer_addr = udp.parseSockAddrStorageLen(&sa_copy, @intCast(copy_len));

        self.completed_lock.lock();
        if (self.submitted_jobs >= self.limits.client_max_pending) {
            self.completed_lock.unlock();
            if (self.c_server) |cs| {
                _ = quic_c.polardns_quic_server_reset_stream(cs, conn_id, stream_id);
            }
            return;
        }
        self.completed_lock.unlock();

        const query_dupe = self.allocator.dupe(u8, query_ptr[0..query_len]) catch {
            if (self.c_server) |cs| {
                _ = quic_c.polardns_quic_server_reset_stream(cs, conn_id, stream_id);
            }
            return;
        };
        const job = self.allocator.create(QuicQueryJob) catch {
            self.allocator.free(query_dupe);
            if (self.c_server) |cs| {
                _ = quic_c.polardns_quic_server_reset_stream(cs, conn_id, stream_id);
            }
            return;
        };
        job.* = .{
            .server = self,
            .conn_id = conn_id,
            .stream_id = stream_id,
            .peer_addr = peer_addr,
            .query = query_dupe,
            .resp_data = null,
        };

        self.completed_lock.lock();
        if (self.submitted_jobs >= self.limits.client_max_pending) {
            self.completed_lock.unlock();
            self.freeQueryJob(job);
            if (self.c_server) |cs| {
                _ = quic_c.polardns_quic_server_reset_stream(cs, conn_id, stream_id);
            }
            return;
        }
        self.completed_jobs.ensureTotalCapacity(self.allocator, self.submitted_jobs + 1) catch {
            self.completed_lock.unlock();
            self.freeQueryJob(job);
            if (self.c_server) |cs| {
                _ = quic_c.polardns_quic_server_reset_stream(cs, conn_id, stream_id);
            }
            return;
        };
        self.submitted_jobs += 1;
        self.completed_lock.unlock();

        _ = self.pending_worker_jobs.fetchAdd(1, .monotonic);
        self.worker_pool.submit(executeQueryJob, @ptrCast(job)) catch {
            _ = self.pending_worker_jobs.fetchSub(1, .monotonic);
            self.completed_lock.lock();
            if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
            self.completed_lock.unlock();
            self.freeQueryJob(job);
            if (self.c_server) |cs| {
                _ = quic_c.polardns_quic_server_reset_stream(cs, conn_id, stream_id);
            }
        };
    }

    fn executeQueryJob(ctx: *anyopaque) void {
        const job: *QuicQueryJob = @ptrCast(@alignCast(ctx));
        const self = job.server;
        defer _ = self.pending_worker_jobs.fetchSub(1, .release);

        if (self.resp_pool_ptr.acquire(self.allocator, DNS_MAX_PACKET_SIZE)) |resp_buf| {
            defer self.resp_pool_ptr.release(self.allocator, resp_buf);
            if (self.handler(self.handler_ctx, job.query, job.peer_addr, false, resp_buf)) |r_len| {
                if (r_len > 0 and r_len <= DNS_MAX_PACKET_SIZE) {
                    job.resp_data = self.allocator.dupe(u8, resp_buf[0..r_len]) catch null;
                }
            }
        }
        self.completed_lock.lock();
        self.completed_jobs.appendAssumeCapacity(job);
        self.completed_lock.unlock();

        const one: u64 = 1;
        _ = posix.system.write(self.notify_fd, std.mem.asBytes(&one).ptr, 8);
    }

    fn cleanupPendingJob(job_ptr: *anyopaque) void {
        const job: *QuicQueryJob = @ptrCast(@alignCast(job_ptr));
        _ = job.server.pending_worker_jobs.fetchSub(1, .release);
        job.server.freeQueryJob(job);
    }

    fn freeQueryJob(self: *QuicServer, job: *QuicQueryJob) void {
        self.allocator.free(job.query);
        if (job.resp_data) |r| self.allocator.free(r);
        self.allocator.destroy(job);
    }

    fn handleCompletedJobs(self: *QuicServer) void {
        var drain: u64 = 0;
        if (comptime os_compat.is_linux) {
            _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
        } else {
            while (true) {
                const rc = linux.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                const err = linux.errno(rc);
                if (err == .INTR) continue;
                if (err == .AGAIN or err != .SUCCESS or rc == 0) break;
            }
        }

        if (event_loop.swapCompletedBatch(*QuicQueryJob, self.allocator, &self.completed_lock, &self.completed_jobs, &self.submitted_jobs, &self.scratch_batch)) {
            var processed: usize = 0;
            defer {
                for (self.scratch_batch.items[processed..]) |rem| self.freeQueryJob(rem);
                event_loop.resetAndShrinkList(*QuicQueryJob, self.allocator, &self.scratch_batch, event_loop.SCRATCH_BATCH_SHRINK_KEEP);
            }
            for (self.scratch_batch.items) |job| {
                processed += 1;
                defer self.freeQueryJob(job);
                if (job.resp_data) |resp| {
                    if (self.c_server) |cs| {
                        const rc = quic_c.polardns_quic_server_send_response(
                            cs,
                            job.conn_id,
                            job.stream_id,
                            resp.ptr,
                            resp.len,
                        );
                        if (rc != 0) {
                            _ = quic_c.polardns_quic_server_reset_stream(cs, job.conn_id, job.stream_id);
                        }
                    }
                } else if (self.c_server) |cs| {
                    _ = quic_c.polardns_quic_server_reset_stream(cs, job.conn_id, job.stream_id);
                }
            }
            return;
        }

        while (true) {
            const job_opt: ?*QuicQueryJob = blk: {
                self.completed_lock.lock();
                defer self.completed_lock.unlock();
                if (self.completed_jobs.items.len == 0) break :blk null;
                if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
                break :blk self.completed_jobs.orderedRemove(0);
            };
            const job = job_opt orelse break;
            defer self.freeQueryJob(job);
            if (job.resp_data) |resp| {
                if (self.c_server) |cs| {
                    const rc = quic_c.polardns_quic_server_send_response(
                        cs,
                        job.conn_id,
                        job.stream_id,
                        resp.ptr,
                        resp.len,
                    );
                    if (rc != 0) {
                        _ = quic_c.polardns_quic_server_reset_stream(cs, job.conn_id, job.stream_id);
                    }
                }
            } else if (self.c_server) |cs| {
                _ = quic_c.polardns_quic_server_reset_stream(cs, job.conn_id, job.stream_id);
            }
        }
    }

    fn handleIncomingDatagrams(self: *QuicServer) void {
        const cs = self.c_server orelse return;
        const buf = self.recv_buf;
        var batch: usize = 0;
        while (batch < 64) : (batch += 1) {
            var sa_storage: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
            var sa_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
            const rc = linux.recvfrom(
                self.fd,
                buf.ptr,
                buf.len,
                0,
                @ptrCast(&sa_storage),
                &sa_len,
            );
            const err = linux.errno(rc);
            if (err != .SUCCESS) {
                if (err == .AGAIN) break;
                if (err == .INTR) continue;
                break;
            }
            if (rc == 0) break;

            const nread: usize = @intCast(rc);
            var native_buf: [128]u8 = undefined;
            const c_peer: *const posix.sockaddr = if (comptime os_compat.is_macos)
                @ptrCast(@alignCast(os_compat.toNativeSockaddr(&sa_storage, sa_len, &native_buf) orelse continue))
            else
                @ptrCast(&sa_storage);
            _ = quic_c.polardns_quic_server_process_datagram(
                cs,
                buf[0..nread].ptr,
                nread,
                c_peer,
                sa_len,
            );
        }
    }

    fn drainSharedWorkerJobs(self: *QuicServer) void {
        var pfd = [1]linux.pollfd{.{ .fd = self.notify_fd, .events = linux.POLL.IN, .revents = 0 }};
        while (self.pending_worker_jobs.load(.acquire) > 0) {
            _ = linux.poll(&pfd, 1, 5);
            if ((pfd[0].revents & linux.POLL.IN) != 0) {
                var drain: u64 = 0;
                if (comptime os_compat.is_linux) {
                    _ = posix.system.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                } else {
                    while (true) {
                        const rc = linux.read(self.notify_fd, std.mem.asBytes(&drain).ptr, 8);
                        const err = linux.errno(rc);
                        if (err == .INTR) continue;
                        if (err == .AGAIN or err != .SUCCESS or rc == 0) break;
                    }
                }
            }
            self.completed_lock.lock();
            while (self.completed_jobs.pop()) |job| {
                if (self.submitted_jobs > 0) self.submitted_jobs -= 1;
                self.completed_lock.unlock();
                self.freeQueryJob(job);
                self.completed_lock.lock();
            }
            self.completed_lock.unlock();
            std.Thread.yield() catch {};
        }
    }

    fn serverLoop(self: *QuicServer) void {
        while (self.running.load(.acquire)) {
            var poll_ms: c_int = 100;
            if (self.c_server) |cs| {
                _ = quic_c.polardns_quic_server_drive(cs, &poll_ms);
            }

            var pfds = [3]linux.pollfd{
                .{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = self.stop_fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = self.notify_fd, .events = linux.POLL.IN, .revents = 0 },
            };

            const poll_rc = linux.poll(&pfds, 3, poll_ms);
            const p_err = linux.errno(poll_rc);
            if (p_err != .SUCCESS) {
                if (p_err == .INTR) continue;
                break;
            }
            if (poll_rc > 0) {
                if ((pfds[1].revents & (linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0) break;
                if ((pfds[2].revents & linux.POLL.IN) != 0) {
                    self.handleCompletedJobs();
                }
                if ((pfds[0].revents & linux.POLL.IN) != 0) {
                    self.handleIncomingDatagrams();
                }
            }
        }
    }
} else struct {
    pub fn init(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: usize,
        _: u32,
        _: tls_server.TlsServerConfig,
        _: QuicAlpnMode,
        _: QueryHandlerFn,
        _: *anyopaque,
    ) !*QuicServer {
        return error.QuicDisabled;
    }
    pub fn initWithCapacity(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: usize,
        _: u32,
        _: usize,
        _: tls_server.TlsServerConfig,
        _: QuicAlpnMode,
        _: QueryHandlerFn,
        _: *anyopaque,
    ) !*QuicServer {
        return error.QuicDisabled;
    }
    pub fn initWithPools(
        _: std.mem.Allocator,
        _: SocketAddr,
        _: ?[]const u8,
        _: bool,
        _: usize,
        _: u32,
        _: usize,
        _: tls_server.TlsServerConfig,
        _: QuicAlpnMode,
        _: ?udp.SharedPools,
        _: QueryHandlerFn,
        _: *anyopaque,
    ) !*QuicServer {
        return error.QuicDisabled;
    }
    pub fn deinit(_: *QuicServer) void {}
};

fn mockHandler(_: *anyopaque, _: []const u8, _: SocketAddr, _: bool, _: []u8) ?usize {
    return 0;
}

test "quic_server_ngtcp2: initWithPools no cert error" {
    const allocator = std.testing.allocator;
    const sa = SocketAddr.parse("127.0.0.1:0", 0).?;
    var dummy: u8 = 0;

    const res = QuicServer.init(
        allocator,
        sa,
        null,
        false,
        65536,
        5000,
        .{},
        .DoQ,
        mockHandler,
        &dummy,
    );
    if (!enable_server_quic) {
        try std.testing.expectError(error.QuicDisabled, res);
    } else {
        try std.testing.expectError(error.NoCertificateConfigured, res);
    }
}

test "quic_server_ngtcp2: initWithPools with shared pools error handling" {
    const allocator = std.testing.allocator;
    const sa = SocketAddr.parse("127.0.0.1:0", 0).?;
    var dummy: u8 = 0;

    const wp = try event_loop.TaskWorkerPool.init(allocator, 2);
    defer wp.deinit();
    var rp = udp.RespBufPool{};
    defer rp.deinit(allocator);

    const pools = udp.SharedPools{
        .worker_pool = wp,
        .resp_pool = &rp,
    };

    const res = QuicServer.initWithPools(
        allocator,
        sa,
        null,
        false,
        65536,
        5000,
        16,
        .{},
        .DoH3,
        pools,
        mockHandler,
        &dummy,
    );
    if (!enable_server_quic) {
        try std.testing.expectError(error.QuicDisabled, res);
    } else {
        try std.testing.expectError(error.NoCertificateConfigured, res);
    }
}
