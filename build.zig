const std = @import("std");

pub const CryptoBackend = enum {
    wolfssl,
};

pub const TargetPreset = enum {
    native,
    @"linux-amd64",
    @"linux-amd64v3",
    @"linux-arm64",
    @"linux-amd64-musl",
    @"linux-amd64v3-musl",
    @"linux-arm64-musl",
    @"windows-amd64",
    @"windows-amd64v3",
    @"windows-arm64",
    @"darwin-amd64",
    @"darwin-amd64v3",
    @"darwin-arm64",
};

fn resolvePresetTarget(b: *std.Build, preset: TargetPreset) std.Build.ResolvedTarget {
    return switch (preset) {
        .native => b.standardTargetOptions(.{}),
        .@"linux-amd64" => b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .gnu,
        }),
        .@"linux-amd64v3" => b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .gnu,
            .cpu_model = .{ .explicit = &std.Target.x86.cpu.x86_64_v3 },
        }),
        .@"linux-arm64" => b.resolveTargetQuery(.{
            .cpu_arch = .aarch64,
            .os_tag = .linux,
            .abi = .gnu,
        }),
        .@"linux-amd64-musl" => b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .musl,
        }),
        .@"linux-amd64v3-musl" => b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .musl,
            .cpu_model = .{ .explicit = &std.Target.x86.cpu.x86_64_v3 },
        }),
        .@"linux-arm64-musl" => b.resolveTargetQuery(.{
            .cpu_arch = .aarch64,
            .os_tag = .linux,
            .abi = .musl,
        }),
        .@"windows-amd64" => b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .windows,
            .abi = .gnu,
        }),
        .@"windows-amd64v3" => b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .windows,
            .abi = .gnu,
            .cpu_model = .{ .explicit = &std.Target.x86.cpu.x86_64_v3 },
        }),
        .@"windows-arm64" => b.resolveTargetQuery(.{
            .cpu_arch = .aarch64,
            .os_tag = .windows,
            .abi = .gnu,
        }),
        .@"darwin-amd64" => b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .macos,
        }),
        .@"darwin-amd64v3" => b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .macos,
            .cpu_model = .{ .explicit = &std.Target.x86.cpu.x86_64_v3 },
        }),
        .@"darwin-arm64" => b.resolveTargetQuery(.{
            .cpu_arch = .aarch64,
            .os_tag = .macos,
        }),
    };
}

pub fn build(b: *std.Build) void {
    const target_preset = b.option(
        TargetPreset,
        "target-preset",
        "Cross-compilation target preset (linux-amd64, linux-amd64v3, linux-arm64, linux-amd64-musl, linux-amd64v3-musl, linux-arm64-musl, windows-amd64, windows-amd64v3, windows-arm64, darwin-amd64, darwin-amd64v3, darwin-arm64)",
    ) orelse .native;

    const target = if (target_preset == .native)
        b.standardTargetOptions(.{})
    else
        resolvePresetTarget(b, target_preset);

    // Build options: lean / modular feature flags matching polardns-main Cargo.toml
    const lean = b.option(bool, "lean", "Ultra-lean size-reduction preset (disables ipset, hot-reload, web-rule, file-log, yaml, regex, aho-corasick; defaults to .small + strip)") orelse false;
    const default_features = !lean;

    const enable_tls = b.option(bool, "enable-tls", "Enable TLS support (DoT, DoH, server-tls)") orelse false;
    const opt_enable_tls12 = b.option(bool, "enable-tls12", "Enable legacy TLS 1.2 support alongside TLS 1.3");
    const enable_quic = b.option(bool, "enable-quic", "Enable QUIC / HTTP/3 support (DoH3, DoQ, server-h3)") orelse false;
    const opt_enable_server_dot = b.option(bool, "enable-server-dot", "Enable local DNS-over-TLS (DoT) server listener");
    const opt_enable_server_doh = b.option(bool, "enable-server-doh", "Enable local DNS-over-HTTPS (DoH) server listener");
    const opt_enable_server_tls = b.option(bool, "enable-server-tls", "Enable local TLS server listeners (DoT + DoH)");
    const enable_server_h3 = b.option(bool, "enable-server-h3", "Enable local QUIC/HTTP3 (DoH3 + DoQ) server listeners") orelse enable_quic;
    const enable_upstream_h3 = b.option(bool, "enable-upstream-h3", "Enable upstream QUIC/HTTP3 (DoH3 + DoQ) clients") orelse enable_quic;

    const opt_enable_ipset = b.option(bool, "enable-ipset", "Enable Linux ipset and nftables support");
    const opt_enable_hot_reload = b.option(bool, "enable-hot-reload", "Enable inotify-based rule hot reloading");
    const enable_web_rule = b.option(bool, "enable-web-rule", "Enable remote HTTP/HTTPS rule fetching") orelse default_features;
    const enable_file_log = b.option(bool, "enable-file-log", "Enable file logging and match logging") orelse default_features;
    const enable_toml = b.option(bool, "enable-toml", "Enable TOML configuration file parser (tomlc99)") orelse true;
    const enable_yaml = b.option(bool, "enable-yaml", "Enable Clash/Mihomo YAML rule and config parsing") orelse default_features;
    const enable_regex = b.option(bool, "enable-regex", "Enable DOMAIN-REGEX NFA engine") orelse default_features;
    const enable_aho_corasick = b.option(bool, "enable-aho-corasick", "Enable multi-pattern DOMAIN-KEYWORD prefix-bucketed matcher") orelse default_features;

    const pie_opt = b.option(bool, "pie", "Build Position Independent Executable (PIE)");
    const strip_opt = b.option(bool, "strip", "Strip debug symbols");
    const crypto_backend = b.option(
        CryptoBackend,
        "crypto-backend",
        "Crypto backend provider: wolfssl (wolfssl + ngtcp2 + nghttp3 + ngtcp2_crypto_wolfssl)",
    ) orelse .wolfssl;
    const wolfssl_include_dir = b.option([]const u8, "wolfssl-include-dir", "Optional custom wolfSSL header include directory");
    const wolfssl_lib_dir = b.option([]const u8, "wolfssl-lib-dir", "Optional custom wolfSSL library search directory");
    const ngtcp2_include_dir = b.option([]const u8, "ngtcp2-include-dir", "Optional custom ngtcp2 header include directory");
    const ngtcp2_lib_dir = b.option([]const u8, "ngtcp2-lib-dir", "Optional custom ngtcp2 library search directory");
    const nghttp3_include_dir = b.option([]const u8, "nghttp3-include-dir", "Optional custom nghttp3 header include directory");
    const nghttp3_lib_dir = b.option([]const u8, "nghttp3-lib-dir", "Optional custom nghttp3 library search directory");

    const std_optimize = b.standardOptimizeOption(.{});
    const has_explicit_opt = b.user_input_options.get("optimize") != null or b.user_input_options.get("release") != null;
    const optimize = if (lean and !has_explicit_opt) .small else std_optimize;

    const pkg_version = "1.23.1";

    // Git commit detection
    const commit = getGitCommit(b);

    const default_srv_tls = opt_enable_server_tls orelse enable_tls;
    const eff_dot = opt_enable_server_dot orelse default_srv_tls;
    const eff_doh = opt_enable_server_doh orelse default_srv_tls;
    const eff_server_tls = eff_dot or eff_doh;
    const any_tls = enable_tls or eff_server_tls;
    const enable_tls12 = opt_enable_tls12 orelse any_tls;
    const any_quic = enable_server_h3 or enable_upstream_h3;

    const BuildOptionsCfg = struct {
        pkg_version: []const u8,
        commit: []const u8,
        default_features: bool,
        lean: bool,
        any_tls: bool,
        enable_tls12: bool,
        any_quic: bool,
        eff_dot: bool,
        eff_doh: bool,
        enable_server_h3: bool,
        enable_upstream_h3: bool,
        opt_enable_ipset: ?bool,
        opt_enable_hot_reload: ?bool,
        enable_web_rule: bool,
        enable_file_log: bool,
        enable_toml: bool,
        enable_yaml: bool,
        enable_regex: bool,
        enable_aho_corasick: bool,
        crypto_backend: CryptoBackend,

        fn createModule(self: @This(), builder: *std.Build, os_tag: std.Target.Os.Tag) *std.Build.Module {
            const tgt_is_linux = os_tag == .linux;
            const tgt_enable_ipset = (self.opt_enable_ipset orelse self.default_features) and tgt_is_linux;
            const tgt_enable_hot_reload = (self.opt_enable_hot_reload orelse self.default_features) and tgt_is_linux;

            var features_buf: [32][]const u8 = undefined;
            var features_count: usize = 0;
            if (self.enable_aho_corasick) {
                features_buf[features_count] = "aho-corasick";
                features_count += 1;
            }
            if (self.enable_file_log) {
                features_buf[features_count] = "file-log";
                features_count += 1;
            }
            if (tgt_enable_hot_reload) {
                features_buf[features_count] = "hot-reload";
                features_count += 1;
            }
            if (tgt_enable_ipset) {
                features_buf[features_count] = "ipset";
                features_count += 1;
            }
            if (self.any_quic) {
                features_buf[features_count] = "quic";
                features_count += 1;
            }
            if (self.enable_regex) {
                features_buf[features_count] = "regex";
                features_count += 1;
            }
            if (self.eff_doh) {
                features_buf[features_count] = "server-doh";
                features_count += 1;
            }
            if (self.eff_dot) {
                features_buf[features_count] = "server-dot";
                features_count += 1;
            }
            if (self.enable_server_h3) {
                features_buf[features_count] = "server-h3";
                features_count += 1;
            }
            if (self.any_tls) {
                features_buf[features_count] = "tls";
                features_count += 1;
            }
            if (self.enable_tls12 and self.any_tls) {
                features_buf[features_count] = "tls12";
                features_count += 1;
            }
            if (self.enable_toml) {
                features_buf[features_count] = "toml";
                features_count += 1;
            }
            if (self.enable_upstream_h3) {
                features_buf[features_count] = "upstream-h3";
                features_count += 1;
            }
            if (self.enable_web_rule) {
                features_buf[features_count] = "web-rule";
                features_count += 1;
            }
            if (self.enable_yaml) {
                features_buf[features_count] = "yaml";
                features_count += 1;
            }
            if (self.crypto_backend == .wolfssl and (self.any_tls or self.any_quic)) {
                features_buf[features_count] = "wolfssl";
                features_count += 1;
                if (self.any_quic) {
                    features_buf[features_count] = "ngtcp2";
                    features_count += 1;
                    features_buf[features_count] = "ngtcp2_crypto_wolfssl";
                    features_count += 1;
                    features_buf[features_count] = "nghttp3";
                    features_count += 1;
                }
            }

            std.mem.sort([]const u8, features_buf[0..features_count], {}, struct {
                fn lessThan(_: void, a: []const u8, b_str: []const u8) bool {
                    return std.mem.order(u8, a, b_str) == .lt;
                }
            }.lessThan);

            const enabled_features = if (features_count == 0)
                "none"
            else
                std.mem.join(builder.allocator, ",", features_buf[0..features_count]) catch @panic("OOM");

            const full_version = builder.fmt("{s} (commit {s}, features: {s})", .{
                self.pkg_version,
                self.commit,
                enabled_features,
            });

            const opts = builder.addOptions();
            opts.addOption([]const u8, "VERSION", full_version);
            opts.addOption([]const u8, "GIT_COMMIT", self.commit);
            opts.addOption([]const u8, "ENABLED_FEATURES", enabled_features);
            opts.addOption(CryptoBackend, "crypto_backend", self.crypto_backend);
            opts.addOption(bool, "is_wolfssl", self.crypto_backend == .wolfssl);
            opts.addOption(bool, "enable_tls", self.any_tls);
            opts.addOption(bool, "enable_tls12", self.enable_tls12 and self.any_tls);
            opts.addOption(bool, "enable_quic", self.any_quic);
            opts.addOption(bool, "enable_server_tls", self.eff_dot or self.eff_doh);
            opts.addOption(bool, "enable_server_dot", self.eff_dot);
            opts.addOption(bool, "enable_server_doh", self.eff_doh);
            opts.addOption(bool, "enable_server_h3", self.enable_server_h3);
            opts.addOption(bool, "enable_upstream_h3", self.enable_upstream_h3);
            opts.addOption(bool, "enable_ipset", tgt_enable_ipset);
            opts.addOption(bool, "enable_hot_reload", tgt_enable_hot_reload);
            opts.addOption(bool, "enable_web_rule", self.enable_web_rule);
            opts.addOption(bool, "enable_file_log", self.enable_file_log);
            opts.addOption(bool, "enable_toml", self.enable_toml);
            opts.addOption(bool, "enable_yaml", self.enable_yaml);
            opts.addOption(bool, "enable_regex", self.enable_regex);
            opts.addOption(bool, "enable_aho_corasick", self.enable_aho_corasick);
            opts.addOption(bool, "lean", self.lean);
            return opts.createModule();
        }
    };

    const opts_cfg = BuildOptionsCfg{
        .pkg_version = pkg_version,
        .commit = commit,
        .default_features = default_features,
        .lean = lean,
        .any_tls = any_tls,
        .enable_tls12 = enable_tls12,
        .any_quic = any_quic,
        .eff_dot = eff_dot,
        .eff_doh = eff_doh,
        .enable_server_h3 = enable_server_h3,
        .enable_upstream_h3 = enable_upstream_h3,
        .opt_enable_ipset = opt_enable_ipset,
        .opt_enable_hot_reload = opt_enable_hot_reload,
        .enable_web_rule = enable_web_rule,
        .enable_file_log = enable_file_log,
        .enable_toml = enable_toml,
        .enable_yaml = enable_yaml,
        .enable_regex = enable_regex,
        .enable_aho_corasick = enable_aho_corasick,
        .crypto_backend = crypto_backend,
    };
    const build_options_mod = opts_cfg.createModule(b, target.result.os.tag);

    const is_small_mode = optimize == .small;
    const need_crypto = any_tls or any_quic;

    const toml_c_flags: []const []const u8 = if (is_small_mode)
        &.{ "-std=c99", "-Os", "-ffunction-sections", "-fdata-sections", "-fomit-frame-pointer" }
    else switch (optimize) {
        .debug => &.{ "-std=c99", "-O0", "-g" },
        .safe => &.{ "-std=c99", "-O2", "-ffunction-sections", "-fdata-sections" },
        .fast => &.{ "-std=c99", "-O3", "-ffunction-sections", "-fdata-sections" },
        .small => &.{ "-std=c99", "-Os", "-ffunction-sections", "-fdata-sections", "-fomit-frame-pointer" },
    };
    const toml_c_flags_darwin_small: []const []const u8 = &.{ "-std=c99", "-Os", "-ffunction-sections", "-fdata-sections" };

    const createTomlLib = struct {
        fn build(
            builder: *std.Build,
            tgt: std.Build.ResolvedTarget,
            opt: std.builtin.OptimizeMode,
            c_flags: []const []const u8,
            lib_name: []const u8,
        ) *std.Build.Step.Compile {
            const eff_flags = if (opt == .small and tgt.result.os.tag == .macos)
                toml_c_flags_darwin_small
            else
                c_flags;
            const lib = builder.addLibrary(.{
                .linkage = .static,
                .name = lib_name,
                .root_module = builder.createModule(.{
                    .target = tgt,
                    .optimize = opt,
                    .link_libc = true,
                }),
            });
            lib.root_module.addIncludePath(builder.path("c/tomlc99"));
            lib.root_module.addCSourceFile(.{
                .file = builder.path("c/tomlc99/toml.c"),
                .flags = eff_flags,
            });
            return lib;
        }
    }.build;

    // C TOML parser static library (only built and linked when enable_toml is true)
    const toml_lib: ?*std.Build.Step.Compile = if (enable_toml)
        createTomlLib(b, target, optimize, toml_c_flags, "tomlc99")
    else
        null;

    const CryptoOptions = struct {
        backend: CryptoBackend = .wolfssl,
        wolfssl_include_dir: ?[]const u8 = null,
        wolfssl_lib_dir: ?[]const u8 = null,
        ngtcp2_include_dir: ?[]const u8 = null,
        ngtcp2_lib_dir: ?[]const u8 = null,
        nghttp3_include_dir: ?[]const u8 = null,
        nghttp3_lib_dir: ?[]const u8 = null,
    };

    const crypto_opts = CryptoOptions{
        .backend = crypto_backend,
        .wolfssl_include_dir = wolfssl_include_dir,
        .wolfssl_lib_dir = wolfssl_lib_dir,
        .ngtcp2_include_dir = ngtcp2_include_dir,
        .ngtcp2_lib_dir = ngtcp2_lib_dir,
        .nghttp3_include_dir = nghttp3_include_dir,
        .nghttp3_lib_dir = nghttp3_lib_dir,
    };

    // Helper to configure a module with PolarDNS common dependencies and size optimizations
    const configureModule = struct {
        fn apply(
            builder: *std.Build,
            mod: *std.Build.Module,
            opts_mod: *std.Build.Module,
            t_lib: ?*std.Build.Step.Compile,
            with_crypto: bool,
            with_quic: bool,
            crypto: CryptoOptions,
            is_small: bool,
            os_tag: std.Target.Os.Tag,
        ) void {
            mod.link_libc = true;
            mod.addImport("build_options", opts_mod);
            if (t_lib) |lib| {
                mod.linkLibrary(lib);
            }
            if (is_small) {
                // Windows PE64/ARM64 SEH requires unwind tables for mingw-w64 CRT inline .seh_* directives.
                if (os_tag != .windows) {
                    mod.unwind_tables = .none;
                }
                // Darwin ABI (especially ARM64) relies on frame pointers; omit only on non-Darwin targets.
                if (os_tag != .macos) {
                    mod.omit_frame_pointer = true;
                }
            }
            if (os_tag == .windows) {
                mod.linkSystemLibrary("ws2_32", .{});
                mod.linkSystemLibrary("iphlpapi", .{});
                mod.linkSystemLibrary("advapi32", .{});
                mod.linkSystemLibrary("crypt32", .{});
            }
            if (with_crypto) {
                const is_musl = mod.resolved_target != null and mod.resolved_target.?.result.abi.isMusl();
                const sys_lib_mode: std.builtin.LinkMode = if (is_musl) .static else .dynamic;

                const arch_name = if (mod.resolved_target) |rt| @tagName(rt.result.cpu.arch) else "native";
                const arch_embedded_lib = builder.fmt("c/wolfssl-embedded-{s}/lib/libwolfssl.a", .{arch_name});
                const arch_embedded_inc = builder.fmt("c/wolfssl-embedded-{s}/include", .{arch_name});
                const has_arch_embedded = fileExists(builder, arch_embedded_lib);
                const has_default_embedded = fileExists(builder, "c/wolfssl-embedded/lib/libwolfssl.a");

                if (crypto.wolfssl_include_dir) |inc_dir| {
                    mod.addIncludePath(.{ .cwd_relative = inc_dir });
                } else if (is_musl and has_arch_embedded) {
                    mod.addIncludePath(builder.path(arch_embedded_inc));
                } else if (is_musl and has_default_embedded) {
                    mod.addIncludePath(builder.path("c/wolfssl-embedded/include"));
                }

                if (is_musl) {
                    if (crypto.wolfssl_lib_dir) |lib_dir| {
                        mod.addObjectFile(.{ .cwd_relative = builder.fmt("{s}/libwolfssl.a", .{lib_dir}) });
                    } else if (has_arch_embedded) {
                        mod.addObjectFile(builder.path(arch_embedded_lib));
                    } else if (has_default_embedded) {
                        mod.addObjectFile(builder.path("c/wolfssl-embedded/lib/libwolfssl.a"));
                    } else {
                        mod.linkSystemLibrary("wolfssl", .{ .preferred_link_mode = sys_lib_mode });
                    }
                } else {
                    if (crypto.wolfssl_lib_dir) |lib_dir| {
                        mod.addLibraryPath(.{ .cwd_relative = lib_dir });
                    }
                    mod.linkSystemLibrary("wolfssl", .{ .preferred_link_mode = sys_lib_mode });
                }
                if (is_musl) {
                    mod.addCSourceFile(.{
                        .file = builder.path("c/glibc_musl_compat.c"),
                        .flags = &.{ "-std=c99", "-O2", "-ffunction-sections", "-fdata-sections" },
                    });
                }
                if (os_tag == .windows) {
                    mod.linkSystemLibrary("bcrypt", .{});
                }
                const is_x86_64 = mod.resolved_target != null and mod.resolved_target.?.result.cpu.arch == .x86_64;
                if (with_quic) {
                    if (crypto.ngtcp2_include_dir) |inc_dir| {
                        mod.addIncludePath(.{ .cwd_relative = inc_dir });
                    } else if (is_musl and is_x86_64) {
                        mod.addIncludePath(.{ .cwd_relative = "/usr/include" });
                    }
                    if (crypto.nghttp3_include_dir) |inc_dir| {
                        mod.addIncludePath(.{ .cwd_relative = inc_dir });
                    } else if (is_musl and is_x86_64) {
                        mod.addIncludePath(.{ .cwd_relative = "/usr/include" });
                    }
                    if (is_musl) {
                        if (crypto.ngtcp2_lib_dir) |lib_dir| {
                            mod.addObjectFile(.{ .cwd_relative = builder.fmt("{s}/libngtcp2.a", .{lib_dir}) });
                        } else if (is_x86_64 and fileExists(builder, "/usr/lib/x86_64-linux-gnu/libngtcp2.a")) {
                            mod.addObjectFile(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu/libngtcp2.a" });
                        } else {
                            mod.linkSystemLibrary("ngtcp2", .{ .preferred_link_mode = sys_lib_mode });
                        }
                        if (crypto.nghttp3_lib_dir) |lib_dir| {
                            mod.addObjectFile(.{ .cwd_relative = builder.fmt("{s}/libnghttp3.a", .{lib_dir}) });
                        } else if (is_x86_64 and fileExists(builder, "/usr/lib/x86_64-linux-gnu/libnghttp3.a")) {
                            mod.addObjectFile(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu/libnghttp3.a" });
                        } else {
                            mod.linkSystemLibrary("nghttp3", .{ .preferred_link_mode = sys_lib_mode });
                        }
                    } else {
                        if (crypto.ngtcp2_lib_dir) |lib_dir| {
                            mod.addLibraryPath(.{ .cwd_relative = lib_dir });
                        }
                        mod.linkSystemLibrary("ngtcp2", .{ .preferred_link_mode = sys_lib_mode });
                        if (crypto.nghttp3_lib_dir) |lib_dir| {
                            mod.addLibraryPath(.{ .cwd_relative = lib_dir });
                        }
                        mod.linkSystemLibrary("nghttp3", .{ .preferred_link_mode = sys_lib_mode });
                    }
                    mod.addIncludePath(builder.path("c/ngtcp2_wolfssl"));
                    const quic_c_flags: []const []const u8 = if (os_tag == .windows)
                        (if (is_small)
                            &.{ "-std=c99", "-Os", "-ffunction-sections", "-fdata-sections", "-DWIN32", "-D_WIN32_WINNT=0x0601", "-DWIN32_LEAN_AND_MEAN" }
                        else
                            &.{ "-std=c99", "-O2", "-ffunction-sections", "-fdata-sections", "-DWIN32", "-D_WIN32_WINNT=0x0601", "-DWIN32_LEAN_AND_MEAN" })
                    else
                        (if (is_small)
                            &.{ "-std=c99", "-Os", "-ffunction-sections", "-fdata-sections", "-DHAVE_NETINET_IN_H", "-DHAVE_ARPA_INET_H" }
                        else
                            &.{ "-std=c99", "-O2", "-ffunction-sections", "-fdata-sections", "-DHAVE_NETINET_IN_H", "-DHAVE_ARPA_INET_H" });
                    mod.addCSourceFile(.{
                        .file = builder.path("c/ngtcp2_wolfssl/shared.c"),
                        .flags = quic_c_flags,
                    });
                    mod.addCSourceFile(.{
                        .file = builder.path("c/ngtcp2_wolfssl/wolfssl.c"),
                        .flags = quic_c_flags,
                    });
                    mod.addCSourceFile(.{
                        .file = builder.path("c/ngtcp2_wolfssl/polardns_quic.c"),
                        .flags = quic_c_flags,
                    });
                }
            }
        }
    }.apply;

    // build_info module (pure metadata; no toml_lib or TLS linking needed)
    const build_info_mod = b.createModule(.{
        .root_source_file = b.path("src/build_info.zig"),
        .target = target,
        .optimize = optimize,
    });
    configureModule(b, build_info_mod, build_options_mod, null, false, false, crypto_opts, is_small_mode, target.result.os.tag);

    // Check if src/main.zig exists, otherwise fallback to build_info.zig
    const main_path = if (fileExists(b, "src/main.zig"))
        b.path("src/main.zig")
    else
        b.path("src/build_info.zig");

    const polardns_mod = b.createModule(.{
        .root_source_file = main_path,
        .target = target,
        .optimize = optimize,
    });
    configureModule(b, polardns_mod, build_options_mod, toml_lib, need_crypto, any_quic, crypto_opts, is_small_mode, target.result.os.tag);
    polardns_mod.addImport("build_info", build_info_mod);

    // Binary artifact step: 'polardns'
    const is_musl = target.result.os.tag == .linux and target.result.abi.isMusl();
    const exe = b.addExecutable(.{
        .name = "polardns",
        .root_module = polardns_mod,
        .linkage = if (is_musl) .static else null,
    });
    exe.link_function_sections = true;
    exe.link_data_sections = true;
    exe.link_gc_sections = true;
    if (is_small_mode and target.result.os.tag == .linux) {
        exe.lto = .full;
    }

    if (pie_opt) |p| exe.pie = p;
    if (strip_opt) |s| {
        exe.root_module.strip = s;
    } else if (is_small_mode) {
        exe.root_module.strip = true;
    }

    b.installArtifact(exe);

    // Step to explicitly build embedded wolfSSL from source
    const build_embedded_wolfssl_step = b.step("build-embedded-wolfssl", "Build embedded low-memory wolfSSL static library for musl");
    const build_wolfssl_cmd = b.addSystemCommand(&.{
        "bash",
        "scripts/build-embedded-wolfssl.sh",
    });
    build_embedded_wolfssl_step.dependOn(&build_wolfssl_cmd.step);

    const has_embedded_wolfssl = fileExists(b, "c/wolfssl-embedded/lib/libwolfssl.a");
    if (is_musl and need_crypto and !has_embedded_wolfssl and crypto_opts.wolfssl_lib_dir == null) {
        exe.step.dependOn(&build_wolfssl_cmd.step);
    }

    // Run step
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run PolarDNS");
    run_step.dependOn(&run_cmd.step);

    // Cross-compilation verification step: 'zig build cross'
    // Builds Linux (gnu & musl: amd64, amd64v3, arm64), Windows (amd64, amd64v3, arm64), and Darwin (amd64, amd64v3, arm64)
    const cross_step = b.step("cross", "Cross-compile PolarDNS for Linux (gnu/musl), Windows, and Darwin (amd64, amd64v3, arm64)");
    const cross_presets = [_]struct { name: []const u8, preset: TargetPreset }{
        .{ .name = "polardns-linux-amd64", .preset = .@"linux-amd64" },
        .{ .name = "polardns-linux-amd64v3", .preset = .@"linux-amd64v3" },
        .{ .name = "polardns-linux-arm64", .preset = .@"linux-arm64" },
        .{ .name = "polardns-linux-amd64-musl", .preset = .@"linux-amd64-musl" },
        .{ .name = "polardns-linux-amd64v3-musl", .preset = .@"linux-amd64v3-musl" },
        .{ .name = "polardns-linux-arm64-musl", .preset = .@"linux-arm64-musl" },
        .{ .name = "polardns-windows-amd64", .preset = .@"windows-amd64" },
        .{ .name = "polardns-windows-amd64v3", .preset = .@"windows-amd64v3" },
        .{ .name = "polardns-windows-arm64", .preset = .@"windows-arm64" },
        .{ .name = "polardns-darwin-amd64", .preset = .@"darwin-amd64" },
        .{ .name = "polardns-darwin-amd64v3", .preset = .@"darwin-amd64v3" },
        .{ .name = "polardns-darwin-arm64", .preset = .@"darwin-arm64" },
    };
    const check_cross_tls_step = b.step("check-cross-tls", "Object-compile TLS+QUIC across all 12 cross targets without target wolfssl");
    var tls_opts_cfg = opts_cfg;
    tls_opts_cfg.lean = false;
    tls_opts_cfg.any_tls = true;
    tls_opts_cfg.enable_tls12 = true;
    tls_opts_cfg.any_quic = true;
    tls_opts_cfg.eff_dot = true;
    tls_opts_cfg.eff_doh = true;
    tls_opts_cfg.enable_server_h3 = true;
    tls_opts_cfg.enable_upstream_h3 = true;

    for (cross_presets) |cp| {
        const cp_target = resolvePresetTarget(b, cp.preset);
        const cp_os = cp_target.result.os.tag;
        const cp_toml: ?*std.Build.Step.Compile = if (enable_toml)
            createTomlLib(b, cp_target, optimize, toml_c_flags, b.fmt("tomlc99-{s}", .{cp.name}))
        else
            null;

        const cp_opts_mod = opts_cfg.createModule(b, cp_os);

        const cp_info_mod = b.createModule(.{
            .root_source_file = b.path("src/build_info.zig"),
            .target = cp_target,
            .optimize = optimize,
        });
        configureModule(b, cp_info_mod, cp_opts_mod, null, false, false, crypto_opts, is_small_mode, cp_os);

        const cp_mod = b.createModule(.{
            .root_source_file = main_path,
            .target = cp_target,
            .optimize = optimize,
        });
        configureModule(b, cp_mod, cp_opts_mod, cp_toml, need_crypto, any_quic, crypto_opts, is_small_mode, cp_os);
        cp_mod.addImport("build_info", cp_info_mod);

        const cp_is_musl = cp_os == .linux and cp_target.result.abi.isMusl();
        const cp_exe = b.addExecutable(.{
            .name = cp.name,
            .root_module = cp_mod,
            .linkage = if (cp_is_musl) .static else null,
        });
        cp_exe.link_function_sections = true;
        cp_exe.link_data_sections = true;
        cp_exe.link_gc_sections = true;
        if (is_small_mode and cp_os == .linux) {
            cp_exe.lto = .full;
        }
        if (pie_opt) |p| cp_exe.pie = p;
        if (strip_opt) |s| {
            cp_exe.root_module.strip = s;
        } else if (is_small_mode) {
            cp_exe.root_module.strip = true;
        }
        const install_cp = b.addInstallArtifact(cp_exe, .{});
        cross_step.dependOn(&install_cp.step);

        // Object-compile TLS+QUIC enabled modules across all 12 targets without linking wolfssl
        const cp_tls_opts_mod = tls_opts_cfg.createModule(b, cp_os);
        const cp_tls_info_mod = b.createModule(.{
            .root_source_file = b.path("src/build_info.zig"),
            .target = cp_target,
            .optimize = optimize,
        });
        configureModule(b, cp_tls_info_mod, cp_tls_opts_mod, null, false, false, crypto_opts, is_small_mode, cp_os);

        const cp_tls_mod = b.createModule(.{
            .root_source_file = main_path,
            .target = cp_target,
            .optimize = optimize,
        });
        configureModule(b, cp_tls_mod, cp_tls_opts_mod, null, false, false, crypto_opts, is_small_mode, cp_os);
        if (crypto_opts.wolfssl_include_dir) |inc_dir| {
            cp_tls_mod.addIncludePath(.{ .cwd_relative = inc_dir });
        } else if (cp_is_musl and has_embedded_wolfssl) {
            cp_tls_mod.addIncludePath(b.path("c/wolfssl-embedded/include"));
        }
        if (crypto_opts.ngtcp2_include_dir) |inc_dir| {
            cp_tls_mod.addIncludePath(.{ .cwd_relative = inc_dir });
        }
        if (crypto_opts.nghttp3_include_dir) |inc_dir| {
            cp_tls_mod.addIncludePath(.{ .cwd_relative = inc_dir });
        }
        cp_tls_mod.addImport("build_info", cp_tls_info_mod);

        const cp_tls_obj = b.addObject(.{
            .name = b.fmt("{s}-tls-check", .{cp.name}),
            .root_module = cp_tls_mod,
        });
        check_cross_tls_step.dependOn(&cp_tls_obj.step);
    }

    // Test step: 'zig build test'
    const test_step = b.step("test", "Run unit tests");

    const root_test_files = [_][]const u8{
        "src/os_compat.zig",
        "src/build_info.zig",
        "src/request_id.zig",
        "src/tag.zig",
        "src/utils.zig",
        "src/timer.zig",
        "src/event_loop.zig",
        "src/upstream.zig",
        "src/dns.zig",
        "src/cache.zig",
        "src/hosts.zig",
        "src/dnl.zig",
        "src/iface_watcher.zig",
        "src/listener.zig",
        "src/ipset.zig",
        "src/config.zig",
        "src/opt.zig",
        "src/web_rule.zig",
        "src/main.zig",
    };

    for (root_test_files) |test_file| {
        if (fileExists(b, test_file)) {
            const test_mod = b.createModule(.{
                .root_source_file = b.path(test_file),
                .target = target,
                .optimize = optimize,
            });
            configureModule(b, test_mod, build_options_mod, toml_lib, need_crypto, any_quic, crypto_opts, is_small_mode, target.result.os.tag);
            test_mod.addImport("build_info", build_info_mod);

            const unit_test = b.addTest(.{
                .root_module = test_mod,
            });
            const run_unit_test = b.addRunArtifact(unit_test);
            test_step.dependOn(&run_unit_test.step);
        }
    }
}

fn fileExists(b: *std.Build, path: []const u8) bool {
    if (b.root.access(b.graph.io, path, .{})) |_| {
        return true;
    } else |_| {
        return false;
    }
}

fn getGitCommit(b: *std.Build) []const u8 {
    const res = b.runFallible(&.{ "git", "rev-parse", "--short=9", "HEAD" }, .{ .stderr_behavior = .ignore });
    const commit = switch (res) {
        .success => |out| std.mem.trim(u8, out, " \r\n\t"),
        else => return "unknown",
    };
    if (commit.len == 0) return "unknown";
    return b.allocator.dupe(u8, commit) catch @panic("OOM");
}
