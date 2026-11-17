const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});

    // Build options
    const lean = b.option(bool, "lean", "Ultra-lean size-reduction preset (disables ipset, hot-reload, web-rule, file-log, yaml; defaults to ReleaseSmall + strip)") orelse false;
    const default_features = !lean;

    const enable_tls = b.option(bool, "enable-tls", "Enable TLS support (DoT, DoH, server-tls)") orelse false;
    const enable_quic = b.option(bool, "enable-quic", "Enable QUIC / HTTP/3 support (DoH3, server-h3)") orelse false;
    const enable_ipset = b.option(bool, "enable-ipset", "Enable Linux ipset and nftables support") orelse default_features;
    const enable_hot_reload = b.option(bool, "enable-hot-reload", "Enable inotify-based rule hot reloading") orelse default_features;
    const enable_web_rule = b.option(bool, "enable-web-rule", "Enable remote HTTP/HTTPS rule fetching") orelse default_features;
    const enable_file_log = b.option(bool, "enable-file-log", "Enable file logging and match logging") orelse default_features;
    const enable_yaml = b.option(bool, "enable-yaml", "Enable Clash/Mihomo YAML rule parsing") orelse default_features;
    const pie_opt = b.option(bool, "pie", "Build Position Independent Executable (PIE)");
    const strip_opt = b.option(bool, "strip", "Strip debug symbols");

    const std_optimize = b.standardOptimizeOption(.{});
    const optimize = if (lean and b.user_input_options.get("optimize") == null) .small else std_optimize;

    const pkg_version = "1.23.0";

    // Git commit detection
    const commit = getGitCommit(b);

    // Feature reflection
    var features_buf: [7][]const u8 = undefined;
    var features_count: usize = 0;
    if (enable_file_log) {
        features_buf[features_count] = "file-log";
        features_count += 1;
    }
    if (enable_hot_reload) {
        features_buf[features_count] = "hot-reload";
        features_count += 1;
    }
    if (enable_ipset) {
        features_buf[features_count] = "ipset";
        features_count += 1;
    }
    if (enable_quic) {
        features_buf[features_count] = "quic";
        features_count += 1;
    }
    if (enable_tls) {
        features_buf[features_count] = "tls";
        features_count += 1;
    }
    if (enable_web_rule) {
        features_buf[features_count] = "web-rule";
        features_count += 1;
    }
    if (enable_yaml) {
        features_buf[features_count] = "yaml";
        features_count += 1;
    }

    std.mem.sort([]const u8, features_buf[0..features_count], {}, struct {
        fn lessThan(_: void, a: []const u8, b_str: []const u8) bool {
            return std.mem.order(u8, a, b_str) == .lt;
        }
    }.lessThan);

    const enabled_features = if (features_count == 0)
        "none"
    else
        b.allocator.dupe(u8, std.mem.join(b.allocator, ",", features_buf[0..features_count]) catch @panic("OOM")) catch @panic("OOM");

    const full_version = b.fmt("{s} (commit {s}, features: {s})", .{
        pkg_version,
        commit,
        enabled_features,
    });

    // Options module
    const build_options = b.addOptions();
    build_options.addOption([]const u8, "VERSION", full_version);
    build_options.addOption([]const u8, "GIT_COMMIT", commit);
    build_options.addOption([]const u8, "ENABLED_FEATURES", enabled_features);
    build_options.addOption(bool, "enable_tls", enable_tls);
    build_options.addOption(bool, "enable_quic", enable_quic);
    build_options.addOption(bool, "enable_ipset", enable_ipset);
    build_options.addOption(bool, "enable_hot_reload", enable_hot_reload);
    build_options.addOption(bool, "enable_web_rule", enable_web_rule);
    build_options.addOption(bool, "enable_file_log", enable_file_log);
    build_options.addOption(bool, "enable_yaml", enable_yaml);
    build_options.addOption(bool, "lean", lean);
    const build_options_mod = build_options.createModule();

    // C TOML parser (tomlc99) Translate-C module
    const toml_c = b.addTranslateC(.{
        .root_source_file = b.path("c/tomlc99/toml.h"),
        .target = target,
        .optimize = optimize,
    });
    const toml_mod = toml_c.createModule();

    // C TOML parser static library
    const toml_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "tomlc99",
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    toml_lib.root_module.addIncludePath(b.path("c"));
    toml_lib.root_module.addIncludePath(b.path("c/tomlc99"));
    toml_lib.root_module.addCSourceFile(.{
        .file = b.path("c/tomlc99/toml.c"),
        .flags = &.{"-std=c99"},
    });

    // Helper to configure a module with PolarDNS common dependencies
    const configureModule = struct {
        fn apply(
            builder: *std.Build,
            mod: *std.Build.Module,
            opts_mod: *std.Build.Module,
            toml_m: *std.Build.Module,
            t_lib: *std.Build.Step.Compile,
            with_tls: bool,
        ) void {
            mod.link_libc = true;
            mod.addImport("build_options", opts_mod);
            mod.addImport("tomlc99", toml_m);
            mod.addImport("toml", toml_m);
            mod.addImport("c", toml_m);
            mod.addIncludePath(builder.path("c"));
            mod.addIncludePath(builder.path("c/tomlc99"));
            mod.linkLibrary(t_lib);
            if (with_tls) {
                mod.linkSystemLibrary("ssl", .{});
                mod.linkSystemLibrary("crypto", .{});
            }
        }
    }.apply;

    // build_info module
    const build_info_mod = b.createModule(.{
        .root_source_file = b.path("src/build_info.zig"),
        .target = target,
        .optimize = optimize,
    });
    configureModule(b, build_info_mod, build_options_mod, toml_mod, toml_lib, enable_tls or enable_quic);

    // Check if src/main.zig exists, otherwise fallback to build_info.zig temporarily
    const main_path = if (fileExists(b, "src/main.zig"))
        b.path("src/main.zig")
    else
        b.path("src/build_info.zig");

    const polardns_mod = b.createModule(.{
        .root_source_file = main_path,
        .target = target,
        .optimize = optimize,
    });
    configureModule(b, polardns_mod, build_options_mod, toml_mod, toml_lib, enable_tls or enable_quic);
    polardns_mod.addImport("build_info", build_info_mod);

    // Binary artifact step: 'polardns'
    const exe = b.addExecutable(.{
        .name = "polardns",
        .root_module = polardns_mod,
    });

    if (pie_opt) |p| exe.pie = p;
    if (strip_opt) |s| {
        exe.root_module.strip = s;
    } else if (lean) {
        exe.root_module.strip = true;
    }

    b.installArtifact(exe);

    // Run step
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run PolarDNS");
    run_step.dependOn(&run_cmd.step);

    // Test step: 'zig build test'
    const test_step = b.step("test", "Run unit tests");

    const root_test_files = [_][]const u8{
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
        "src/test_cache_rules.zig",
        "src/test_all.zig",
        "src/iface_watcher.zig",
        "src/listener.zig",
        "src/ipset.zig",
        "src/config.zig",
        "src/opt.zig",
        "src/web_rule.zig",
        "src/main.zig",
    };

    for (root_test_files) |file_path| {
        if (fileExists(b, file_path)) {
            const test_mod = b.createModule(.{
                .root_source_file = b.path(file_path),
                .target = target,
                .optimize = optimize,
            });
            configureModule(b, test_mod, build_options_mod, toml_mod, toml_lib, enable_tls or enable_quic);
            test_mod.addImport("build_info", build_info_mod);

            const unit_test = b.addTest(.{
                .root_module = test_mod,
            });
            const run_test = b.addRunArtifact(unit_test);
            test_step.dependOn(&run_test.step);
        }
    }
}

fn fileExists(b: *std.Build, path: []const u8) bool {
    if (std.Io.Dir.cwd().access(b.graph.io, path, .{})) |_| {
        return true;
    } else |_| {
        return false;
    }
}

fn getGitCommit(b: *std.Build) []const u8 {
    const res = b.runFallible(&.{ "git", "rev-parse", "--short", "HEAD" }, .{ .stderr_behavior = .ignore });
    const commit = switch (res) {
        .success => |out| std.mem.trim(u8, out, " \t\r\n"),
        else => return "unknown",
    };
    if (commit.len == 0) return "unknown";

    if (isGitDirty(b)) {
        return b.fmt("{s}-dirty", .{commit});
    }
    return commit;
}

fn isGitDirty(b: *std.Build) bool {
    const diff1 = b.runFallible(&.{ "git", "diff", "--quiet", "--ignore-submodules", "--" }, .{ .stderr_behavior = .ignore });
    const modified = switch (diff1) {
        .bad_exit_code => true,
        else => false,
    };
    if (modified) return true;

    const diff2 = b.runFallible(&.{ "git", "diff", "--cached", "--quiet", "--ignore-submodules", "--" }, .{ .stderr_behavior = .ignore });
    const staged = switch (diff2) {
        .bad_exit_code => true,
        else => false,
    };
    return staged;
}
