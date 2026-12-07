// skein-onboard: the host's BRC-169 server, a skein app (skein next, event-first). Zig 0.16.0,
// wasm32-wasi, over the SDK (skein-sdk: `cbor`, `sk`, `app`, `check`, `dagjson`, `secp`, `signer`, and
// `chain` for bsvz's BRC-52 certificate code) — a path dependency on a local skein-sdk worktree while
// skein next is local.
//
//   zig build        → zig-out/bin/onboard.wasm
//   zig build bin    the same, written to bin/onboard.wasm (the app tree's module; committed)
//   zig build test   natively: the names, the decisions (register, profile), the
//                    facts, the answers (resolve, search, the manifest), the manifest file
//   zig build dist   zig-out/dist/onboard/: the app as a host installs it (etc/app.json and the
//                    committed bin/onboard.wasm, nothing else): the folder image/etc/apps.json names
//
// The build is reproducible: bin/onboard.wasm is what `zig build bin` writes.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const wasi = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .wasi });
    const exe = b.addExecutable(.{ .name = "onboard", .root_module = module(b, wasi, .ReleaseSafe, true) });
    b.installArtifact(exe);

    const bin = b.addUpdateSourceFiles();
    bin.addCopyFileToSource(exe.getEmittedBin(), "bin/onboard.wasm");
    b.step("bin", "write the module into the app tree: bin/onboard.wasm").dependOn(&bin.step);

    const dist = b.step("dist", "zig-out/dist/onboard/: etc/app.json and the committed bin/onboard.wasm, the clean install folder");
    dist.dependOn(&b.addInstallFile(b.path("etc/app.json"), "dist/onboard/etc/app.json").step);
    dist.dependOn(&b.addInstallFile(b.path("bin/onboard.wasm"), "dist/onboard/bin/onboard.wasm").step);

    // The manifest the tests check, copied at build time.
    const wf = b.addWriteFiles();
    _ = wf.addCopyFile(b.path("etc/app.json"), "app.json");
    const app_json = wf.add("app_json.zig",
        \\//! etc/app.json (copied at build time).
        \\pub const text = @embedFile("app.json");
        \\
    );
    const test_mod = module(b, b.standardTargetOptions(.{}), .Debug, false);
    test_mod.addImport("app_json", b.createModule(.{ .root_source_file = app_json }));
    const tests = b.addTest(.{ .root_module = test_mod });
    const test_step = b.step("test", "natively: the names, the decisions, the facts, the answers, the manifest file");
    test_step.dependOn(&b.addRunArtifact(tests).step);
}

fn module(b: *std.Build, t: std.Build.ResolvedTarget, o: std.builtin.OptimizeMode, strip: bool) *std.Build.Module {
    // No wallet: the codecs, the signature checks, the program helpers, the signer client, and the
    // chain module for bsvz (`chain.bsvz.auth.certificates`, BRC-52).
    const sdk = b.dependency("skein_sdk", .{ .target = t, .optimize = o, .wallet = false, .chain = true });
    return b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = t,
        .optimize = o,
        .strip = strip,
        .imports = &.{
            .{ .name = "cbor", .module = sdk.module("cbor") },
            .{ .name = "sk", .module = sdk.module("sk") },
            .{ .name = "app", .module = sdk.module("app") },
            .{ .name = "check", .module = sdk.module("check") },
            .{ .name = "dagjson", .module = sdk.module("dagjson") },
            .{ .name = "secp", .module = sdk.module("secp") },
            .{ .name = "signer", .module = sdk.module("signer") },
            .{ .name = "chain", .module = sdk.module("chain") },
        },
    });
}
