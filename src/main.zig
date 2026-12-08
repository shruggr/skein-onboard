//! onboard: the host's BRC-169 server, a skein app (skein next, event-first). It registers handles
//! (name@domain → an identity key), issues each its BRC-52 certificate AS THE INSTANCE, keeps each
//! holder's signed profile, and answers resolve, search and the manifest from the event index. Its
//! storage is facts and nothing else: no head.
//!
//! The rows (etc/app.json; the image puts the public paths at its root, image/etc/apps.json):
//!
//!   POST /onboard/register   request, role user, check onboard.registrable → step register
//!   POST /onboard/profile    request, role user, check onboard.profilable → step profile
//!   GET  /onboard/resolve    read, anyone → resolve       (BRC-169 §5.2, §5.3)
//!   GET  /onboard/search     read, anyone → search        (BRC-169 §5.6, by handle prefix)
//!   GET  /onboard/manifest.json  read, anyone → manifest  (BRC-169 §5.1: the instance's key)
//!
//! The facts (`<h>` a handle, a DNS label; `<hex>` an identity key in lower-case hex):
//!
//!   onboard/handle/<h>       one per issue: {handle, domain, subject, messagebox, serialNumber, at, request}
//!   onboard/key/<hex>        the key's one handle, on its first registration: {handle, subject, at, request}
//!   onboard/certificate/<h>  one per issue: {handle, domain, subject, messagebox, serialNumber, binding,
//!                            certificate, holder: {certificate, keyringForSubject}, at, request}
//!   onboard/profile/<h>      one per profile written: {handle, subject, profile, signature, at, request}
//!
//! A registration: `registrable` refuses (nothing written) a malformed body, a key other than the
//! caller's, a registration signature that does not verify, a reserved name, a key holding another
//! handle, a handle another key holds — as the row's check; the commit lands only if the instance's
//! head is still the one the check read, so of two racing registrations of a name the second is
//! checked again and refused. Its handler issues the certificate, both copies, AS THE INSTANCE (the
//! certifier is the instance's identity key, `self.identity`), asking the host only for key work: four
//! signing threads launched through the signer app (createSignature of each copy, encrypt of each
//! field key for the registrant) and awaited one per step. The first step draws the serial number,
//! the field keys and their IVs from the kernel's randomness, states the binding and the key's fact
//! (first time) and keeps what it drew; each signature is checked against `self.identity` before it
//! is kept; the last step states the certificate fact and answers the holder's copy. A failed key
//! operation, or a signature that does not verify, states no certificate. The names onboard may ask
//! the signer app under are in etc/app.json `calls` (level + protocol).
const std = @import("std");
const cbor = @import("cbor");
const cid = cbor.cidm;
const sk = @import("sk");
const app = @import("app");
const check = @import("check");
const dagjson = @import("dagjson");
const signer = @import("signer");
const bsvz = @import("bsvz");
const certs = bsvz.auth.certificates;
const ec = bsvz.primitives.ec;
const PW = bsvz.wallet.proto_wallet.ProtoWallet;

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
const b64 = std.base64.standard;

pub const NAME = "onboard";

pub const HANDLE_FACT = "onboard/handle/";
pub const KEY_FACT = "onboard/key/";
pub const CERTIFICATE_FACT = "onboard/certificate/";
pub const PROFILE_FACT = "onboard/profile/";

/// BRC-169 §4.5: base64(SHA-256("metanet-handles handle certificate v1")).
pub const HANDLE_TYPE = "XgCFdUfxEcI+3xtDjsIuSAjMl5EwzCUjsQc45ds1lC8=";
/// BRC-52's disabled revocation outpoint (revocation not implemented).
pub const NO_REVOCATION = "0000000000000000000000000000000000000000000000000000000000000000.0";

/// The registration signature: [2, "skein register"], key ID the username, counterparty anyone,
/// over `register <username>@<domain>`.
pub const REGISTER_PROTOCOL = "skein register";
/// The profile signature (skein #104): [1, "metanet handles profile"], key ID "1", counterparty anyone.
pub const PROFILE_PROTOCOL = "metanet handles profile";
pub const PROFILE_KEY_ID = "1";
pub const HANDLES_VERSION = "1.0";
/// §5.4: how long a resolution may be cached (s).
pub const RESOLUTION_TTL = 300;
pub const RESOLVE_PATH = "/.well-known/metanet-handles/resolve";
pub const SEARCH_PATH = "/.well-known/metanet-handles/search";
pub const SEARCH_MAX = 100;
pub const SEARCH_DEFAULT = 20;
pub const ORDFS_CONTENT = "https://api.1sat.app/content";
/// Labels a registration may not take.
pub const RESERVED = [_][]const u8{ "id", "host" };

pub fn main() u8 {
    return sk.main(NAME, run);
}

fn run(a: Allocator) !void {
    const in = try sk.input(a);
    const f = route(in) orelse return sk.report("onboard runs register, profile as request steps; registrable, profilable as checks; resolve, search, manifest as read rows");
    switch (f) {
        .register => return sk.answer(a, try register(a, in)),
        .profile => return sk.answer(a, try profileStep(a, in)),
        .registrable => return sk.answer(a, try registrable(a, try callArg(a, in))),
        .profilable => return sk.answer(a, try profilable(a, try callArg(a, in))),
        .resolve => return sk.answer(a, try resolve(a, try callArg(a, in))),
        .search => return sk.answer(a, try search(a, try callArg(a, in))),
        .manifest => return sk.answer(a, try manifest(a, in)),
    }
}

fn callArg(a: Allocator, in: Value) !Value {
    return cbor.decode(a, Value.bytesOf(in.get("arg")) orelse "") catch sk.report("the argument is not dag-cbor");
}

pub const Fn = enum { register, profile, registrable, profilable, resolve, search, manifest };

/// Which function an input is, and only the way the kernel runs it. Null: anything else.
pub fn route(in: Value) ?Fn {
    const kind = Value.str(in.get("kind")) orelse return null;
    if (eql(u8, kind, "step")) {
        const args = in.get("args") orelse return null;
        const f = Value.str(args.get("fn")) orelse return null;
        inline for (.{ Fn.register, Fn.profile }) |x| if (eql(u8, f, @tagName(x))) return x;
        return null;
    }
    if (eql(u8, kind, "call")) {
        const f = Value.str(in.get("fn")) orelse return null;
        if (check.isCheck(in)) {
            inline for (.{ Fn.registrable, Fn.profilable }) |x| if (eql(u8, f, @tagName(x))) return x;
            return null;
        }
        if (flag(in, "read")) {
            inline for (.{ Fn.resolve, Fn.search, Fn.manifest }) |x| if (eql(u8, f, @tagName(x))) return x;
        }
    }
    return null;
}

fn flag(v: Value, key: []const u8) bool {
    const x = v.get(key) orelse return false;
    return x == .bool and x.bool;
}

// ---------------------------------------------------------------- configuration

pub const Config = struct {
    domain: []const u8 = "localhost",
    origin: []const u8 = "",
    name: ?[]const u8 = null,
    note: ?[]const u8 = null,
    icon: ?[]const u8 = null,
    ordfs: []const u8 = ORDFS_CONTENT,
    /// The messagebox URL a new handle is certified with (null: not set — registration refuses).
    messagebox: ?[]const u8 = null,
};

/// `config.onboard` of the app record.
pub fn configFrom(a: Allocator, manifest_rec: Value) !Config {
    const all: Value = manifest_rec.get("config") orelse .null;
    const c: Value = all.get(NAME) orelse .null;
    var out: Config = .{};
    if (Value.str(c.get("domain"))) |d| if (d.len > 0) {
        out.domain = try std.ascii.allocLowerString(a, d);
    };
    out.origin = std.mem.trimEnd(u8, Value.str(c.get("origin")) orelse "", "/");
    if (out.origin.len == 0) out.origin = try std.fmt.allocPrint(a, "https://{s}", .{out.domain});
    out.name = nonEmpty(Value.str(c.get("name")));
    out.note = nonEmpty(Value.str(c.get("note")));
    out.icon = nonEmpty(Value.str(c.get("icon")));
    if (Value.str(c.get("ordfs"))) |o| out.ordfs = std.mem.trimEnd(u8, o, "/");
    out.messagebox = nonEmpty(std.mem.trimEnd(u8, Value.str(c.get("messagebox")) orelse "", "/"));
    return out;
}

fn nonEmpty(s: ?[]const u8) ?[]const u8 {
    const x = s orelse return null;
    return if (x.len == 0) null else x;
}

fn config(a: Allocator) !Config {
    return configFrom(a, try app.manifestOf(a, NAME));
}

// ---------------------------------------------------------------- small parts

/// A handle as a host name label: a-z, 0-9 and "-", 1 to 63, no "-" at either end.
pub fn isLabel(s: []const u8) bool {
    if (s.len == 0 or s.len > 63 or s[0] == '-' or s[s.len - 1] == '-') return false;
    for (s) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '-')) return false;
    return true;
}

pub fn isReserved(s: []const u8) bool {
    for (RESERVED) |r| if (eql(u8, r, s)) return true;
    return false;
}

fn isHex(s: []const u8) bool {
    if (s.len == 0 or s.len % 2 != 0) return false;
    for (s) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

pub fn base64(a: Allocator, b: []const u8) ![]u8 {
    const out = try a.alloc(u8, b64.Encoder.calcSize(b.len));
    return @constCast(b64.Encoder.encode(out, b));
}

pub fn unbase64(a: Allocator, s: []const u8) ?[]u8 {
    const n = b64.Decoder.calcSizeForSlice(s) catch return null;
    const out = a.alloc(u8, n) catch return null;
    b64.Decoder.decode(out, s) catch return null;
    return out;
}

/// One query parameter, percent-decoded as URLSearchParams decodes it ("+" a space), or null.
pub fn queryParam(a: Allocator, query: []const u8, key: []const u8) !?[]u8 {
    const q = if (query.len > 0 and query[0] == '?') query[1..] else query;
    var it = std.mem.splitScalar(u8, q, '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=');
        const k = try unescape(a, pair[0 .. eq orelse pair.len]);
        if (!eql(u8, k, key)) continue;
        return try unescape(a, if (eq) |i| pair[i + 1 ..] else "");
    }
    return null;
}

fn unescape(a: Allocator, s: []const u8) ![]u8 {
    var out = std.array_list.Managed(u8).init(a);
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c == '+') {
            try out.append(' ');
        } else if (c == '%' and i + 2 < s.len and std.ascii.isHex(s[i + 1]) and std.ascii.isHex(s[i + 2])) {
            try out.append(std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16) catch unreachable);
            i += 2;
        } else {
            try out.append(c);
        }
    }
    return out.items;
}

/// A 36-byte outpoint (txid in internal order, vout little-endian) as `<txid>_<vout>`.
pub fn outpointText(a: Allocator, b: []const u8) !?[]u8 {
    if (b.len != 36) return null;
    var txid: [32]u8 = undefined;
    for (0..32) |i| txid[i] = b[31 - i];
    const vout = std.mem.readInt(u32, b[32..36], .little);
    return try std.fmt.allocPrint(a, "{s}_{d}", .{ try std.fmt.allocPrint(a, "{x}", .{txid[0..]}), vout });
}

fn concat(a: Allocator, x: []const u8, y: []const u8) ![]u8 {
    return std.mem.concat(a, u8, &.{ x, y });
}

pub fn handleName(a: Allocator, h: []const u8) ![]u8 {
    return concat(a, HANDLE_FACT, h);
}
pub fn keyName(a: Allocator, key: []const u8) ![]u8 {
    return concat(a, KEY_FACT, try std.fmt.allocPrint(a, "{x}", .{key}));
}
pub fn certificateName(a: Allocator, h: []const u8) ![]u8 {
    return concat(a, CERTIFICATE_FACT, h);
}
pub fn profileName(a: Allocator, h: []const u8) ![]u8 {
    return concat(a, PROFILE_FACT, h);
}

/// The latest fact under `name` (one backward step in the index), its record, or null.
fn latest(a: Allocator, name: []const u8) !?Value {
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string(name));
    try q.put("latest", .{ .bool = true });
    const rows = try sk.events(a, q.value());
    if (rows != .array or rows.array.len == 0) return null;
    return rows.array[rows.array.len - 1].get("record");
}

fn at(in: Value) i128 {
    return Value.intOf(in.get("at")) orelse 0;
}

// ---------------------------------------------------------------- answers

/// A read's or a step's answer: `{status, type, body}`, the body JSON.
pub fn jsonAnswer(a: Allocator, status: u16, v: Value) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.int(status));
    try m.put("type", cbor.string("application/json"));
    try m.put("body", .{ .bytes = try dagjson.encode(a, v) });
    return m.value();
}

/// `{error}` with a status (the manifest's 503, as before).
fn plainError(a: Allocator, status: u16, message: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("error", cbor.string(message));
    return jsonAnswer(a, status, m.value());
}

/// `{status: "error", code, description}`: a step's refusal, in the shape the host gives a check's.
fn errorAnswer(a: Allocator, r: Refuse) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.string("error"));
    try m.put("code", cbor.string(r.code));
    try m.put("description", cbor.string(r.reason));
    return jsonAnswer(a, r.status, m.value());
}

/// §5.3: an error answer.
fn resolutionError(a: Allocator, status: u16, code: []const u8, message: []const u8) !Value {
    var e = cbor.MapBuilder.init(a);
    try e.put("code", cbor.string(code));
    try e.put("message", cbor.string(message));
    var m = cbor.MapBuilder.init(a);
    try m.put("metanetHandles", cbor.string(HANDLES_VERSION));
    try m.put("error", e.value());
    return jsonAnswer(a, status, m.value());
}

/// A refusal: a check's `{reject}`, or a step's answer.
pub const Refuse = struct { status: u16, code: []const u8, reason: []const u8 };

fn rejectOf(a: Allocator, r: Refuse) !Value {
    return check.reject(a, r.status, r.code, r.reason);
}

fn principalOf(arg: Value) ?[]const u8 {
    return check.principal(arg) orelse Value.bytesOf(arg.get("caller"));
}

// ---------------------------------------------------------------- the request's body

fn isPost(x: Value) bool {
    return eql(u8, Value.str(x.get("method")) orelse "", "POST");
}

// ---------------------------------------------------------------- register

/// What a registration's body says, checked.
pub const Registration = struct { username: []const u8, key: []const u8, signature: []const u8 };

/// The body {username, identityKey, signature} → its parts (the key and the signature as bytes, the
/// username trimmed and lower-cased), or why not.
pub fn parseRegistration(a: Allocator, raw: []const u8) !union(enum) { ok: Registration, fail: Refuse } {
    const b = dagjson.decode(a, raw) catch return .{ .fail = .{ .status = 400, .code = "ERR_INVALID_REGISTRATION", .reason = "the body is not JSON" } };
    const want: Refuse = .{ .status = 400, .code = "ERR_INVALID_REGISTRATION", .reason = "want {username, identityKey, signature (hex)}" };
    if (b != .map) return .{ .fail = want };
    const username = try std.ascii.allocLowerString(a, std.mem.trim(u8, Value.str(b.get("username")) orelse "", " \t\r\n"));
    const key = Value.str(b.get("identityKey")) orelse return .{ .fail = want };
    const sig = Value.str(b.get("signature")) orelse return .{ .fail = want };
    if (!isIdentity(key) or !isHex(sig)) return .{ .fail = want };
    if (!isLabel(username)) return .{ .fail = .{ .status = 400, .code = "ERR_INVALID_REGISTRATION", .reason = "the username is a host name label: a-z, 0-9 and -, at most 63" } };
    return .{ .ok = .{ .username = username, .key = sk.unhex(a, key).?, .signature = sk.unhex(a, sig).? } };
}

/// What the registrant signs: `register <username>@<domain>`.
pub fn registerText(a: Allocator, username: []const u8, domain: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "register {s}@{s}", .{ username, domain });
}

/// Whether `signature` is the key's over `register <username>@<domain>`: [2, "skein register"], key
/// ID the username, counterparty anyone (the anyone ProtoWallet's verifySignature).
pub fn registrationSigned(a: Allocator, r: Registration, domain: []const u8) !bool {
    return anyoneSigned(a, r.key, .{ .security_level = 2, .name = REGISTER_PROTOCOL }, r.username, try registerText(a, r.username, domain), r.signature);
}

/// Whether `signature` is `key`'s, by its child for `protocol` and `key_id` with counterparty
/// anyone, over `data`: bsvz's anyone ProtoWallet, verifySignature (BRC-3, BRC-43 as go-sdk reads
/// them). A key that is no point, a protocol or key ID BRC-43 refuses, a DER std's reader refuses:
/// false.
fn anyoneSigned(a: Allocator, key: []const u8, protocol: bsvz.primitives.key_deriver.Protocol, key_id: []const u8, data: []const u8, signature: []const u8) !bool {
    const k = ec.PublicKey.fromSec1(key) catch return false;
    PW.anyone().verifySignature(a, .{ .protocol = protocol, .key_id = key_id, .counterparty = .{ .type_ = .other, .public_key = k }, .data = data, .signature = signature }) catch |e| return if (e == error.OutOfMemory) e else false;
    return true;
}

/// A compressed key in lower-case hex (its shape: 02 or 03, then 64 hex digits).
fn isIdentity(s: []const u8) bool {
    if (s.len != 66 or s[0] != '0' or (s[1] != '2' and s[1] != '3')) return false;
    for (s[2..]) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    return true;
}

/// The registration as `registrable` decides it, over the latest `onboard/key/<hex>` (`key_rec`) and
/// `onboard/handle/<h>` (`bind_rec`) facts — pure, the check's and the step's.
pub const RegDecision = union(enum) { ok: Registration, refused: Refuse };

pub fn registration(a: Allocator, x: Value, principal: ?[]const u8, cfg: Config, key_rec: ?Value, bind_rec: ?Value) !RegDecision {
    if (!isPost(x)) return .{ .refused = .{ .status = 405, .code = "ERR_METHOD", .reason = "POST {username, identityKey, signature}" } };
    const caller = principal orelse return .{ .refused = .{ .status = 401, .code = "ERR_UNSIGNED", .reason = "registration needs a BRC-104 session: the registrant is its identity" } };
    const reg = switch (try parseRegistration(a, Value.bytesOf(x.get("body")) orelse "")) {
        .ok => |r| r,
        .fail => |f| return .{ .refused = f },
    };
    if (!eql(u8, reg.key, caller)) return .{ .refused = .{ .status = 403, .code = "ERR_IDENTITY_MISMATCH", .reason = "identityKey is not the session's identity" } };
    if (!try registrationSigned(a, reg, cfg.domain))
        return .{ .refused = .{ .status = 401, .code = "ERR_REGISTRATION_SIGNATURE", .reason = try std.fmt.allocPrint(a, "the signature does not verify for that identity (it signs \"{s}\")", .{try registerText(a, reg.username, cfg.domain)}) } };
    if (isReserved(reg.username)) return .{ .refused = .{ .status = 409, .code = "ERR_HANDLE_RESERVED", .reason = try std.fmt.allocPrint(a, "username {s} is reserved", .{reg.username}) } };
    if (key_rec) |k| if (Value.str(k.get("handle"))) |held| if (!eql(u8, held, reg.username))
        return .{ .refused = .{ .status = 409, .code = "ERR_KEY_HAS_HANDLE", .reason = try std.fmt.allocPrint(a, "already registered as {s}", .{held}) } };
    if (bind_rec) |b| if (!eql(u8, Value.bytesOf(b.get("subject")) orelse "", reg.key))
        return .{ .refused = .{ .status = 409, .code = "ERR_HANDLE_TAKEN", .reason = try std.fmt.allocPrint(a, "username {s} is taken", .{reg.username}) } };
    if (bind_rec == null and cfg.messagebox == null)
        return .{ .refused = .{ .status = 503, .code = "ERR_NO_MESSAGEBOX", .reason = "no messagebox here: config.onboard.messagebox is not set" } };
    return .{ .ok = reg };
}

/// The username a registration body names, for its fact reads (null: not one; the decision says why).
fn usernameOf(a: Allocator, x: Value) !?Registration {
    return switch (try parseRegistration(a, Value.bytesOf(x.get("body")) orelse "")) {
        .ok => |r| r,
        .fail => null,
    };
}

/// The decision with its two latest reads.
fn decideRegistration(a: Allocator, x: Value, principal: ?[]const u8, cfg: Config) !RegDecision {
    var key_rec: ?Value = null;
    var bind_rec: ?Value = null;
    if (try usernameOf(a, x)) |r| {
        key_rec = try latest(a, try keyName(a, r.key));
        bind_rec = try latest(a, try handleName(a, r.username));
    }
    return registration(a, x, principal, cfg, key_rec, bind_rec);
}

/// `registrable`: the register row's check.
fn registrable(a: Allocator, arg: Value) !Value {
    return switch (try decideRegistration(a, arg, principalOf(arg), try config(a))) {
        .ok => check.pass(a, .{}),
        .refused => |r| rejectOf(a, r),
    };
}

/// The binding fact.
pub fn handleFact(a: Allocator, reg: Registration, domain: []const u8, messagebox: []const u8, serial: []const u8, when: i128, request: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try handleName(a, reg.username)));
    try m.put("handle", cbor.string(reg.username));
    try m.put("domain", cbor.string(domain));
    try m.put("subject", .{ .bytes = reg.key });
    try m.put("messagebox", cbor.string(messagebox));
    try m.put("serialNumber", cbor.string(serial));
    try m.put("at", cbor.int(when));
    try m.put("request", cbor.cidv(request));
    return m.value();
}

pub fn keyFact(a: Allocator, reg: Registration, when: i128, request: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try keyName(a, reg.key)));
    try m.put("handle", cbor.string(reg.username));
    try m.put("subject", .{ .bytes = reg.key });
    try m.put("at", cbor.int(when));
    try m.put("request", cbor.cidv(request));
    return m.value();
}

/// The messagebox an issue is certified with: a held handle keeps its own; a new one the configured.
pub fn messageboxFor(cfg: Config, bind_rec: ?Value) ?[]const u8 {
    if (bind_rec) |b| if (Value.str(b.get("messagebox"))) |m| return m;
    return cfg.messagebox;
}

/// A registration's certificate: the resolver's copy (fields base64 of the plaintext) and the holder's
/// `{certificate, keyringForSubject}` (fields encrypted, the field keys encrypted for the subject),
/// both as a BRC-169 resolution carries a certificate: `{type, serialNumber, subject, certifier,
/// revocationOutpoint, fields, signature}`, the keys and the signature hex.
pub const Issued = struct { certificate: Value, holder: Value };

/// `register`: the request's handler thread. Its first step decides again (as the check decided it
/// at this same head), draws the serial number, the two field keys and their IVs from the step's
/// randomness, states the binding and the key's fact (first time) and keeps what it drew. Every step
/// then calls the four key operations (`keyWork`) through bsvz's ProtoWallet over signing threads
/// (the SDK's `signer.ProtoWallet`): in the first step each launches its signing thread and the step
/// awaits; a resumed step calls them again with the same arguments, each answered from its thread
/// or still awaited, none launched again. Any failure fails the thread (nothing more is stated);
/// with all four answered, both copies are checked against the instance's key (bsvz's
/// Certificate.verify), the certificate is stated and the holder's copy answered.
fn register(a: Allocator, in: Value) !Value {
    var pending: ?[]const u8 = null;
    var failure: ?[]const u8 = null;
    const pw: signer.ProtoWallet = .{ .key_ops = .{ .a = a, .in = in, .pending = &pending, .failure = &failure } };
    const identity = (pw.getPublicKey(a, .{ .identity_key = true }) catch |e| return if (e == error.NoIdentity) sk.report("register: no identity key in the input (self.identity)") else e).toCompressedSec1();
    const st: State = if (in.get("tip") == null) switch (try registerFirst(a, in, identity)) {
        .ok => |x| x,
        .answer => |v| return v,
    } else blk: {
        const tip = Value.cidOf(in.get("tip")) orelse return sk.report("register: a resumed step with no tip");
        const kept = try sk.kept(a, tip);
        if (kept.len == 0) return sk.report("register: a resumed step with nothing kept");
        const x = try stateOf(a, try sk.get(a, kept[0]));
        if (!eql(u8, &identity, &x.issue.certifier)) return sk.report("register: the instance's identity is not the one the registration began with");
        break :blk x;
    };
    const u = try st.issue.unsigned(a);
    const ans = keyWork(a, pw, st.issue, u) catch |e| switch (e) {
        error.NotYet => {
            try sk.awaitThread(pending.?);
            return sk.report("register: the await returned");
        },
        error.KeyOperationFailed => return sk.report(try std.fmt.allocPrint(a, "register: a key operation failed: {s}", .{failure orelse ""})),
        else => return e,
    };
    const issued = switch (try st.issue.issued(a, u, ans)) {
        .ok => |x| x,
        .refused => |why| return sk.report(why),
    };
    const reg = Registration{ .username = st.issue.handle, .key = &st.issue.subject, .signature = "" };
    const fact = try certificateFact(a, reg, st.issue.domain, st.messagebox, try base64(a, &st.issue.draw.serial), st.binding, issued, st.at, st.request);
    _ = try sk.emitEvent(a, fact);
    return registeredAnswer(a, fact);
}

/// The first step: the decision, the draw, the binding and the key's fact, what is kept.
fn registerFirst(a: Allocator, in: Value, identity: [33]u8) !union(enum) { ok: State, answer: Value } {
    const args = in.get("args") orelse return sk.report("no args");
    const request = Value.cidOf(args.get("request")) orelse return sk.report("the step names no request");
    const cfg = try config(a);
    const caller = Value.bytesOf(args.get("caller"));
    const r = try usernameOf(a, args);
    const key_rec: ?Value = if (r) |x| try latest(a, try keyName(a, x.key)) else null;
    const bind_rec: ?Value = if (r) |x| try latest(a, try handleName(a, x.username)) else null;
    const reg = switch (try registration(a, args, caller, cfg, key_rec, bind_rec)) {
        .ok => |x| x,
        // Cannot be after the check at this same head; answered as the check would refuse it.
        .refused => |x| return .{ .answer = try errorAnswer(a, x) },
    };
    const d = try drawFor();
    const iss = Issue{ .handle = reg.username, .domain = cfg.domain, .subject = reg.key[0..33].*, .certifier = identity, .draw = d };
    const mb = messageboxFor(cfg, bind_rec) orelse "";
    const when = at(in);
    const binding = try sk.emitEvent(a, try handleFact(a, reg, cfg.domain, mb, try base64(a, &d.serial), when, request));
    if (key_rec == null) _ = try sk.emitEvent(a, try keyFact(a, reg, when, request));
    const st: State = .{ .issue = iss, .messagebox = mb, .binding = binding, .request = request, .at = when };
    try sk.keep(try sk.put(a, try stateValue(a, st)));
    return .{ .ok = st };
}

/// The four key operations' answers: the two copies' signatures (the resolver's, the holder's), and
/// each field key encrypted for the subject (FIELD_NAMES order).
pub const Answers = struct { signatures: [2]bsvz.crypto.DerSignature, keyring: [2][]const u8 };

/// The four key operations for `iss` through `pw` (bsvz's ProtoWallet; in a step the SDK's
/// `signer.ProtoWallet`): createSignature [2, "certificate signature"], the key ID, counterparty
/// anyone, over each copy's preimage; encrypt [2, "certificate field encryption"], key ID the
/// field's name, counterparty the subject, each field key. All four are called, so in one step each
/// not answered yet is launched (once); `error.NotYet` when any is not answered yet.
pub fn keyWork(a: Allocator, pw: anytype, iss: Issue, u: Issue.Unsigned) !Answers {
    var out: Answers = undefined;
    var not_yet = false;
    const preimages = [2][]const u8{ u.plain_preimage, u.holder_preimage };
    for (preimages, 0..) |data, i|
        if (try yet(pw.createSignature(a, .{ .protocol = .{ .security_level = 2, .name = SIGNATURE_PROTOCOL }, .key_id = &u.key_id, .data = data }), &not_yet)) |sig| {
            out.signatures[i] = sig;
        };
    const subject: bsvz.primitives.key_deriver.Counterparty = .{ .type_ = .other, .public_key = try ec.PublicKey.fromSec1(&iss.subject) };
    for (FIELD_NAMES, 0..) |name, i|
        if (try yet(pw.encrypt(a, .{ .protocol = .{ .security_level = 2, .name = FIELD_PROTOCOL }, .key_id = name, .counterparty = subject, .plaintext = &iss.draw.keys[i] }), &not_yet)) |ring| {
            out.keyring[i] = ring;
        };
    if (not_yet) return error.NotYet;
    return out;
}

/// A key operation's result, or null (and `not_yet` set) when it is not answered yet.
fn yet(r: anytype, not_yet: *bool) !?@typeInfo(@TypeOf(r)).error_union.payload {
    return r catch |e| {
        if (@as(anyerror, e) == error.NotYet) {
            not_yet.* = true;
            return null;
        }
        return e;
    };
}

// ---------------------------------------------------------------- issuing (BRC-52, as the instance)

/// The four key operations' purposes (the names onboard is approved for: `2/<protocol>`).
pub const SIGNATURE_PROTOCOL = "certificate signature";
pub const FIELD_PROTOCOL = "certificate field encryption";
/// The certificate's fields, in their serialised order (by name); the draw's keys and IVs follow it.
pub const FIELD_NAMES = [2][]const u8{ "domain", "handle" };

/// What a registration draws from its first step's randomness (the kernel's, repeatable from the
/// log): the serial number, and for each field its key and IV. Kept across the awaits, never drawn
/// again.
pub const Draw = struct { serial: [32]u8, keys: [2][32]u8, ivs: [2][32]u8 };

fn drawFor() !Draw {
    var b: [32 * 5]u8 = undefined;
    sk.io().randomSecure(&b) catch return sk.report("register: the step's randomness is not available");
    return drawOf(b);
}

pub fn drawOf(b: [32 * 5]u8) Draw {
    return .{ .serial = b[0..32].*, .keys = .{ b[32..64].*, b[64..96].* }, .ivs = .{ b[96..128].*, b[128..160].* } };
}

/// One certificate to issue: the handle and domain, the subject, the certifier (the instance's
/// identity key) and the draw.
pub const Issue = struct {
    handle: []const u8,
    domain: []const u8,
    subject: [33]u8,
    certifier: [33]u8,
    draw: Draw,

    /// The plaintexts, in FIELD_NAMES order.
    fn plaintexts(self: Issue) [2][]const u8 {
        return .{ self.domain, self.handle };
    }

    /// The resolver's copy's fields: base64 of each plaintext.
    pub fn plainFields(self: Issue, a: Allocator) ![]certs.Field {
        const fs = try a.alloc(certs.Field, 2);
        for (FIELD_NAMES, self.plaintexts(), 0..) |name, text, i| fs[i] = .{ .name = name, .value = try base64(a, text) };
        return fs;
    }

    /// The holder's copy's fields: base64 of each plaintext encrypted with its field key and IV.
    pub fn holderFields(self: Issue, a: Allocator) ![]certs.Field {
        const fs = try a.alloc(certs.Field, 2);
        for (FIELD_NAMES, self.plaintexts(), 0..) |name, text, i|
            fs[i] = .{ .name = name, .value = try base64(a, try certs.encryptField(a, self.draw.keys[i], self.draw.ivs[i], text)) };
        return fs;
    }

    pub fn certificate(self: Issue, fields: []const certs.Field, signature: ?[]const u8) certs.Certificate {
        return .{ .type_ = handleType(), .serial_number = self.draw.serial, .subject = self.subject, .certifier = self.certifier, .fields = fields, .signature = signature };
    }

    pub const Unsigned = struct {
        plain: []const certs.Field,
        holder: []const certs.Field,
        key_id: [certs.signature_key_id_len]u8,
        plain_preimage: []const u8,
        holder_preimage: []const u8,
    };

    /// Both copies unsigned: their fields, the signature key ID and what the certifier signs.
    pub fn unsigned(self: Issue, a: Allocator) !Unsigned {
        const plain = try self.plainFields(a);
        const holder = try self.holderFields(a);
        var u = Unsigned{ .plain = plain, .holder = holder, .key_id = undefined, .plain_preimage = undefined, .holder_preimage = undefined };
        _ = self.certificate(plain, null).signatureKeyId(&u.key_id);
        u.plain_preimage = try self.certificate(plain, null).toBinaryAlloc(a, false);
        u.holder_preimage = try self.certificate(holder, null).toBinaryAlloc(a, false);
        return u;
    }

    /// Both copies from the four answers, each checked against the certifier (the instance's
    /// identity key) as anyone checks a certificate (bsvz's Certificate.verify): refused when one
    /// does not verify.
    pub fn issued(self: Issue, a: Allocator, u: Unsigned, ans: Answers) !union(enum) { ok: Issued, refused: []const u8 } {
        const plain = self.certificate(u.plain, ans.signatures[0].asSlice());
        const held = self.certificate(u.holder, ans.signatures[1].asSlice());
        for ([_]certs.Certificate{ plain, held }, 0..) |c, i| if (!try c.verify(a))
            return .{ .refused = try std.fmt.allocPrint(a, "register: the {s} copy's signature does not verify against the instance's key", .{if (i == 0) "resolver's" else "holder's"}) };
        var ring = cbor.MapBuilder.init(a);
        for (FIELD_NAMES, ans.keyring) |name, k| try ring.put(name, cbor.string(try base64(a, k)));
        var holder = cbor.MapBuilder.init(a);
        try holder.put("certificate", try certValue(a, held));
        try holder.put("keyringForSubject", ring.value());
        return .{ .ok = .{ .certificate = try certValue(a, plain), .holder = holder.value() } };
    }
};

/// The handle certificate type's 32 bytes (HANDLE_TYPE).
pub fn handleType() [32]u8 {
    var t: [32]u8 = undefined;
    b64.Decoder.decode(&t, HANDLE_TYPE) catch unreachable;
    return t;
}

/// A certificate as a BRC-169 resolution carries it: {type, serialNumber, subject, certifier,
/// revocationOutpoint, fields, signature}, the keys and the signature hex.
pub fn certValue(a: Allocator, c: certs.Certificate) !Value {
    var fs = cbor.MapBuilder.init(a);
    for (c.fields) |f| try fs.put(f.name, cbor.string(f.value));
    var m = cbor.MapBuilder.init(a);
    try m.put("type", cbor.string(HANDLE_TYPE));
    try m.put("serialNumber", cbor.string(try base64(a, &c.serial_number)));
    try m.put("subject", cbor.string(try std.fmt.allocPrint(a, "{x}", .{c.subject[0..]})));
    try m.put("certifier", cbor.string(try std.fmt.allocPrint(a, "{x}", .{c.certifier[0..]})));
    try m.put("revocationOutpoint", cbor.string(NO_REVOCATION));
    try m.put("fields", fs.value());
    try m.put("signature", cbor.string(try std.fmt.allocPrint(a, "{x}", .{c.signature orelse ""})));
    return m.value();
}

/// What the first step keeps: the issue (with its draw), the messagebox, the binding fact, the
/// request and the registration's time.
pub const State = struct {
    issue: Issue,
    messagebox: []const u8,
    binding: []const u8,
    request: []const u8,
    at: i128,
};

pub fn stateValue(a: Allocator, s: State) !Value {
    var keys: [2]Value = undefined;
    var ivs: [2]Value = undefined;
    for (0..2) |i| {
        keys[i] = .{ .bytes = try a.dupe(u8, &s.issue.draw.keys[i]) };
        ivs[i] = .{ .bytes = try a.dupe(u8, &s.issue.draw.ivs[i]) };
    }
    var m = cbor.MapBuilder.init(a);
    try m.put("handle", cbor.string(s.issue.handle));
    try m.put("domain", cbor.string(s.issue.domain));
    try m.put("subject", .{ .bytes = try a.dupe(u8, &s.issue.subject) });
    try m.put("certifier", .{ .bytes = try a.dupe(u8, &s.issue.certifier) });
    try m.put("serial", .{ .bytes = try a.dupe(u8, &s.issue.draw.serial) });
    try m.put("keys", .{ .array = try a.dupe(Value, &keys) });
    try m.put("ivs", .{ .array = try a.dupe(Value, &ivs) });
    try m.put("messagebox", cbor.string(s.messagebox));
    try m.put("binding", cbor.cidv(s.binding));
    try m.put("request", cbor.cidv(s.request));
    try m.put("at", cbor.int(s.at));
    return m.value();
}

pub fn stateOf(a: Allocator, v: Value) !State {
    _ = a;
    const bad = error.BadState;
    const arr = struct {
        fn of(x: ?Value, n: usize) ![]const Value {
            const y = x orelse return error.BadState;
            if (y != .array or y.array.len != n) return error.BadState;
            return y.array;
        }
        fn b32(x: Value) ![32]u8 {
            const b = Value.bytesOf(x) orelse return error.BadState;
            if (b.len != 32) return error.BadState;
            return b[0..32].*;
        }
        fn b33(x: ?Value) ![33]u8 {
            const b = Value.bytesOf(x) orelse return error.BadState;
            if (b.len != 33) return error.BadState;
            return b[0..33].*;
        }
    };
    const ks = try arr.of(v.get("keys"), 2);
    const is = try arr.of(v.get("ivs"), 2);
    return .{
        .issue = .{
            .handle = Value.str(v.get("handle")) orelse return bad,
            .domain = Value.str(v.get("domain")) orelse return bad,
            .subject = try arr.b33(v.get("subject")),
            .certifier = try arr.b33(v.get("certifier")),
            .draw = .{ .serial = try arr.b32(v.get("serial") orelse return bad), .keys = .{ try arr.b32(ks[0]), try arr.b32(ks[1]) }, .ivs = .{ try arr.b32(is[0]), try arr.b32(is[1]) } },
        },
        .messagebox = Value.str(v.get("messagebox")) orelse return bad,
        .binding = Value.cidOf(v.get("binding")) orelse return bad,
        .request = Value.cidOf(v.get("request")) orelse return bad,
        .at = Value.intOf(v.get("at")) orelse return bad,
    };
}

pub fn certificateFact(a: Allocator, reg: Registration, domain: []const u8, messagebox: []const u8, serial: []const u8, binding: []const u8, issued: Issued, when: i128, request: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try certificateName(a, reg.username)));
    try m.put("handle", cbor.string(reg.username));
    try m.put("domain", cbor.string(domain));
    try m.put("subject", .{ .bytes = reg.key });
    try m.put("messagebox", cbor.string(messagebox));
    try m.put("serialNumber", cbor.string(serial));
    try m.put("binding", cbor.cidv(binding));
    try m.put("certificate", issued.certificate);
    try m.put("holder", issued.holder);
    try m.put("at", cbor.int(when));
    try m.put("request", cbor.cidv(request));
    return m.value();
}

/// The registration's answer (the page's contract): the holder's copy and its keyring.
pub fn registeredAnswer(a: Allocator, c: Value) !Value {
    const holder: Value = c.get("holder") orelse .null;
    var m = cbor.MapBuilder.init(a);
    try m.put("handle", c.get("handle"));
    try m.put("domain", c.get("domain"));
    try m.put("identityKey", cbor.string(try std.fmt.allocPrint(a, "{x}", .{Value.bytesOf(c.get("subject")) orelse ""})));
    try m.put("messagebox", c.get("messagebox"));
    try m.put("certificate", holder.get("certificate"));
    try m.put("keyringForSubject", holder.get("keyringForSubject"));
    return jsonAnswer(a, 200, m.value());
}

// ---------------------------------------------------------------- the profile

/// A signed profile record checked: the holder's signature over the DAG-CBOR bytes, a map whose
/// `domain` is ours, `name` text, `avatar` 36 bytes.
pub fn checkProfile(a: Allocator, subject: []const u8, bytes: []const u8, signature: []const u8, domain: []const u8) !?[]const u8 {
    if (!try anyoneSigned(a, subject, .{ .security_level = 1, .name = PROFILE_PROTOCOL }, PROFILE_KEY_ID, bytes, signature)) return "the signature does not verify for the handle's key";
    const p = cbor.decode(a, bytes) catch return "the record is not DAG-CBOR";
    if (p != .map) return "the record is not a map";
    if (!eql(u8, Value.str(p.get("domain")) orelse "", domain)) return try std.fmt.allocPrint(a, "the record's domain is not {s}", .{domain});
    if (p.get("name")) |n| if (n != .string) return "name: not text";
    if (p.get("avatar")) |v| if (v != .bytes or v.bytes.len != 36) return "avatar: not a 36-byte outpoint";
    return null;
}

pub const Profile = struct { handle: []const u8, subject: []const u8, bytes: []const u8, signature: []const u8 };

/// The handle a profile body names (lower-cased), or null.
fn profileHandle(a: Allocator, x: Value) !?[]const u8 {
    const b = dagjson.decode(a, Value.bytesOf(x.get("body")) orelse "") catch return null;
    if (b != .map) return null;
    const h = try std.ascii.allocLowerString(a, Value.str(b.get("handle")) orelse "");
    return if (isLabel(h)) h else null;
}

/// The profile request as `profilable` decides it (pure), over the handle's latest binding.
pub const ProfileDecision = union(enum) { ok: Profile, refused: Refuse };

pub fn profileDecision(a: Allocator, x: Value, cfg: Config, bind_rec: ?Value) !ProfileDecision {
    const want: Refuse = .{ .status = 400, .code = "ERR_INVALID_PROFILE", .reason = "want {handle, record (base64), signature (hex)}" };
    if (!isPost(x)) return .{ .refused = .{ .status = 405, .code = "ERR_METHOD", .reason = "POST {handle, record, signature}" } };
    const b = dagjson.decode(a, Value.bytesOf(x.get("body")) orelse "") catch return .{ .refused = .{ .status = 400, .code = "ERR_INVALID_PROFILE", .reason = "the body is not JSON" } };
    if (b != .map) return .{ .refused = want };
    const handle = try std.ascii.allocLowerString(a, Value.str(b.get("handle")) orelse "");
    const bytes = unbase64(a, Value.str(b.get("record")) orelse "") orelse return .{ .refused = want };
    const sig = Value.str(b.get("signature")) orelse "";
    if (!isHex(sig) or bytes.len == 0) return .{ .refused = want };
    const bind = bind_rec orelse return .{ .refused = .{ .status = 404, .code = "ERR_NO_HANDLE", .reason = try std.fmt.allocPrint(a, "no handle {s}@{s} here", .{ handle, cfg.domain }) } };
    const subject = Value.bytesOf(bind.get("subject")) orelse "";
    const der = sk.unhex(a, sig).?;
    if (try checkProfile(a, subject, bytes, der, cfg.domain)) |why|
        return .{ .refused = .{ .status = if (std.mem.startsWith(u8, why, "the signature")) 401 else 400, .code = if (std.mem.startsWith(u8, why, "the signature")) "ERR_PROFILE_SIGNATURE" else "ERR_INVALID_PROFILE", .reason = why } };
    return .{ .ok = .{ .handle = handle, .subject = subject, .bytes = bytes, .signature = der } };
}

fn decideProfile(a: Allocator, x: Value, cfg: Config) !ProfileDecision {
    const bind: ?Value = if (try profileHandle(a, x)) |h| try latest(a, try handleName(a, h)) else null;
    return profileDecision(a, x, cfg, bind);
}

fn profilable(a: Allocator, arg: Value) !Value {
    return switch (try decideProfile(a, arg, try config(a))) {
        .ok => check.pass(a, .{}),
        .refused => |r| rejectOf(a, r),
    };
}

pub fn profileFact(a: Allocator, p: Profile, when: i128, request: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try profileName(a, p.handle)));
    try m.put("handle", cbor.string(p.handle));
    try m.put("subject", .{ .bytes = p.subject });
    try m.put("profile", .{ .bytes = p.bytes });
    try m.put("signature", .{ .bytes = p.signature });
    try m.put("at", cbor.int(when));
    try m.put("request", cbor.cidv(request));
    return m.value();
}

fn profileStep(a: Allocator, in: Value) !Value {
    const args = in.get("args") orelse return sk.report("no args");
    const request = Value.cidOf(args.get("request")) orelse return sk.report("the step names no request");
    const cfg = try config(a);
    const p = switch (try decideProfile(a, args, cfg)) {
        .ok => |x| x,
        .refused => |r| return errorAnswer(a, r),
    };
    const f = try profileFact(a, p, at(in), request);
    _ = try sk.emitEvent(a, f);
    var out = cbor.MapBuilder.init(a);
    try out.put("handle", cbor.string(p.handle));
    try putProfileFields(a, &out, f, p.subject, cfg);
    return jsonAnswer(a, 200, out.value());
}

/// The fields a resolution and a search result carry for the handle's profile (skein #104): the
/// signed record as served, and §5.6's hints derived from it. Only a profile of the binding's subject.
pub fn putProfileFields(a: Allocator, m: *cbor.MapBuilder, p: Value, subject: []const u8, cfg: Config) !void {
    if (!eql(u8, Value.bytesOf(p.get("subject")) orelse "", subject)) return;
    const bytes = Value.bytesOf(p.get("profile")) orelse return;
    const v = cbor.decode(a, bytes) catch return;
    var s = cbor.MapBuilder.init(a);
    try s.put("record", cbor.string(try base64(a, bytes)));
    try s.put("signature", cbor.string(try std.fmt.allocPrint(a, "{x}", .{Value.bytesOf(p.get("signature")) orelse ""})));
    const pid = try a.alloc(Value, 2);
    pid[0] = cbor.int(1);
    pid[1] = cbor.string(PROFILE_PROTOCOL);
    try s.put("protocolID", .{ .array = pid });
    try s.put("keyID", cbor.string(PROFILE_KEY_ID));
    try m.put("profile", s.value());
    if (Value.str(v.get("name"))) |n| if (n.len > 0) try m.put("displayName", cbor.string(n));
    if (Value.bytesOf(v.get("avatar"))) |av| if (cfg.ordfs.len > 0) if (try outpointText(a, av)) |o|
        try m.put("avatarURL", cbor.string(try std.fmt.allocPrint(a, "{s}/{s}", .{ cfg.ordfs, o })));
}

// ---------------------------------------------------------------- resolve

/// A `handle` query as §5.2 has it: `[@]handle[+tag][@domain]`, any case → (handle, domain).
pub fn parseHandle(a: Allocator, q: []const u8, own: []const u8) !struct { handle: []const u8, domain: []const u8 } {
    const s = if (q.len > 0 and q[0] == '@') q[1..] else q;
    const at_ = std.mem.indexOfScalar(u8, s, '@');
    const h0 = s[0 .. at_ orelse s.len];
    const d = if (at_) |i| s[i + 1 ..] else own;
    const h = h0[0 .. std.mem.indexOfScalar(u8, h0, '+') orelse h0.len];
    return .{ .handle = try std.ascii.allocLowerString(a, h), .domain = try std.ascii.allocLowerString(a, d) };
}

/// The resolution (pure) of `handle`@`domain` from its latest binding, certificate and profile.
pub fn resolution(a: Allocator, cfg: Config, handle: []const u8, domain: []const u8, bind: ?Value, cert: ?Value, prof: ?Value) !Value {
    const missing = try std.fmt.allocPrint(a, "no handle {s}@{s} here", .{ handle, domain });
    if (handle.len == 0) return resolutionError(a, 400, "malformed-handle", "want ?handle=<handle>");
    if (!eql(u8, domain, cfg.domain)) return resolutionError(a, 404, "handle-not-found", missing);
    const b = bind orelse return resolutionError(a, 404, "handle-not-found", missing);
    const subject = Value.bytesOf(b.get("subject")) orelse "";
    const c = cert orelse return resolutionError(a, 503, "unavailable", try std.fmt.allocPrint(a, "{s}@{s} is registered and its certificate is not issued yet", .{ handle, domain }));
    var m = cbor.MapBuilder.init(a);
    try m.put("metanetHandles", cbor.string(HANDLES_VERSION));
    try m.put("handle", cbor.string(handle));
    try m.put("domain", cbor.string(domain));
    try m.put("identityKey", cbor.string(try std.fmt.allocPrint(a, "{x}", .{subject})));
    try m.put("certificate", c.get("certificate"));
    try m.put("messagebox", b.get("messagebox"));
    try m.put("ttl", cbor.int(RESOLUTION_TTL));
    try m.put("revoked", .{ .bool = false });
    if (prof) |p| try putProfileFields(a, &m, p, subject, cfg);
    return jsonAnswer(a, 200, m.value());
}

fn resolve(a: Allocator, arg: Value) !Value {
    const cfg = try config(a);
    const q = (try queryParam(a, Value.str(arg.get("query")) orelse "", "handle")) orelse "";
    const p = try parseHandle(a, q, cfg.domain);
    if (p.handle.len == 0 or !isLabel(p.handle) or !eql(u8, p.domain, cfg.domain)) return resolution(a, cfg, p.handle, p.domain, null, null, null);
    return resolution(a, cfg, p.handle, p.domain, try latest(a, try handleName(a, p.handle)), try latest(a, try certificateName(a, p.handle)), try latest(a, try profileName(a, p.handle)));
}

// ---------------------------------------------------------------- search

/// A search's `q` as a handle prefix (trimmed, lower-cased), or null when it cannot begin a handle.
pub fn searchPrefix(a: Allocator, q: []const u8) !?[]const u8 {
    const s = try std.ascii.allocLowerString(a, std.mem.trim(u8, q, " \t"));
    for (s) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '-')) return null;
    return s;
}

pub fn searchLimit(query: []const u8, a: Allocator) !usize {
    const lim = std.fmt.parseInt(i64, (try queryParam(a, query, "limit")) orelse "", 10) catch SEARCH_DEFAULT;
    return @intCast(@min(SEARCH_MAX, if (lim >= 1) lim else SEARCH_DEFAULT));
}

fn byHandle(_: void, x: Value, y: Value) bool {
    return std.mem.order(u8, Value.str(x.get("handle")) orelse "", Value.str(y.get("handle")) orelse "") == .lt;
}

/// The latest binding records of a prefix read, at our domain, sorted by handle, the first `n`; and
/// whether more matched.
pub fn pickResults(a: Allocator, rows: Value, domain: []const u8, n: usize) !struct { picked: []Value, truncated: bool } {
    var recs: std.ArrayList(Value) = .empty;
    if (rows == .array) for (rows.array) |r| {
        const rec = r.get("record") orelse continue;
        if (!eql(u8, Value.str(rec.get("domain")) orelse "", domain)) continue;
        if (Value.str(rec.get("handle")) == null or Value.bytesOf(rec.get("subject")) == null) continue;
        try recs.append(a, rec);
    };
    std.mem.sort(Value, recs.items, {}, byHandle);
    if (recs.items.len > n) return .{ .picked = recs.items[0..n], .truncated = true };
    return .{ .picked = recs.items, .truncated = false };
}

fn search(a: Allocator, arg: Value) !Value {
    const cfg = try config(a);
    const query = Value.str(arg.get("query")) orelse "";
    const n = try searchLimit(query, a);
    var results: std.ArrayList(Value) = .empty;
    var truncated = false;
    if (try searchPrefix(a, (try queryParam(a, query, "q")) orelse "")) |prefix| {
        var q = cbor.MapBuilder.init(a);
        try q.put("prefix", cbor.string(try handleName(a, prefix)));
        try q.put("latest", .{ .bool = true });
        const pick = try pickResults(a, try sk.events(a, q.value()), cfg.domain, n);
        truncated = pick.truncated;
        for (pick.picked) |rec| {
            const h = Value.str(rec.get("handle")).?;
            const subject = Value.bytesOf(rec.get("subject")).?;
            var m = cbor.MapBuilder.init(a);
            try m.put("handle", cbor.string(h));
            try m.put("identityKey", cbor.string(try std.fmt.allocPrint(a, "{x}", .{subject})));
            if (try latest(a, try profileName(a, h))) |p| try putProfileFields(a, &m, p, subject, cfg);
            try results.append(a, m.value());
        }
    }
    var out = cbor.MapBuilder.init(a);
    try out.put("metanetHandles", cbor.string(HANDLES_VERSION));
    try out.put("results", .{ .array = results.items });
    try out.put("truncated", .{ .bool = truncated });
    return jsonAnswer(a, 200, out.value());
}

// ---------------------------------------------------------------- the manifest

/// The instance's identity key from an input's `self.identity` (the kernel writes it), or null.
pub fn identityOf(a: Allocator, in: Value) !?[]const u8 {
    const self: Value = in.get("self") orelse return null;
    const k = (try sk.keyOf(a, self.get("identity"))) orelse return null;
    return if (sk.isKey(k)) k else null;
}

/// §5.1 (pure): the trust anchor — the instance's own key, the certificates' certifier — and the
/// endpoints.
pub fn manifestAnswer(a: Allocator, cfg: Config, identity: ?[]const u8) !Value {
    const certifier = identity orelse return plainError(a, 503, "no identity key in the input (self.identity)");
    var t = cbor.MapBuilder.init(a);
    try t.put("name", cbor.optStr(cfg.name));
    try t.put("note", cbor.optStr(cfg.note));
    try t.put("icon", cbor.optStr(cfg.icon));
    try t.put("publicKey", cbor.string(try std.fmt.allocPrint(a, "{x}", .{certifier})));
    var h = cbor.MapBuilder.init(a);
    try h.put("version", cbor.string(HANDLES_VERSION));
    try h.put("resolve", cbor.string(try concat(a, cfg.origin, RESOLVE_PATH)));
    try h.put("search", cbor.string(try concat(a, cfg.origin, SEARCH_PATH)));
    var mt = cbor.MapBuilder.init(a);
    try mt.put("trust", t.value());
    try mt.put("handles", h.value());
    var m = cbor.MapBuilder.init(a);
    try m.put("metanet", mt.value());
    return jsonAnswer(a, 200, m.value());
}

fn manifest(a: Allocator, in: Value) !Value {
    return manifestAnswer(a, try config(a), try identityOf(a, in));
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

fn kv(a: Allocator, es: []const cbor.Entry) !Value {
    return .{ .map = try a.dupe(cbor.Entry, es) };
}

/// A request's fields as a step's args or a check's arg carry them.
fn testReq(a: Allocator, method: []const u8, ct: ?[]const u8, body: []const u8) !Value {
    var hs = cbor.MapBuilder.init(a);
    if (ct) |c| try hs.put("content-type", cbor.string(c));
    var m = cbor.MapBuilder.init(a);
    try m.put("method", cbor.string(method));
    try m.put("headers", hs.value());
    try m.put("body", .{ .bytes = body });
    return m.value();
}

// A registration signed by @bsv/sdk's ProtoWallet (key 0x11…11): createSignature
// {protocolID: [2, "skein register"], keyID: "dave", counterparty: "anyone"} over "register dave@skein.nexus".
const vector_key = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
const vector_sig = "304402200a82728a4f38ed26e2cf8bda5503ad0b4ca90bbae6dce612031f8929f7fc905402202ed3ba1742934ed23cb232ff907e667040ea77b171f0b8e0fe3eb814bf0622a5";
const other_key = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

fn daveBody(a: Allocator) ![]u8 {
    return std.fmt.allocPrint(a, "{{\"username\":\" Dave \",\"identityKey\":\"{s}\",\"signature\":\"{s}\"}}", .{ vector_key, vector_sig });
}

fn nexus(a: Allocator) !Config {
    return configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"skein.nexus\",\"messagebox\":\"https://accounts.skein.nexus/messagebox\"}}}"));
}

test "route: each function only the way the kernel runs it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const T = struct {
        fn step(al: Allocator, f: []const u8) !Value {
            return kv(al, &.{ .{ .key = "kind", .value = cbor.string("step") }, .{ .key = "args", .value = try kv(al, &.{.{ .key = "fn", .value = cbor.string(f) }}) } });
        }
        fn call(al: Allocator, f: []const u8, mode: ?[]const u8) !Value {
            var m = cbor.MapBuilder.init(al);
            try m.put("kind", cbor.string("call"));
            try m.put("fn", cbor.string(f));
            if (mode) |x| try m.put(x, .{ .bool = true });
            return m.value();
        }
    };
    try testing.expectEqual(Fn.register, route(try T.step(a, "register")).?);
    try testing.expectEqual(Fn.profile, route(try T.step(a, "profile")).?);
    // The host-side certifier's and the import's functions are gone.
    try testing.expect(route(try T.step(a, "certified")) == null);
    try testing.expect(route(try T.step(a, "imported")) == null);
    try testing.expect(route(try T.call(a, "certifiable", "check")) == null);
    try testing.expect(route(try T.call(a, "importable", "check")) == null);
    try testing.expectEqual(Fn.registrable, route(try T.call(a, "registrable", "check")).?);
    try testing.expectEqual(Fn.profilable, route(try T.call(a, "profilable", "check")).?);
    try testing.expectEqual(Fn.resolve, route(try T.call(a, "resolve", "read")).?);
    try testing.expectEqual(Fn.search, route(try T.call(a, "search", "read")).?);
    try testing.expectEqual(Fn.manifest, route(try T.call(a, "manifest", "read")).?);
    try testing.expect(route(try T.step(a, "resolve")) == null);
    try testing.expect(route(try T.step(a, "registrable")) == null);
    try testing.expect(route(try T.call(a, "register", "check")) == null);
    try testing.expect(route(try T.call(a, "registrable", "read")) == null);
    try testing.expect(route(try T.call(a, "registrable", null)) == null);
    try testing.expect(route(try T.call(a, "search", "check")) == null);
    try testing.expect(route(try T.step(a, "call")) == null);
    try testing.expect(route(try T.call(a, "paymail", "read")) == null);
}

test "names, and the draw" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = sk.unhex(a, vector_key).?;
    try testing.expectEqualStrings("onboard/handle/dave", try handleName(a, "dave"));
    try testing.expectEqualStrings("onboard/key/" ++ vector_key, try keyName(a, k));
    try testing.expectEqualStrings("onboard/certificate/dave", try certificateName(a, "dave"));
    try testing.expectEqualStrings("onboard/profile/dave", try profileName(a, "dave"));
    var b: [160]u8 = undefined;
    for (&b, 0..) |*x, i| x.* = @intCast(i);
    const d = drawOf(b);
    try testing.expectEqualSlices(u8, b[0..32], &d.serial);
    try testing.expectEqualSlices(u8, b[32..64], &d.keys[0]);
    try testing.expectEqualSlices(u8, b[64..96], &d.keys[1]);
    try testing.expectEqualSlices(u8, b[96..128], &d.ivs[0]);
    try testing.expectEqualSlices(u8, b[128..160], &d.ivs[1]);
    const s = try base64(a, &d.serial);
    try testing.expectEqual(@as(usize, 44), s.len);
    try testing.expectEqualSlices(u8, &d.serial, unbase64(a, s).?);
    try testing.expectEqualStrings(HANDLE_TYPE, try base64(a, &handleType()));
}

test "a registration: its body, and the signature over register <name>@<domain>" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = (try parseRegistration(a, try daveBody(a))).ok;
    try testing.expectEqualStrings("dave", r.username);
    try testing.expect(try registrationSigned(a, r, "skein.nexus"));
    try testing.expect(!try registrationSigned(a, r, "id.skein.nexus"));
    try testing.expect(!try registrationSigned(a, .{ .username = "dave2", .key = r.key, .signature = r.signature }, "skein.nexus"));
    try testing.expectEqualStrings("the body is not JSON", (try parseRegistration(a, "{")).fail.reason);
    try testing.expectEqualStrings("want {username, identityKey, signature (hex)}", (try parseRegistration(a, "{\"username\":\"dave\",\"identityKey\":\"02\",\"signature\":\"00\"}")).fail.reason);
    const dotted = try std.fmt.allocPrint(a, "{{\"username\":\"e.ve\",\"identityKey\":\"{s}\",\"signature\":\"00\"}}", .{vector_key});
    try testing.expectEqual(@as(u16, 400), (try parseRegistration(a, dotted)).fail.status);
}

test "registrable: each refusal, and a pass for a new handle and for the key's own" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = try nexus(a);
    const k = sk.unhex(a, vector_key).?;
    const other = sk.unhex(a, other_key).?;
    const x = try testReq(a, "POST", "application/json", try daveBody(a));
    try testing.expectEqualStrings("dave", (try registration(a, x, k, cfg, null, null)).ok.username);
    // The key's own handle again (a re-issue) passes.
    const mine = try kv(a, &.{ .{ .key = "subject", .value = .{ .bytes = k } }, .{ .key = "messagebox", .value = cbor.string("https://old/messagebox") } });
    const held = try kv(a, &.{.{ .key = "handle", .value = cbor.string("dave") }});
    try testing.expect((try registration(a, x, k, cfg, held, mine)) == .ok);
    const R = struct {
        fn code(r: anytype) []const u8 {
            return r.refused.code;
        }
    };
    try testing.expectEqualStrings("ERR_METHOD", R.code(try registration(a, try testReq(a, "GET", null, ""), k, cfg, null, null)));
    try testing.expectEqualStrings("ERR_UNSIGNED", R.code(try registration(a, x, null, cfg, null, null)));
    try testing.expectEqualStrings("ERR_INVALID_REGISTRATION", R.code(try registration(a, try testReq(a, "POST", null, "{"), k, cfg, null, null)));
    try testing.expectEqualStrings("ERR_IDENTITY_MISMATCH", R.code(try registration(a, x, other, cfg, null, null)));
    const lh = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"localhost\",\"messagebox\":\"m\"}}}"));
    const bad = try registration(a, x, k, lh, null, null);
    try testing.expectEqual(@as(u16, 401), bad.refused.status);
    try testing.expectEqualStrings("ERR_REGISTRATION_SIGNATURE", bad.refused.code);
    const another = try kv(a, &.{.{ .key = "handle", .value = cbor.string("bob") }});
    const r1 = try registration(a, x, k, cfg, another, null);
    try testing.expectEqualStrings("ERR_KEY_HAS_HANDLE", r1.refused.code);
    try testing.expectEqualStrings("already registered as bob", r1.refused.reason);
    const taken = try kv(a, &.{.{ .key = "subject", .value = .{ .bytes = other } }});
    const r2 = try registration(a, x, k, cfg, null, taken);
    try testing.expectEqual(@as(u16, 409), r2.refused.status);
    try testing.expectEqualStrings("username dave is taken", r2.refused.reason);
    const nomb = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"skein.nexus\"}}}"));
    try testing.expectEqualStrings("ERR_NO_MESSAGEBOX", R.code(try registration(a, x, k, nomb, null, null)));
    // A held handle needs no configured messagebox: it keeps its own.
    try testing.expect((try registration(a, x, k, nomb, held, mine)) == .ok);
    try testing.expectEqualStrings("https://old/messagebox", messageboxFor(nomb, mine).?);
    try testing.expectEqualStrings("https://accounts.skein.nexus/messagebox", messageboxFor(cfg, null).?);
}

test "reserved names, labels, handle queries" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expect(isLabel("dave") and isLabel("a-1"));
    try testing.expect(!isLabel("-a") and !isLabel("e.ve") and !isLabel("Dave") and !isLabel(""));
    try testing.expect(isReserved("id") and isReserved("host") and !isReserved("dave"));
    const p = try parseHandle(a, (try queryParam(a, "?handle=%40David%2Btag%40Skein.Nexus", "handle")).?, "skein.nexus");
    try testing.expectEqualStrings("david", p.handle);
    try testing.expectEqualStrings("skein.nexus", p.domain);
    const bare = try parseHandle(a, (try queryParam(a, "handle=dave&x=1", "handle")).?, "localhost");
    try testing.expectEqualStrings("localhost", bare.domain);
    try testing.expect((try queryParam(a, "?q=x", "handle")) == null);
    try testing.expectEqualStrings("dave d", (try queryParam(a, "?q=dave+d", "q")).?);
}

test "the register facts and the answer" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const reg = (try parseRegistration(a, try daveBody(a))).ok;
    const req = try cbor.cidOfValue(a, cbor.string("request 1"));
    const serial = try base64(a, &([_]u8{7} ** 32));
    const h = try handleFact(a, reg, "skein.nexus", "https://m", serial, 5, req);
    try testing.expectEqualStrings("onboard/handle/dave", Value.str(h.get("event")).?);
    try testing.expectEqualSlices(u8, reg.key, Value.bytesOf(h.get("subject")).?);
    try testing.expectEqualStrings(serial, Value.str(h.get("serialNumber")).?);
    const kf = try keyFact(a, reg, 5, req);
    try testing.expectEqualStrings("onboard/key/" ++ vector_key, Value.str(kf.get("event")).?);
    // The certificate fact, and the registration's answer from it: the holder's copy and keyring.
    const bid = try cbor.cidOfValue(a, h);
    const plain = try kv(a, &.{.{ .key = "serialNumber", .value = cbor.string(serial) }});
    const held = try kv(a, &.{.{ .key = "fields", .value = try kv(a, &.{.{ .key = "handle", .value = cbor.string("Y2lwaGVy") }}) }});
    const ring = try kv(a, &.{ .{ .key = "handle", .value = cbor.string("a2V5") }, .{ .key = "domain", .value = cbor.string("a2V5") } });
    const holder = try kv(a, &.{ .{ .key = "certificate", .value = held }, .{ .key = "keyringForSubject", .value = ring } });
    const fact = try certificateFact(a, reg, "skein.nexus", "https://m", serial, bid, .{ .certificate = plain, .holder = holder }, 9, req);
    try testing.expectEqualStrings("onboard/certificate/dave", Value.str(fact.get("event")).?);
    try testing.expectEqualStrings("https://m", Value.str(fact.get("messagebox")).?);
    try testing.expectEqualSlices(u8, bid, Value.cidOf(fact.get("binding")).?);
    try testing.expect(fact.get("issue") == null);
    const ans = try registeredAnswer(a, fact);
    const j = try dagjson.decode(a, Value.bytesOf(ans.get("body")).?);
    try testing.expectEqualStrings(vector_key, Value.str(j.get("identityKey")).?);
    try testing.expectEqualStrings("Y2lwaGVy", Value.str(j.get("certificate").?.get("fields").?.get("handle")).?);
    try testing.expectEqualStrings("a2V5", Value.str(j.get("keyringForSubject").?.get("domain")).?);
    // resolve answers the resolver's copy.
    const res = try resolution(a, try nexus(a), "dave", "skein.nexus", h, fact, null);
    const rj = try dagjson.decode(a, Value.bytesOf(res.get("body")).?);
    try testing.expectEqualStrings(serial, Value.str(rj.get("certificate").?.get("serialNumber")).?);
}

test "the profile: its signature and shape, an avatar's URL, the decision" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // {domain: "skein.nexus"} by @1sat/utils encodeProfile, signed by the vector key under [1, "metanet handles profile"], key ID "1".
    const rec = sk.unhex(a, "a166646f6d61696e6b736b65696e2e6e65787573").?;
    const sig = "30450221008dd027bec5e5ff5756cc3395ea7a5056fe989642c3c9654e265d9621574bcc7502205ef65a0022777ce36a881d4309d29bd367526db5d6e30057fb26d1b3038474c2";
    const key = sk.unhex(a, vector_key).?;
    try testing.expect(try checkProfile(a, key, rec, sk.unhex(a, sig).?, "skein.nexus") == null);
    try testing.expectEqualStrings("the record's domain is not localhost", (try checkProfile(a, key, rec, sk.unhex(a, sig).?, "localhost")).?);
    var op: [36]u8 = undefined;
    for (0..32) |i| op[i] = 0xab;
    op[0] = 0x01;
    std.mem.writeInt(u32, op[32..36], 7, .little);
    try testing.expectEqualStrings("ababababababababababababababababababababababababababababababab01_7", (try outpointText(a, &op)).?);

    const cfg = try nexus(a);
    const body = try std.fmt.allocPrint(a, "{{\"handle\":\"Dave\",\"record\":\"{s}\",\"signature\":\"{s}\"}}", .{ try base64(a, rec), sig });
    const x = try testReq(a, "POST", "application/json", body);
    const bind = try kv(a, &.{.{ .key = "subject", .value = .{ .bytes = key } }});
    const p = (try profileDecision(a, x, cfg, bind)).ok;
    try testing.expectEqualStrings("dave", p.handle);
    try testing.expectEqualStrings("ERR_NO_HANDLE", (try profileDecision(a, x, cfg, null)).refused.code);
    const other = try kv(a, &.{.{ .key = "subject", .value = .{ .bytes = sk.unhex(a, other_key).? } }});
    try testing.expectEqual(@as(u16, 401), (try profileDecision(a, x, cfg, other)).refused.status);
    try testing.expectEqualStrings("ERR_INVALID_PROFILE", (try profileDecision(a, try testReq(a, "POST", null, "{\"handle\":\"dave\"}"), cfg, bind)).refused.code);
    const req = try cbor.cidOfValue(a, cbor.string("p"));
    const f = try profileFact(a, p, 1, req);
    try testing.expectEqualStrings("onboard/profile/dave", Value.str(f.get("event")).?);
    var m = cbor.MapBuilder.init(a);
    try putProfileFields(a, &m, f, key, cfg);
    try testing.expect(m.value().get("profile") != null);
    // A profile of another subject is not served.
    var n = cbor.MapBuilder.init(a);
    try putProfileFields(a, &n, f, sk.unhex(a, other_key).?, cfg);
    try testing.expect(n.value().get("profile") == null);
}

test "resolve: 200, 404, 503 before the certificate, 400" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = try nexus(a);
    const key = sk.unhex(a, vector_key).?;
    const bind = try kv(a, &.{ .{ .key = "subject", .value = .{ .bytes = key } }, .{ .key = "messagebox", .value = cbor.string("https://m") } });
    const cert = try kv(a, &.{.{ .key = "certificate", .value = try kv(a, &.{.{ .key = "subject", .value = cbor.string(vector_key) }}) }});
    const ok = try resolution(a, cfg, "dave", "skein.nexus", bind, cert, null);
    try testing.expectEqual(@as(i128, 200), Value.intOf(ok.get("status")).?);
    const j = try dagjson.decode(a, Value.bytesOf(ok.get("body")).?);
    try testing.expectEqualStrings(vector_key, Value.str(j.get("identityKey")).?);
    try testing.expectEqualStrings(vector_key, Value.str(j.get("certificate").?.get("subject")).?);
    try testing.expectEqualStrings("https://m", Value.str(j.get("messagebox")).?);
    try testing.expectEqual(@as(i128, RESOLUTION_TTL), Value.intOf(j.get("ttl")).?);
    try testing.expect(!j.get("revoked").?.bool);
    const S = struct {
        fn code(al: Allocator, r: Value) ![]const u8 {
            return Value.str((try dagjson.decode(al, Value.bytesOf(r.get("body")).?)).get("error").?.get("code")).?;
        }
    };
    const pending = try resolution(a, cfg, "dave", "skein.nexus", bind, null, null);
    try testing.expectEqual(@as(i128, 503), Value.intOf(pending.get("status")).?);
    try testing.expectEqualStrings("unavailable", try S.code(a, pending));
    const none = try resolution(a, cfg, "nobody", "skein.nexus", null, null, null);
    try testing.expectEqual(@as(i128, 404), Value.intOf(none.get("status")).?);
    try testing.expectEqualStrings("handle-not-found", try S.code(a, none));
    try testing.expectEqual(@as(i128, 404), Value.intOf((try resolution(a, cfg, "dave", "other.example", bind, cert, null)).get("status")).?);
    try testing.expectEqualStrings("malformed-handle", try S.code(a, try resolution(a, cfg, "", "skein.nexus", null, null, null)));
}

test "search: the prefix, its order, the limit and truncated" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("al", (try searchPrefix(a, " Al ")).?);
    try testing.expectEqualStrings("", (try searchPrefix(a, "")).?);
    try testing.expect((try searchPrefix(a, "al+")) == null);
    try testing.expect((try searchPrefix(a, "a b")) == null);
    try testing.expectEqual(@as(usize, SEARCH_DEFAULT), try searchLimit("?q=a", a));
    try testing.expectEqual(@as(usize, 100), try searchLimit("?limit=500", a));
    try testing.expectEqual(@as(usize, 3), try searchLimit("?limit=3", a));
    const key = sk.unhex(a, vector_key).?;
    const R = struct {
        fn row(al: Allocator, h: []const u8, d: []const u8, k: []const u8) !Value {
            return kv(al, &.{.{ .key = "record", .value = try kv(al, &.{ .{ .key = "handle", .value = cbor.string(h) }, .{ .key = "domain", .value = cbor.string(d) }, .{ .key = "subject", .value = .{ .bytes = k } } }) }});
        }
    };
    const rows = Value{ .array = &.{ try R.row(a, "carol", "x", key), try R.row(a, "alice", "x", key), try R.row(a, "bob", "y", key), try R.row(a, "anna", "x", key) } };
    const all = try pickResults(a, rows, "x", 10);
    try testing.expectEqual(@as(usize, 3), all.picked.len);
    try testing.expectEqualStrings("alice", Value.str(all.picked[0].get("handle")).?);
    try testing.expectEqualStrings("carol", Value.str(all.picked[2].get("handle")).?);
    try testing.expect(!all.truncated);
    const two = try pickResults(a, rows, "x", 2);
    try testing.expect(two.truncated);
    try testing.expectEqualStrings("anna", Value.str(two.picked[1].get("handle")).?);
}

test "the manifest: the instance's own key; none in the input → 503" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"1sat.app\",\"origin\":\"https://id.1sat.app/\",\"name\":\"1sat.app\"}}}"));
    const key = sk.unhex(a, vector_key).?;
    // A read's input as the kernel writes it: self {handle, identity}.
    const in = try kv(a, &.{.{ .key = "self", .value = try kv(a, &.{ .{ .key = "handle", .value = cbor.string("accounts") }, .{ .key = "identity", .value = .{ .bytes = key } } }) }});
    try testing.expectEqualSlices(u8, key, (try identityOf(a, in)).?);
    const one = try manifestAnswer(a, cfg, try identityOf(a, in));
    try testing.expectEqual(@as(i128, 200), Value.intOf(one.get("status")).?);
    const j = try dagjson.decode(a, Value.bytesOf(one.get("body")).?);
    try testing.expectEqualStrings(vector_key, Value.str(j.get("metanet").?.get("trust").?.get("publicKey")).?);
    try testing.expectEqualStrings("1sat.app", Value.str(j.get("metanet").?.get("trust").?.get("name")).?);
    try testing.expectEqualStrings("https://id.1sat.app/.well-known/metanet-handles/resolve", Value.str(j.get("metanet").?.get("handles").?.get("resolve")).?);
    try testing.expectEqualStrings("1.0", Value.str(j.get("metanet").?.get("handles").?.get("version")).?);
    try testing.expect((try identityOf(a, try kv(a, &.{}))) == null);
    try testing.expectEqual(@as(i128, 503), Value.intOf((try manifestAnswer(a, cfg, null)).get("status")).?);
}

test "the configuration: the domain and origin, defaults" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const none = try configFrom(a, try dagjson.decode(a, "{\"kind\":\"app\"}"));
    try testing.expectEqualStrings("localhost", none.domain);
    try testing.expectEqualStrings("https://localhost", none.origin);
    try testing.expectEqualStrings(ORDFS_CONTENT, none.ordfs);
    try testing.expect(none.messagebox == null);
    const set = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"Skein.Nexus\",\"origin\":\"http://127.0.0.1:8100/\",\"name\":\"\",\"ordfs\":\"\"}}}"));
    try testing.expectEqualStrings("skein.nexus", set.domain);
    try testing.expectEqualStrings("http://127.0.0.1:8100", set.origin);
    try testing.expect(set.name == null);
    try testing.expectEqualStrings("", set.ordfs);
}

test "the manifest file: its rows, no role, the signer purposes it needs, nothing the kernel does not take" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m = try dagjson.decode(a, @import("app_json").text);
    try testing.expectEqualStrings(NAME, Value.str(m.get("name")).?);
    for ([_][]const u8{ "filters", "provides", "requires", "services", "roles" }) |k| try testing.expect(m.get(k) == null);
    // The key work it may ask the signer app for, by purpose (level + protocol), and nothing else.
    const calls = m.get("calls").?.map;
    try testing.expectEqual(@as(usize, 1), calls.len);
    try testing.expectEqualStrings(signer.APP, calls[0].key);
    const names = calls[0].value.array;
    try testing.expectEqual(@as(usize, 2), names.len);
    try testing.expectEqualStrings("2/" ++ SIGNATURE_PROTOCOL, Value.str(names[0]).?);
    try testing.expectEqualStrings("2/" ++ FIELD_PROTOCOL, Value.str(names[1]).?);
    const rows = m.get("routes").?.array;
    try testing.expectEqual(@as(usize, 5), rows.len);
    var seen: usize = 0;
    for (rows) |r| {
        const path = Value.str(r.get("path")).?;
        try testing.expect(std.mem.startsWith(u8, path, "/onboard/"));
        const handler = Value.str(r.get("handler")).?;
        if (eql(u8, path, "/onboard/register")) {
            try testing.expectEqualStrings("onboard.register", handler);
            try testing.expectEqualStrings("user", Value.str(r.get("role")).?);
            try testing.expect(r.get("recheck") == null);
            try testing.expectEqualStrings("onboard.registrable", Value.str(r.get("checks").?.array[0]).?);
            seen += 1;
        }
        if (eql(u8, Value.str(r.get("kind")).?, "read")) {
            try testing.expectEqualStrings("anyone", Value.str(r.get("role")).?);
            seen += 1;
        }
    }
    try testing.expectEqual(@as(usize, 4), seen);
}

// ---------------------------------------------------------------- issuing, natively: the four key operations

const bz = bsvz;

/// The instance of these tests: its private key (the host's, never the app's) and identity key.
fn testInstance() !struct { priv: bz.primitives.ec.PrivateKey, identity: [33]u8 } {
    const priv = try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x42} ** 32);
    return .{ .priv = priv, .identity = (try priv.publicKey()).toCompressedSec1() };
}

fn testIssue(a: Allocator, identity: [33]u8, subject: [33]u8) Issue {
    _ = a;
    var b: [160]u8 = undefined;
    for (&b, 0..) |*x, i| x.* = @intCast((i * 7 + 3) & 0xff);
    return .{ .handle = "dave", .domain = "skein.nexus", .subject = subject, .certifier = identity, .draw = drawOf(b) };
}

/// A copy as the fact holds it, back as a bsvz certificate.
fn certBack(a: Allocator, v: Value) !certs.Certificate {
    const fs = v.get("fields").?.map;
    const fields = try a.alloc(certs.Field, fs.len);
    for (fs, 0..) |e, i| fields[i] = .{ .name = e.key, .value = Value.str(e.value).? };
    return .{
        .type_ = unbase64(a, Value.str(v.get("type")).?).?[0..32].*,
        .serial_number = unbase64(a, Value.str(v.get("serialNumber")).?).?[0..32].*,
        .subject = sk.unhex(a, Value.str(v.get("subject")).?).?[0..33].*,
        .certifier = sk.unhex(a, Value.str(v.get("certifier")).?).?[0..33].*,
        .fields = fields,
        .signature = sk.unhex(a, Value.str(v.get("signature")).?).?,
    };
}

test "a certificate the app issued verifies against the instance's identity key, and the registrant decrypts its fields" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inst = try testInstance();
    const subject_priv = try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x11} ** 32);
    const subject = (try subject_priv.publicKey()).toCompressedSec1();
    const iss = testIssue(a, inst.identity, subject);
    const u = try iss.unsigned(a);
    // The four key operations as the host's wallet answers them: the instance's ProtoWallet.
    const ans = try keyWork(a, PW.init(inst.priv), iss, u);
    const issued = (try iss.issued(a, u, ans)).ok;
    // Both copies verify (go-sdk's Certificate.Verify, as bsvz has it), certified by the instance.
    const plain = try certBack(a, issued.certificate);
    const held = try certBack(a, issued.holder.get("certificate").?);
    try testing.expect(try plain.verify(a));
    try testing.expect(try held.verify(a));
    try testing.expectEqualSlices(u8, &inst.identity, &plain.certifier);
    try testing.expectEqualSlices(u8, &subject, &held.subject);
    try testing.expectEqualSlices(u8, &plain.serial_number, &held.serial_number);
    try testing.expectEqualStrings(NO_REVOCATION, Value.str(issued.certificate.get("revocationOutpoint")).?);
    try testing.expectEqualStrings(HANDLE_TYPE, Value.str(issued.certificate.get("type")).?);
    // The resolver's copy carries the plaintext; the registrant's wallet recovers each field key
    // from its keyring (decrypt, counterparty the certifier) and decrypts the holder's copy.
    const want = [2][]const u8{ "skein.nexus", "dave" };
    const ring = issued.holder.get("keyringForSubject").?;
    const registrant = PW.init(subject_priv);
    for (FIELD_NAMES, want) |name, text| {
        try testing.expectEqualStrings(text, unbase64(a, Value.str(issued.certificate.get("fields").?.get(name)).?).?);
        const key = try registrant.decrypt(a, .{ .protocol = certs.field_encryption_protocol, .key_id = name, .counterparty = .{ .type_ = .other, .public_key = try ec.PublicKey.fromSec1(&inst.identity) }, .ciphertext = unbase64(a, Value.str(ring.get(name)).?).? });
        const value = unbase64(a, Value.str(issued.holder.get("certificate").?.get("fields").?.get(name)).?).?;
        try testing.expectEqualStrings(text, try certs.decryptField(a, key[0..32].*, value));
    }
}

test "a signature that does not verify against the instance's key never states a certificate" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inst = try testInstance();
    const other = try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x43} ** 32);
    const subject = (try (try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x11} ** 32)).publicKey()).toCompressedSec1();
    const iss = testIssue(a, inst.identity, subject);
    const u = try iss.unsigned(a);
    const good = try keyWork(a, PW.init(inst.priv), iss, u);
    // Another key's signatures: neither copy verifies.
    try testing.expect(std.mem.indexOf(u8, (try iss.issued(a, u, try keyWork(a, PW.init(other), iss, u))).refused, "resolver's copy's signature does not verify") != null);
    // The resolver's copy's signature on the holder's copy: refused.
    var swapped = good;
    swapped.signatures[1] = good.signatures[0];
    try testing.expect(std.mem.indexOf(u8, (try iss.issued(a, u, swapped)).refused, "holder's copy's signature does not verify") != null);
}

// A step's records, facts and launches (the SDK's signer.KeyOpsOn over them), for the step tests.
const Steps = struct {
    var a: Allocator = undefined;
    var records: std.ArrayList(struct { cid: []const u8, v: Value }) = .empty;
    var facts: std.ArrayList(struct { name: []const u8, rec: Value }) = .empty;
    var launches: std.ArrayList([]const u8) = .empty;

    fn reset(arena: Allocator) void {
        a = arena;
        records = .empty;
        facts = .empty;
        launches = .empty;
    }
    fn put(v: Value) ![]const u8 {
        const c = try cbor.cidOfValue(a, v);
        try records.append(a, .{ .cid = c, .v = v });
        return c;
    }
    pub fn get(_: Allocator, c: []const u8) !Value {
        for (records.items) |r| if (eql(u8, r.cid, c)) return r.v;
        return error.NotFound;
    }
    pub fn fact(_: Allocator, name: []const u8) !?Value {
        var last: ?Value = null;
        for (facts.items) |f| if (eql(u8, f.name, name)) {
            last = f.rec;
        };
        return last;
    }
    pub fn launch(_: Allocator, frame: []const u8) ![]u8 {
        try launches.append(a, frame);
        var o = cbor.MapBuilder.init(a);
        try o.put("kind", cbor.string("thread"));
        try o.put("sign", .{ .bytes = frame });
        try o.put("nonce", cbor.int(@as(i64, @intCast(launches.items.len))));
        return @constCast(try put(o.value()));
    }
    /// The thread's update after step `seq`: the signing threads it launched.
    fn update(seq: i64, launched: []const []const u8, prev: ?[]const u8) ![]const u8 {
        var u = cbor.MapBuilder.init(a);
        try u.put("seq", cbor.int(seq));
        const l = try a.alloc(Value, launched.len);
        for (launched, l) |t, *x| x.* = cbor.cidv(t);
        try u.put("launched", .{ .array = l });
        if (prev) |p| try u.put("prev", cbor.cidv(p));
        return put(u.value());
    }
    /// The signing thread `t` ended with `frame` (its fact kernel/thread/<t>); its `resolved` entry.
    fn ended(t: []const u8, frame: []const u8) !Value {
        var res = cbor.MapBuilder.init(a);
        try res.put("frame", .{ .bytes = frame });
        try res.put("check", cbor.string("host"));
        var u = cbor.MapBuilder.init(a);
        try u.put("state", cbor.string("finished"));
        try u.put("result", res.value());
        var rec = cbor.MapBuilder.init(a);
        try rec.put("update", cbor.cidv(try put(u.value())));
        try facts.append(a, .{ .name = try std.mem.concat(a, u8, &.{ "kernel/thread/", try cid.format(a, t) }), .rec = rec.value() });
        var r = cbor.MapBuilder.init(a);
        try r.put("thread", cbor.cidv(t));
        try r.put("state", cbor.string("finished"));
        try r.put("result", res.value());
        return r.value();
    }
    fn input(identity: [33]u8, tip: ?[]const u8, resolved: []const Value) !Value {
        var self = cbor.MapBuilder.init(a);
        try self.put("identity", .{ .bytes = try a.dupe(u8, &identity) });
        var in = cbor.MapBuilder.init(a);
        try in.put("self", self.value());
        if (tip) |t| try in.put("tip", cbor.cidv(t));
        try in.put("resolved", .{ .array = try a.dupe(Value, resolved) });
        return in.value();
    }
};

test "B \"onboard launches all four signing threads in step 1\": the first step launches four and awaits; a resumed step launches none; the answers make the certificate" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    Steps.reset(a);
    const inst = try testInstance();
    const host = PW.init(inst.priv);
    const subject = (try (try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x11} ** 32)).publicKey()).toCompressedSec1();
    const iss = testIssue(a, inst.identity, subject);
    const u = try iss.unsigned(a);
    const W = bz.wallet.proto_wallet.ProtoWalletWith(signer.KeyOpsOn(Steps));
    var pending: ?[]const u8 = null;
    var failure: ?[]const u8 = null;
    var pw: W = .{ .key_ops = .{ .a = a, .in = try Steps.input(inst.identity, null, &.{}), .pending = &pending, .failure = &failure } };

    // Step 1: all four launched, NotYet.
    try testing.expectError(error.NotYet, keyWork(a, pw, iss, u));
    try testing.expectEqual(@as(usize, 4), Steps.launches.items.len);
    var threads: [4][]const u8 = undefined;
    for (&threads, 0..) |*t, i| t.* = Steps.records.items[i].cid; // each launch's origin
    const ops = [4]signer.Op{ .create_signature, .create_signature, .encrypt, .encrypt };
    for (Steps.launches.items, ops) |f, op| try testing.expectEqual(op, (try signer.decode(f)).op);
    const up1 = try Steps.update(1, &threads, null);

    // The host's answers, as its wallet gives them (the same operations on the instance's key).
    const want = try keyWork(a, host, iss, u);
    const bodies = [4][]const u8{ want.signatures[0].asSlice(), want.signatures[1].asSlice(), want.keyring[0], want.keyring[1] };

    // Steps 2-4, each resumed by one thread: NotYet on a later one, nothing launched again.
    var tip = up1;
    for (0..3) |n| {
        pw.key_ops.in = try Steps.input(inst.identity, tip, &.{try Steps.ended(threads[n], try signer.wire.okFrame(a, bodies[n]))});
        try testing.expectError(error.NotYet, keyWork(a, pw, iss, u));
        try testing.expectEqualSlices(u8, threads[3], pending.?);
        try testing.expectEqual(@as(usize, 4), Steps.launches.items.len);
        tip = try Steps.update(@intCast(n + 2), &.{}, tip);
    }
    // Step 5, resumed by the last: every answer (three from the threads' facts), the certificate.
    pw.key_ops.in = try Steps.input(inst.identity, tip, &.{try Steps.ended(threads[3], try signer.wire.okFrame(a, bodies[3]))});
    const ans = try keyWork(a, pw, iss, u);
    try testing.expectEqual(@as(usize, 4), Steps.launches.items.len);
    try testing.expect((try iss.issued(a, u, ans)) == .ok);

    // A failed operation fails the issuing, with the wallet's message.
    Steps.reset(a);
    pw.key_ops.in = try Steps.input(inst.identity, null, &.{});
    try testing.expectError(error.NotYet, keyWork(a, pw, iss, u));
    var ts: [4][]const u8 = undefined;
    for (&ts, 0..) |*t, i| t.* = Steps.records.items[i].cid;
    const up = try Steps.update(1, &ts, null);
    pw.key_ops.in = try Steps.input(inst.identity, up, &.{try Steps.ended(ts[0], try signer.wire.errorFrame(a, 1, "no wallet"))});
    try testing.expectError(error.KeyOperationFailed, keyWork(a, pw, iss, u));
    try testing.expectEqualStrings("no wallet", failure.?);
}

test "what the first step keeps comes back whole in a resumed step" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inst = try testInstance();
    const iss = testIssue(a, inst.identity, sk.unhex(a, vector_key).?[0..33].*);
    const binding = try cbor.cidOfValue(a, cbor.string("binding"));
    const request = try cbor.cidOfValue(a, cbor.string("request"));
    const st = try stateOf(a, try cbor.decode(a, try cbor.encode(a, try stateValue(a, .{ .issue = iss, .messagebox = "https://m", .binding = binding, .request = request, .at = 9 }))));
    try testing.expectEqualStrings("dave", st.issue.handle);
    try testing.expectEqualSlices(u8, &iss.draw.serial, &st.issue.draw.serial);
    try testing.expectEqualSlices(u8, &iss.draw.keys[1], &st.issue.draw.keys[1]);
    try testing.expectEqualSlices(u8, &iss.draw.ivs[0], &st.issue.draw.ivs[0]);
    try testing.expectEqualSlices(u8, &iss.certifier, &st.issue.certifier);
    try testing.expectEqualSlices(u8, binding, st.binding);
    try testing.expectEqual(@as(i128, 9), st.at);
    // The same draw gives the same copies: a step that runs again asks the same key operations.
    const ua = try iss.unsigned(a);
    const ub = try st.issue.unsigned(a);
    try testing.expectEqualSlices(u8, ua.plain_preimage, ub.plain_preimage);
    try testing.expectEqualSlices(u8, ua.holder_preimage, ub.holder_preimage);
}
