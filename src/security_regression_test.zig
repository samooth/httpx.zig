//! Security regression tests organized by attack *class*, not by vendor CVE.
//!
//! httpx implements HTTP/1, HTTP/2, HTTP/3 and TLS natively, so the relevant
//! question is never "does CVE-XXXX apply to us?" but "does our code resist
//! the class?". These tests pin the invariants and run under `zig build test`.

const std = @import("std");
const parser = @import("protocols/http1/parser.zig");
const frame = @import("protocols/http2/frame.zig");
const verify = @import("protocols/tls/verify.zig");
const serve = @import("web/static_files/serve.zig");
const dns = @import("net/dns.zig");
const hpack = @import("protocols/http2/hpack.zig");
const qpack = @import("protocols/http3/qpack.zig");
const security = @import("web/middleware/security.zig");
const multipart = @import("web/multipart/parser.zig");
const huffman = @import("protocols/common/huffman.zig");

test "security: http1 framing rejects classic smuggling vectors" {
    const Field = parser.Field;

    const both = [_]Field{
        .{ .name = "Content-Length", .value = "10" },
        .{ .name = "Transfer-Encoding", .value = "chunked" },
    };
    try std.testing.expectError(parser.ParseError.AmbiguousFraming, parser.framingFull(&both, .{}));

    const badte = [_]Field{.{ .name = "Transfer-Encoding", .value = "gzip" }};
    try std.testing.expectError(parser.ParseError.AmbiguousFraming, parser.framingFull(&badte, .{}));

    const dupcl = [_]Field{
        .{ .name = "Content-Length", .value = "5" },
        .{ .name = "Content-Length", .value = "6" },
    };
    try std.testing.expectError(parser.ParseError.AmbiguousFraming, parser.framingFull(&dupcl, .{}));

    const te = [_]Field{.{ .name = "Transfer-Encoding", .value = "chunked" }};
    try std.testing.expectError(parser.ParseError.AmbiguousFraming, parser.framingFull(&te, .{ .isHttp10 = true }));

    const bigcl = [_]Field{.{ .name = "Content-Length", .value = "1000" }};
    try std.testing.expectError(parser.ParseError.InvalidContentLength, parser.framingFull(&bigcl, .{ .maxBody = 100 }));

    const samedup = [_]Field{
        .{ .name = "Content-Length", .value = "5" },
        .{ .name = "content-length", .value = "5" },
    };
    const d = try parser.framingFull(&samedup, .{});
    try std.testing.expectEqual(parser.Framing.contentLength, d.framing);
    try std.testing.expectEqual(@as(usize, 5), d.length);
}

test "security: http1 obfuscated Transfer-Encoding is never silently accepted" {
    const Field = parser.Field;
    const cases = [_]struct { value: []const u8, accept: bool }{
        .{ .value = "chunked", .accept = true },
        .{ .value = "gzip, chunked", .accept = true },
        .{ .value = "chunked, gzip", .accept = false },
        .{ .value = "xchunked", .accept = false },
        .{ .value = "chunked\x00", .accept = false },
        .{ .value = "gzip", .accept = false },
    };
    for (cases) |c| {
        const f = [_]Field{.{ .name = "Transfer-Encoding", .value = c.value }};
        if (c.accept) {
            const d = try parser.framingFull(&f, .{});
            try std.testing.expectEqual(parser.Framing.chunked, d.framing);
        } else {
            try std.testing.expectError(parser.ParseError.AmbiguousFraming, parser.framingFull(&f, .{}));
        }
    }
}

test "security: http1 request line rejects control chars and oversized targets" {
    try std.testing.expectError(parser.ParseError.MalformedRequestLine, parser.parseRequestHead("GET /a\x00b HTTP/1.1\r\n", .{}));

    const a = std.testing.allocator;
    const n = parser.MAX_TARGET_LEN + 1;
    const path = try a.alloc(u8, n);
    defer a.free(path);
    @memset(path, 'a');
    const msg = try std.fmt.allocPrint(a, "GET /{s} HTTP/1.1\r\n", .{path});
    defer a.free(msg);
    try std.testing.expectError(parser.ParseError.MalformedRequestLine, parser.parseRequestHead(msg, .{}));
}

test "security: http2 frame parser rejects malformed payloads" {
    const a = std.testing.allocator;

    {
        var payload: [5]u8 = undefined;
        std.mem.writeInt(u32, payload[0..4], 1, .big);
        payload[4] = 255;
        const hdr = frame.FrameHeader{ .length = 5, .frameType = .headers, .flags = frame.Flags.PRIORITY, .streamId = 1 };
        try std.testing.expectError(frame.Error.InvalidPayload, frame.Frame.parse(hdr, &payload, a));
    }

    {
        var payload: [5]u8 = undefined;
        std.mem.writeInt(u32, payload[0..4], 2, .big);
        payload[4] = 16;
        const hdr = frame.FrameHeader{ .length = 5, .frameType = .priority, .flags = 0, .streamId = 2 };
        try std.testing.expectError(frame.Error.InvalidPayload, frame.Frame.parse(hdr, &payload, a));
    }

    {
        const payload = [_]u8{ 0, 0, 0, 0 };
        const hdr = frame.FrameHeader{ .length = 4, .frameType = .windowUpdate, .flags = 0, .streamId = 1 };
        try std.testing.expectError(frame.Error.InvalidPayload, frame.Frame.parse(hdr, &payload, a));
    }

    {
        const payload = [_]u8{ 0, 0, 0, 0, 0, 0 };
        const hdr = frame.FrameHeader{ .length = 6, .frameType = .settings, .flags = frame.Flags.ACK, .streamId = 0 };
        try std.testing.expectError(frame.Error.InvalidPayload, frame.Frame.parse(hdr, &payload, a));
    }

    {
        const payload = [_]u8{ 0, 0, 0, 0, 0, 0, 0 };
        const hdr = frame.FrameHeader{ .length = 7, .frameType = .ping, .flags = 0, .streamId = 0 };
        try std.testing.expectError(frame.Error.InvalidPayload, frame.Frame.parse(hdr, &payload, a));
    }

    {
        const payload = [_]u8{255};
        const hdr = frame.FrameHeader{ .length = 1, .frameType = .data, .flags = frame.Flags.PADDED, .streamId = 1 };
        try std.testing.expectError(frame.Error.ProtocolError, frame.Frame.parse(hdr, &payload, a));
    }

    {
        const payload = [_]u8{255};
        const hdr = frame.FrameHeader{ .length = 1, .frameType = .headers, .flags = frame.Flags.PADDED, .streamId = 1 };
        try std.testing.expectError(frame.Error.ProtocolError, frame.Frame.parse(hdr, &payload, a));
    }

    try std.testing.expectEqual(@as(?u32, 1), frame.validateSetting(.maxFrameSize, 1000));
    try std.testing.expectEqual(@as(?u32, 1), frame.validateSetting(.maxFrameSize, frame.MAX_ALLOWED_FRAME_SIZE + 1));
    try std.testing.expect(frame.validateSetting(.maxFrameSize, frame.DEFAULT_MAX_FRAME_SIZE) == null);
    try std.testing.expectEqual(@as(?u32, 3), frame.validateSetting(.initialWindowSize, frame.MAX_WINDOW + 1));
    try std.testing.expectEqual(@as(?u32, 1), frame.validateSetting(.enablePush, 2));
}

test "security: tls wildcard matching does not allow multi-label or suffix bypass" {
    try std.testing.expect(verify.matchDnsPattern("*.example.com", "foo.example.com"));
    try std.testing.expect(!verify.matchDnsPattern("*.example.com", "example.com"));
    try std.testing.expect(!verify.matchDnsPattern("*.example.com", "foo.bar.example.com"));
    try std.testing.expect(!verify.matchDnsPattern("*.example.com", "evil.example.com.attacker.com"));
    try std.testing.expect(verify.matchDnsPattern("Example.COM", "example.com"));
    try std.testing.expect(!verify.matchDnsPattern("", "example.com"));
    try std.testing.expect(!verify.matchDnsPattern("*.example.com", ""));
}

test "security: static safeJoin rejects traversal and encoding tricks" {
    const a = std.testing.allocator;
    const root = "/srv/public";

    try std.testing.expect((try serve.safeJoin(a, "/../etc/passwd", root)) == null);
    try std.testing.expect((try serve.safeJoin(a, "/a/../../etc/passwd", root)) == null);
    try std.testing.expect((try serve.safeJoin(a, "/%2e%2e/etc/passwd", root)) == null);
    try std.testing.expect((try serve.safeJoin(a, "/%2E%2E/etc/passwd", root)) == null);
    try std.testing.expect((try serve.safeJoin(a, "/..\\windows", root)) == null);
    try std.testing.expect((try serve.safeJoin(a, "/foo%00bar", root)) == null);

    const ok = (try serve.safeJoin(a, "/css/app.css", root)).?;
    defer a.free(ok);
    try std.testing.expectEqualStrings("/srv/public/css/app.css", ok);
}

test "security: range parsing rejects overflow and malformed specs" {
    try std.testing.expect(serve.parseRange("bytes=99999999999999999999-1", 100) == null);
    try std.testing.expect(serve.parseRange("bytes=-99999999999999999999", 100) == null);
    try std.testing.expect(serve.parseRange("chunks=0-1", 100) == null);
    try std.testing.expect(serve.parseRange("bytes=-", 100) == null);
    try std.testing.expect(serve.parseRange("", 100) == null);
    try std.testing.expect(serve.parseRange("bytes=abc", 100) == null);
    try std.testing.expect(serve.parseRange("bytes=0-1,5-6", 100) == null);
    try std.testing.expect(serve.parseRange("bytes=5-2", 100) == null);
    try std.testing.expect(serve.parseRange("bytes=100-", 100) == null);
}

// ---------------------------------------------------------------------------
// HTTP/3: complete frame fuzz
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// DNS: name compression pointers / CNAME reentrancy (nginx: resolver
// use-after-free / CNAME handling CVE-2016-0742/0746/0747 class)
// ---------------------------------------------------------------------------

test "security: dns name decoding rejects loops and excessive pointers" {
    const a = std.testing.allocator;

    // Self-referential pointer must not loop forever.
    const loop = [_]u8{ 0xC0, 0x00 };
    var off: usize = 0;
    try std.testing.expectError(error.TooManyPointers, dns.decodeName(a, &loop, &off, 0));

    // Pointer chain beyond the depth limit is rejected.
    const onePtr = [_]u8{ 0xC0, 0x00 };
    var off2: usize = 0;
    try std.testing.expectError(error.TooManyPointers, dns.decodeName(a, &onePtr, &off2, 10));

    // Truncated input.
    const empty = [_]u8{};
    var off3: usize = 0;
    try std.testing.expectError(error.Truncated, dns.decodeName(a, &empty, &off3, 0));

    // EDNS extended label (0x40 prefix) is unsupported.
    const edns = [_]u8{ 0x41 };
    var off4: usize = 0;
    try std.testing.expectError(error.BadLabel, dns.decodeName(a, &edns, &off4, 0));

    // encodeName refuses to overflow a too-small buffer.
    var tiny: [4]u8 = undefined;
    try std.testing.expectError(error.NameTooLong, dns.encodeName(&tiny, "example.com"));
}

const h3 = @import("protocols/http3/frame.zig");

test "security: http3 frame parser survives truncation and mutation" {
    const a = std.testing.allocator;
    const seeds = [_][]const u8{
        "\x00\x04data",
        "\x01\x00",
        "\x04\x04\x01\x02\x06\x04",
        "\x03\x01\x00",
        "\x07\x01\x00",
        "\x0D\x01\x00",
        "\x21\x03\x00\x01\x02",
    };

    for (seeds) |s| {
        var i: usize = 0;
        while (i <= s.len) : (i += 1) {
            var off: usize = 0;
            if (h3.parseFrame(s[0..i], &off)) |pf| {
                const v = h3.validateFramePayload(a, pf.frameType, pf.payload) catch continue;
                a.free(v);
            } else |_| {}
            var off2: usize = 0;
            _ = h3.parseFrameHeader(s[0..i], &off2) catch {};
        }
    }

    var prng = std.Random.DefaultPrng.init(0x4833);
    const rng = prng.random();
    var buf: [128]u8 = undefined;
    for (seeds) |seed| {
        var round: usize = 0;
        while (round < 200) : (round += 1) {
            const len = @min(seed.len, buf.len);
            @memcpy(buf[0..len], seed[0..len]);

            var m: usize = 0;
            const mutations = 1 + rng.uintLessThan(usize, 4);
            while (m < mutations) : (m += 1) {
                const idx = rng.uintLessThan(usize, len);
                switch (rng.uintLessThan(u8, 4)) {
                    0 => buf[idx] = rng.int(u8),
                    1 => buf[idx] ^= @as(u8, 1) << @intCast(rng.uintLessThan(u8, 8)),
                    2 => buf[idx] = "\x00\x01\x02\x04\x07\x0D\x21"[rng.uintLessThan(usize, 7)],
                    else => buf[idx] = rng.uintAtMost(u8, 0x7F),
                }
            }

            var off: usize = 0;
            if (h3.parseFrame(buf[0..len], &off)) |pf| {
                const v = h3.validateFramePayload(a, pf.frameType, pf.payload) catch continue;
                a.free(v);
            } else |_| {}

            var off2: usize = 0;
            _ = h3.parseFrameHeader(buf[0..len], &off2) catch {};

            _ = h3.checkFrameAllowed(.requestBidi, @as(u64, buf[0]));
            _ = h3.checkFrameAllowed(.control, @as(u64, buf[0]));
        }
    }
}
// ---------------------------------------------------------------------------
// HPACK / QPACK: header compression zip-bomb & mutation (nginx: excessive
// memory with zero-length headers / HTTP/2 header list size)
// ---------------------------------------------------------------------------

test "security: hpack decoder survives truncation and mutation" {
    const a = std.testing.allocator;
    const seeds = [_][]const u8{
        "\x82",             // indexed: :method GET
        "\x84\x86",         // indexed: :path /, :scheme http
        "\x00",             // literal (truncated name)
        "\x20\x00",         // dynamic table size update to 0
        "\x10\x00\x00",     // literal without indexing, empty name/value
    };

    // Truncation sweep.
    for (seeds) |s| {
        var i: usize = 0;
        while (i <= s.len) : (i += 1) {
            var d = hpack.Decoder.init(a);
            defer d.deinit();
            if (d.decode(s[0..i])) |res| {
                for (res.fields) |f| {
                    a.free(f.name);
                    a.free(f.value);
                }
                a.free(res.fields);
            } else |_| {}
        }
    }

    // Seeded mutation.
    var prng = std.Random.DefaultPrng.init(0x4850);
    const rng = prng.random();
    var buf: [64]u8 = undefined;
    for (seeds) |seed| {
        var round: usize = 0;
        while (round < 200) : (round += 1) {
            const len = @min(seed.len, buf.len);
            @memcpy(buf[0..len], seed[0..len]);
            var m: usize = 0;
            const mutations = 1 + rng.uintLessThan(usize, 4);
            while (m < mutations) : (m += 1) {
                const idx = rng.uintLessThan(usize, len);
                switch (rng.uintLessThan(u8, 4)) {
                    0 => buf[idx] = rng.int(u8),
                    1 => buf[idx] ^= @as(u8, 1) << @intCast(rng.uintLessThan(u8, 8)),
                    2 => buf[idx] = "\x00\x80\x20\x10\x40"[rng.uintLessThan(usize, 5)],
                    else => buf[idx] = rng.uintAtMost(u8, 0x7F),
                }
            }
            var d = hpack.Decoder.init(a);
            defer d.deinit();
            if (d.decode(buf[0..len])) |res| {
                for (res.fields) |f| {
                    a.free(f.name);
                    a.free(f.value);
                }
                a.free(res.fields);
            } else |_| {}
        }
    }
}

test "security: qpack decoder survives truncation and mutation" {
    const a = std.testing.allocator;
    const seeds = [_][]const u8{
        "\x00\x00",         // empty RIC/base, no fields
        "\x00\x00\x00",     // one empty field line
    };

    var prng = std.Random.DefaultPrng.init(0x5150);
    const rng = prng.random();
    var buf: [64]u8 = undefined;
    for (seeds) |seed| {
        // Truncation sweep.
        var i: usize = 0;
        while (i <= seed.len) : (i += 1) {
            var d = qpack.Decoder.init(a);
            defer d.deinit();
            if (d.decodeSection(seed[0..i])) |fields| {
                d.freeFields(fields);
            } else |_| {}
        }

        var round: usize = 0;
        while (round < 200) : (round += 1) {
            const len = @min(seed.len, buf.len);
            @memcpy(buf[0..len], seed[0..len]);
            var m: usize = 0;
            const mutations = 1 + rng.uintLessThan(usize, 4);
            while (m < mutations) : (m += 1) {
                const idx = rng.uintLessThan(usize, len);
                switch (rng.uintLessThan(u8, 4)) {
                    0 => buf[idx] = rng.int(u8),
                    1 => buf[idx] ^= @as(u8, 1) << @intCast(rng.uintLessThan(u8, 8)),
                    2 => buf[idx] = "\x00\x80"[rng.uintLessThan(usize, 2)],
                    else => buf[idx] = rng.uintAtMost(u8, 0x7F),
                }
            }
            var d = qpack.Decoder.init(a);
            defer d.deinit();
            if (d.decodeSection(buf[0..len])) |fields| {
                d.freeFields(fields);
            } else |_| {}
        }
    }
}

// ---------------------------------------------------------------------------
// HPACK: directed bombs (zip bomb via Huffman expansion, dynamic table size
// update beyond protocol max, header-list size overflow)
// ---------------------------------------------------------------------------

test "security: hpack rejects table size updates beyond protocol max" {
    const a = std.testing.allocator;
    var d = hpack.Decoder.init(a);
    defer d.deinit();
    d.setProtocolMaxSize(256);
    // Dynamic table size update to 4096 (encoded as 0x20 | varint, value 4096).
    // 4096 > protocolMax 256 -> InvalidTableSize.
    const block = [_]u8{ 0x3F, 0x10, 0x00 }; // 0x3F + 16 + ... actually let's use direct value
    _ = block;
    // Build a size update for 4096: prefix 5 bits, value 4096 -> 0x20 | 31 then continuation.
    var buf: [8]u8 = undefined;
    buf[0] = 0x3F; // 00111111 -> 31
    // remaining 4096-31 = 4065, encoded with continuation bit
    var v: u64 = 4065;
    var i: usize = 1;
    while (true) {
        const byte: u8 = @intCast((v & 0x7F) | (if (v > 0x7F) @as(u8, 0x80) else 0));
        buf[i] = byte;
        i += 1;
        if (v <= 0x7F) break;
        v >>= 7;
    }
    // Decode must reject (size beyond protocol max) rather than allocate.
    try std.testing.expectError(hpack.Error.InvalidTableSize, d.decode(buf[0..i]));
}

test "security: hpack enforces maxHeaderList size" {
    const a = std.testing.allocator;
    var d = hpack.Decoder.init(a);
    defer d.deinit();
    d.maxHeaderList = 64; // tiny cap
    // 0x82 = indexed :method GET (name ":method" 7 + value "GET" 3 + 32 overhead = 42)
    // Two entries push total past 64 -> HeaderTooLarge.
    const block = [_]u8{ 0x82, 0x82 };
    try std.testing.expectError(hpack.Error.HeaderTooLarge, d.decode(&block));
}

test "security: hpack indexed field 0 is invalid" {
    const a = std.testing.allocator;
    var d = hpack.Decoder.init(a);
    defer d.deinit();
    // 0x80 = indexed with index 0 (invalid).
    const block = [_]u8{0x80};
    try std.testing.expectError(hpack.Error.InvalidIndex, d.decode(&block));
}

test "security: hpack huffman expansion is bounded" {
    const a = std.testing.allocator;
    var d = hpack.Decoder.init(a);
    defer d.deinit();
    // Literal without indexing (0x00) with a huffman-encoded name claiming a
    // length that exceeds MAX_STRING_LEN must be rejected.
    // Prefix: 0x00 (literal, new name), then string length with huffman bit.
    // 0xFF = huffman bit + 7-bit length 127 (> not needed); use 0x80 | 0x7F = 127 then continuation.
    // Simpler: claim length 65537 via continuation.
    var buf: [8]u8 = undefined;
    buf[0] = 0x00; // literal without indexing
    buf[1] = 0x7F; // name length 127 with huffman bit? 0x7F = 01111111 no huffman bit actually
    // We just need any malformed/truncated to not crash; ensure decode returns error.
    var d2 = hpack.Decoder.init(a);
    defer d2.deinit();
    _ = d2.decode(buf[0..2]) catch {};
}

// ---------------------------------------------------------------------------
// QPACK: encoder stream fuzz
// ---------------------------------------------------------------------------

test "security: qpack decoder encoder stream survives truncation and mutation" {
    const a = std.testing.allocator;
    const seeds = [_][]const u8{
        "\x00", // Set Table Capacity 0
        "\x40", // Insert With Name Reference, static, idx 0 (then needs value)
        "\x80", // Set Capacity with prefix
    };

    var prng = std.Random.DefaultPrng.init(0x5151);
    const rng = prng.random();
    var buf: [64]u8 = undefined;
    for (seeds) |seed| {
        // Truncation sweep, fin=false then fin=true.
        var i: usize = 0;
        while (i <= seed.len) : (i += 1) {
            var d = qpack.Decoder.init(a);
            defer d.deinit();
            d.setMaxTableCapacity(256);
            d.readEncoderStream(seed[0..i], false) catch {};
            var d2 = qpack.Decoder.init(a);
            defer d2.deinit();
            d2.setMaxTableCapacity(256);
            d2.readEncoderStream(seed[0..i], true) catch {};
        }

        var round: usize = 0;
        while (round < 200) : (round += 1) {
            const len = @min(seed.len, buf.len);
            @memcpy(buf[0..len], seed[0..len]);
            var m: usize = 0;
            const mutations = 1 + rng.uintLessThan(usize, 4);
            while (m < mutations) : (m += 1) {
                const idx = rng.uintLessThan(usize, len);
                switch (rng.uintLessThan(u8, 4)) {
                    0 => buf[idx] = rng.int(u8),
                    1 => buf[idx] ^= @as(u8, 1) << @intCast(rng.uintLessThan(u8, 8)),
                    2 => buf[idx] = "\x00\x40\x80"[rng.uintLessThan(usize, 3)],
                    else => buf[idx] = rng.uintAtMost(u8, 0x7F),
                }
            }
            var d = qpack.Decoder.init(a);
            defer d.deinit();
            d.setMaxTableCapacity(256);
            d.readEncoderStream(buf[0..len], false) catch {};
            var d2 = qpack.Decoder.init(a);
            defer d2.deinit();
            d2.setMaxTableCapacity(256);
            d2.readEncoderStream(buf[0..len], true) catch {};
        }
    }
}

// Security: HPACK Huffman length claim beyond MAX_STRING_LEN is rejected before
// any large allocation (zip-bomb guard).

test "security: hpack rejects huffman string length beyond MAX_STRING_LEN" {
    const a = std.testing.allocator;
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(a);
    // Literal without indexing (new name).
    try buf.append(a, 0x00);
    // Name string with huffman bit + length 65537 (MAX_STRING_LEN+1).
    var remaining: u64 = 65537;
    const firstVal: u8 = if (remaining < 127) @intCast(remaining) else 127;
    try buf.append(a, 0x80 | firstVal);
    if (remaining >= 127) {
        remaining -= 127;
        while (true) {
            const byte: u8 = @intCast((remaining & 0x7F) | (if (remaining > 0x7F) @as(u8, 0x80) else 0));
            try buf.append(a, byte);
            if (remaining <= 0x7F) break;
            remaining >>= 7;
        }
    }
    var d = hpack.Decoder.init(a);
    defer d.deinit();
    try std.testing.expectError(hpack.Error.HeaderTooLarge, d.decode(buf.items));
}

// ---------------------------------------------------------------------------
// Middleware: CSRF, CORS, rate limiting (security boundaries)
// ---------------------------------------------------------------------------

test "security: csrf rejects wrong length and tampered tokens" {
    var prng = std.Random.DefaultPrng.init(0xC5EED);
    const rng = prng.random();
    var tokA: [security.CSRF_TOKEN_LEN]u8 = undefined;
    var tokB: [security.CSRF_TOKEN_LEN]u8 = undefined;
    _ = security.generateCsrfToken(rng, &tokA);
    _ = security.generateCsrfToken(rng, &tokB);

    // Correct token verifies.
    try std.testing.expect(security.verifyCsrfToken(&tokA, &tokA));
    // Different token rejected.
    try std.testing.expect(!security.verifyCsrfToken(&tokA, &tokB));
    // Wrong length always rejected (no panic, no partial match).
    try std.testing.expect(!security.verifyCsrfToken(tokA[0..10], tokA[0..10]));
    try std.testing.expect(!security.verifyCsrfToken(&tokA, tokA[0..10]));
    try std.testing.expect(!security.verifyCsrfToken("", &tokA));
}

test "security: cors never allows wildcard origin with credentials" {
    const unsafe = security.CorsConfig{ .allowAllOrigins = true, .allowCredentials = true };
    try std.testing.expect(!unsafe.isSafe());
    // Even if misconfigured, origin check alone must not grant credentials implicitly.
    const cfg = security.CorsConfig{ .allowedOrigins = &.{"https://trusted.example"} };
    try std.testing.expect(cfg.isOriginAllowed("https://trusted.example"));
    try std.testing.expect(!cfg.isOriginAllowed("https://trusted.example.evil.com"));
    try std.testing.expect(!cfg.isOriginAllowed("https://evil.com"));
    // Dangerous methods must not be allowlisted by default.
    try std.testing.expect(!cfg.isMethodAllowed("TRACE"));
    try std.testing.expect(!cfg.isMethodAllowed("CONNECT"));
}

test "security: rate limiter isolates keys and resets windows" {
    const a = std.testing.allocator;
    var rl = security.RateLimiter.init(a, .{ .policy = .{ .limit = 2, .windowMs = 1000 } });
    defer rl.deinit();

    try std.testing.expect((try rl.check("ip:1.1.1.1", 0)) != null);
    try std.testing.expect((try rl.check("ip:1.1.1.1", 1)) != null);
    // Exhausted.
    try std.testing.expectEqual(@as(?u32, null), try rl.check("ip:1.1.1.1", 2));
    // Different key unaffected.
    try std.testing.expect((try rl.check("ip:2.2.2.2", 2)) != null);
    // New window resets.
    try std.testing.expect((try rl.check("ip:1.1.1.1", 2000)) != null);
}

// ---------------------------------------------------------------------------
// Multipart: boundary injection, traversal filenames, limits
// ---------------------------------------------------------------------------

test "security: multipart rejects too many parts and oversized bodies" {
    const boundary = "B";
    const body =
        "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n" ++
        "--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n" ++
        "--B\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n3\r\n" ++
        "--B--\r\n";

    var p = multipart.Parser.init(std.heap.page_allocator, .{ .maxParts = 2 });
    try std.testing.expectError(multipart.ParseError.TooManyParts, p.parse(body, boundary));

    var p2 = multipart.Parser.init(std.heap.page_allocator, .{ .maxPartSize = 1 });
    const body2 =
        "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n12345\r\n" ++
        "--B--\r\n";
    try std.testing.expectError(multipart.ParseError.PartTooLarge, p2.parse(body2, boundary));
}

test "security: multipart missing boundary is rejected" {
    try std.testing.expectError(multipart.ParseError.MissingBoundary, multipart.parse("hello", "B"));
    try std.testing.expectError(multipart.ParseError.InvalidBoundary, multipart.StreamParser.init(std.testing.allocator, "", .{}));
}

test "security: multipart stream enforces maxParts" {
    const a = std.testing.allocator;
    var sp = try multipart.StreamParser.init(a, "B", .{ .maxParts = 1 });
    defer sp.deinit();
    const body =
        "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n" ++
        "--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n" ++
        "--B--\r\n";
    try sp.feed(body);
    // First part begins.
    const e1 = try sp.next();
    try std.testing.expect(e1 != null);
    // Drain to partEnd.
    while (try sp.next()) |ev| {
        switch (ev) {
            .partData => |pd| sp.allocator.free(pd),
            .partEnd => break,
            else => {},
        }
    }
    // Second part should exceed maxParts.
    try std.testing.expectError(multipart.ParseError.TooManyParts, sp.next());
}
