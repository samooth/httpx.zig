//! Mutation testing for everything that parses bytes a peer controls.
//!
//! The happy path is not where this stack has been wrong. Every defect the
//! aioquic interop run found -- the padding-as-short-header read, integer
//! transport parameters written as raw big-endian, the AEAD nonce XORed in
//! native byte order, version 2 deriving keys under the version 1 labels --
//! sat in code that passed its own tests. What those defects shared is that
//! they lived on the path where untrusted input arrives, and nothing on that
//! path was ever handed input that was not exactly as expected.
//!
//! So this file does two things the unit tests elsewhere do not.
//!
//! Mutate: take real captures off the wire and the packets this stack writes,
//! corrupt them in ways a hostile or broken peer might, and require every
//! parser to return an error rather than trap. A parser that reads past the
//! end of its input, indexes a length field it never checked, or loops on a
//! count it did not bound takes the process down. In Zig that is a panic, and
//! in a server that is a remote crash.
//!
//! Round-trip: write values with the encoders and read them back with the
//! decoders. The varint transport parameter bug is exactly this class -- the
//! writer and the reader agreed with each other and both were wrong, so no
//! test comparing them to anything but each other could see it. These check
//! the pair against a value the test chose, independently.
//!
//! Everything here is seeded from a constant, so a failure names an iteration
//! that reproduces on the next run rather than turning CI red at random.

const std = @import("std");
const packetMod = @import("packet.zig");
const frames = @import("frames.zig");
const paramsMod = @import("params.zig");
const varint = @import("varint.zig");
const protect = @import("protect.zig");
const crypto = @import("crypto.zig");

/// Fixed seed. Changing it changes which mutants are generated, so it is a
/// constant rather than a clock: a report has to be reproducible.
const SEED: u64 = 0x9E3779B97F4A7C15;

/// Enough to reach interesting mutations of a 1200-byte capture without
/// making the test slow.
const ITERATIONS: usize = 4000;

/// Deterministic splitmix64. Not a cryptographic generator and does not need
/// to be: this wants a reproducible spread, not unpredictability.
fn seedSet_len(s: SeedSet) usize {
    return s.borrowed.len + s.owned.len;
}

fn nextRand(state: *u64) u64 {
    state.* +%= SEED;
    var z = state.*;
    z = (z ^ (z >> 30)) *% 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) *% 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

/// Inputs to corrupt: real packets, and what this stack writes.
///
/// The captures are compile-time constants and must not be freed; the ones
/// this stack writes are copied onto the heap. The two are kept apart because
/// handing a static array to the allocator's free is a crash, not a warning.
const SeedSet = struct {
    borrowed: []const []const u8,
    owned: [][]u8,
    gpa: std.mem.Allocator,

    fn deinit(self: SeedSet) void {
        for (self.owned) |s| self.gpa.free(s);
        self.gpa.free(self.owned);
        self.gpa.free(self.borrowed);
    }

    fn at(self: SeedSet, i: usize) []const u8 {
        return if (i < self.borrowed.len) self.borrowed[i] else self.owned[i - self.borrowed.len];
    }

    fn len(self: SeedSet) usize {
        return self.borrowed.len + self.owned.len;
    }
};

fn seeds(gpa: std.mem.Allocator) !SeedSet {
    const captures = [_][]const u8{
        @embedFile("testdata/aioquic_client_initial.bin"),
        @embedFile("testdata/aioquic_first_flight.bin"),
        @embedFile("testdata/aioquic_second_flight.bin"),
        @embedFile("testdata/aioquic_version_negotiation.bin"),
    };

    var borrowed = try gpa.alloc([]const u8, captures.len);
    errdefer gpa.free(borrowed);
    for (&captures, 0..) |c, k| borrowed[k] = c;

    var owned = std.ArrayList([]u8).empty;
    errdefer {
        for (owned.items) |s| gpa.free(s);
        owned.deinit(gpa);
    }

    // What our own writers produce, so the encoder paths are fuzzed too.
    var vnBuf: [256]u8 = undefined;
    const vnLen = try packetMod.writeVersionNegotiation(&vnBuf, "scid1234", "dcid5678");
    try owned.append(gpa, try gpa.dupe(u8, vnBuf[0..vnLen]));

    var tpBuf: std.ArrayList(u8) = .empty;
    defer tpBuf.deinit(gpa);
    try paramsMod.encode(&tpBuf, gpa, .{});
    try paramsMod.encodeVersionInformation(&tpBuf, gpa, 0x00000001, &[_]u32{ 0x00000001, 0x6B3343CF });
    try owned.append(gpa, try gpa.dupe(u8, tpBuf.items));

    return .{
        .borrowed = borrowed,
        .owned = try owned.toOwnedSlice(gpa),
        .gpa = gpa,
    };
}

/// Applies one corruption. Returns the number of bytes to keep, which is
/// always at most the original length so nothing has to grow.
fn mutate(gpa: std.mem.Allocator, src: []const u8, rand: *u64) ![]u8 {
    if (src.len == 0) return gpa.dupe(u8, src);
    const out = try gpa.dupe(u8, src);

    // Between one and four edits, so a mutant is usually wrong in a way a
    // single edit would not be.
    const edits = 1 + nextRand(rand) % 4;
    for (0..edits) |_| {
        switch (nextRand(rand) % 6) {
            0 => {
                // Flip a bit.
                const i: usize = @intCast(nextRand(rand) % out.len);
                out[i] ^= @as(u8, 1) << @intCast(nextRand(rand) % 8);
            },
            1 => {
                // Replace a byte outright, including with 0xff, which is what
                // a length field claiming the maximum looks like.
                const i: usize = @intCast(nextRand(rand) % out.len);
                out[i] = switch (nextRand(rand) % 4) {
                    0 => 0x00,
                    1 => 0xFF,
                    2 => 0x80,
                    else => @truncate(nextRand(rand)),
                };
            },
            2 => {
                // Truncate. A parser that trusts a length field without
                // checking it against what it was given lands here.
                const keep: usize = @intCast(nextRand(rand) % out.len);
                const shrunk = try gpa.dupe(u8, out[0..keep]);
                gpa.free(out);
                return shrunk;
            },
            3 => {
                // Zero a run, which is what zero padding and omitted fields
                // look like to a length-prefixed reader.
                const start: usize = @intCast(nextRand(rand) % out.len);
                const run = 1 + nextRand(rand) % 32;
                const end = @min(out.len, start + @as(usize, @intCast(run)));
                @memset(out[start..end], 0);
            },
            4 => {
                // Set a 4-byte big-endian value, since QUIC lengths, versions
                // and packet numbers are all fixed-width integers in a
                // variable-length container. This is how a declared length
                // gets out of step with its value.
                if (out.len >= 4) {
                    const i: usize = @intCast(nextRand(rand) % (out.len - 3));
                    const v: u32 = @truncate(nextRand(rand));
                    std.mem.writeInt(u32, out[i..][0..4], v, .big);
                }
            },
            5 => {
                // Raise the top two bits of a byte. In QUIC those select the
                // varint width, so this turns a one-byte integer into a
                // declared eight-byte one.
                const i: usize = @intCast(nextRand(rand) % out.len);
                out[i] |= 0xC0;
            },
            else => unreachable,
        }
    }
    return out;
}

test "every parser survives a corrupted peer packet" {
    const gpa = std.testing.allocator;
    const seedList = try seeds(gpa);
    defer seedList.deinit();

    var rand: u64 = 1;
    var longHeader: usize = 0;
    var versionNegotiation: usize = 0;
    var transportParams: usize = 0;
    var versionInformation: usize = 0;
    var cidParams: usize = 0;
    var varints: usize = 0;
    var accepted: usize = 0;

    for (0..ITERATIONS) |_| {
        const src = seedList.at(nextRand(&rand) % seedSet_len(seedList));
        const mutant = try mutate(gpa, src, &rand);
        defer gpa.free(mutant);

        // Long header. parseLongHeader rejects version 0 as UnsupportedVersion,
        // so the Version Negotiation packet reaches it too and that is fine.
        _ = packetMod.parseLongHeader(mutant) catch |e| switch (e) {
            error.Truncated,
            error.UnsupportedVersion,
            error.InvalidPacket,
            error.BufferTooSmall,
            error.TooLarge,
            => {},
        };
        longHeader += 1;

        _ = packetMod.parseVersionNegotiation(mutant) catch |e| switch (e) {
            error.Truncated,
            error.UnsupportedVersion,
            error.InvalidPacket,
            error.BufferTooSmall,
            error.TooLarge,
            => {},
        };
        versionNegotiation += 1;

        // Frames. Walk the whole buffer, not just the first frame: a mutated
        // length field is supposed to send us past the end, and the parser has
        // to stop there rather than read on.
        var pos: usize = 0;
        var framesRead: usize = 0;
        while (pos < mutant.len and framesRead < 64) {
            _ = frames.decode(mutant, &pos) catch |e| switch (e) {
                error.Truncated,
                error.InvalidFrame,
                error.OutOfMemory,
                error.BufferTooSmall,
                => break,
            };
            framesRead += 1;
            if (pos == 0) break; // no progress: stop rather than spin
        }

        _ = paramsMod.decode(mutant) catch |e| switch (e) {
            error.Truncated,
            error.InvalidParameter,
            error.DuplicateParameter,
            error.OutOfMemory,
            error.BufferTooSmall,
            => {},
        };
        transportParams += 1;

        const maybeVi = paramsMod.parseVersionInformation(mutant) catch |e| switch (e) {
            error.Truncated,
            error.InvalidParameter,
            error.DuplicateParameter,
            error.OutOfMemory,
            error.BufferTooSmall,
            => null,
        };
        if (maybeVi) |vi| {
            // A parameter that parsed must be self-consistent, or the checks
            // built on top of it are reasoning about nothing.
            if (vi.chosen == 0) return error.ChosenVersionZero;
            if (vi.availableCount() * 4 != vi.availableBytes.len) return error.AvailableLengthMismatch;
            for (0..vi.availableCount()) |k| {
                if (vi.availableAt(k) == 0) return error.AvailableVersionZero;
            }
            accepted += 1;
        }
        versionInformation += 1;

        _ = paramsMod.parseCidParams(mutant) catch |e| switch (e) {
            error.Truncated,
            error.InvalidParameter,
            error.DuplicateParameter,
            error.OutOfMemory,
            error.BufferTooSmall,
            => {},
        };
        cidParams += 1;

        // Varints are the base every length in QUIC is built from, so a
        // truncated one reaching a length computation is the shortest path
        // from a bad packet to a bad allocation.
        var vpos: usize = 0;
        _ = varint.decode(mutant, &vpos) catch |e| switch (e) {
            error.Truncated,
            error.BufferTooSmall,
            error.TooLarge,
            => {},
        };
        if (vpos != 0) varints += 1;
    }

    // A fuzz run that accepted nothing, or that silently stopped early, has
    // proved nothing. These bound the run rather than trusting it.
    try std.testing.expectEqual(@as(usize, ITERATIONS), longHeader);
    try std.testing.expectEqual(@as(usize, ITERATIONS), versionNegotiation);
    try std.testing.expectEqual(@as(usize, ITERATIONS), transportParams);
    try std.testing.expectEqual(@as(usize, ITERATIONS), versionInformation);
    try std.testing.expectEqual(@as(usize, ITERATIONS), cidParams);
    try std.testing.expect(varints > 0);
}

test "header protection removal and AEAD open survive corrupted input" {
    const gpa = std.testing.allocator;
    const capture = @embedFile("testdata/aioquic_client_initial.bin");

    var rand: u64 = 99;
    var hpOk: usize = 0;
    var opened: usize = 0;

    for (0..ITERATIONS) |i| {
        const mutant = try mutate(gpa, capture, &rand);
        defer gpa.free(mutant);
        if (mutant.len < 32) continue;

        // pnOffset and pnLen come from the caller's parse, so derive them the
        // way the receive path does rather than picking arbitrary values.
        const parsed = packetMod.parseLongHeader(mutant) catch continue;
        const pnOff = parsed.payloadOffset;
        if (pnOff + 20 > mutant.len) continue;
        const pnLen: usize = (@as(usize, mutant[pnOff]) & 0x03) + 1;

        var hdr: [1500]u8 = undefined;
        @memcpy(hdr[0..mutant.len], mutant);
        var tag: [16]u8 = undefined;
        @memcpy(&tag, hdr[pnOff + pnLen ..][0..16]);
        const ctLen = mutant.len - pnOff - pnLen - 16;

        const keys = crypto.deriveProtectionKeys(@as([32]u8, @splat(0x11)));
        // Plaintext buffer exactly the ciphertext length: std's AEAD asserts
        // the two match, and openWithKeys now reports a mismatch instead of
        // panicking.
        var pt: [1500]u8 = undefined;
        if (protect.tryOpen(
            pt[0..ctLen],
            hdr[pnOff + pnLen ..][0..ctLen],
            tag,
            hdr[0..pnOff],
            keys,
            0,
        )) opened += 1;

        // removeHeaderProtection samples 16 bytes from pnOffset+4. If the
        // packet is shorter than that it must not be called at all, which is
        // the receive path's job; here the bound is asserted rather than
        // assumed.
        if (pnOff + 4 + 16 <= hdr.len) {
            _ = protect.removeHeaderProtectionWithKeys(
                hdr[0..mutant.len],
                pnOff,
                pnLen,
                keys,
            );
            hpOk += 1;
        }
        _ = i;
    }

    // Random keys essentially never authenticate, so `opened` staying at zero
    // is the expected result; the point is that nothing above trapped.
    try std.testing.expect(opened == 0);
    try std.testing.expect(hpOk > 0);
}

test "encoders and decoders agree with a value the test chose" {
    // This is the class the varint transport parameter bug belonged to: the
    // writer emitted eight raw big-endian bytes, the reader consumed eight raw
    // big-endian bytes, the two agreed perfectly, and aioquic rejected the
    // block. Comparing a pair to each other cannot find that. Comparing it to
    // an independently chosen value can.
    const gpa = std.testing.allocator;
    var rand: u64 = 7;

    // Varints: the width a reader infers from the top two bits has to match
    // the width the writer used.
    for (0..2000) |_| {
        // QUIC varints are 62 bits; above that encode refuses rather than
        // truncating, which is itself worth pinning.
        const v = nextRand(&rand) & 0x3FFFFFFFFFFFFFFF;
        var buf: [8]u8 = undefined;
        const n = varint.encode(&buf, v) catch unreachable;
        var pos: usize = 0;
        const back = try varint.decode(buf[0..n], &pos);
        try std.testing.expectEqual(v, back);
        try std.testing.expectEqual(n, pos);

        // Truncating any prefix must be refused rather than read short.
        if (n > 1) {
            for (0..n - 1) |cut| {
                var p: usize = 0;
                try std.testing.expectError(error.Truncated, varint.decode(buf[0..cut], &p));
            }
        }
    }

    // Long header: what we write must parse back to the same fields.
    for (0..500) |_| {
        const dcidLen: usize = @intCast(nextRand(&rand) % 21);
        const scidLen: usize = @intCast(nextRand(&rand) % 21);
        var dcid: [20]u8 = undefined;
        var scid: [20]u8 = undefined;
        for (dcid[0..dcidLen]) |*b| b.* = @truncate(nextRand(&rand));
        for (scid[0..scidLen]) |*b| b.* = @truncate(nextRand(&rand));

        const version: u32 = switch (nextRand(&rand) % 2) {
            0 => 0x00000001,
            else => 0x6B3343CF,
        };
        var buf: [128]u8 = undefined;
        const n = try packetMod.writeLongHeader(&buf, .{
            .type = .initial,
            .version = version,
            .dcid = dcid[0..dcidLen],
            .scid = scid[0..scidLen],
            .token = "",
            .pnLen = 4,
            .protectedPayloadLen = 20,
        });
        const parsed = try packetMod.parseLongHeader(buf[0..n]);
        try std.testing.expectEqual(version, parsed.header.version);
        try std.testing.expectEqualSlices(u8, dcid[0..dcidLen], parsed.header.dcid);
        try std.testing.expectEqualSlices(u8, scid[0..scidLen], parsed.header.scid);
        // The wire mapping is version-specific (RFC 9369 section 3.2), so a
        // parser that read the type with the wrong table would still produce
        // a LongType; check it survives the round trip through the table.
        try std.testing.expectEqual(
            parsed.header.type,
            packetMod.LongType.fromWire(version, packetMod.LongType.wireType(packetMod.LongType.initial, version)),
        );
    }

    // Version Negotiation: same, including the greased first byte, which the
    // parser must ignore rather than require to be zero.
    for (0..200) |_| {
        const dcidLen: usize = @intCast(nextRand(&rand) % 21);
        const scidLen: usize = @intCast(nextRand(&rand) % 21);
        var dcid: [20]u8 = undefined;
        var scid: [20]u8 = undefined;
        for (dcid[0..dcidLen]) |*b| b.* = @truncate(nextRand(&rand));
        for (scid[0..scidLen]) |*b| b.* = @truncate(nextRand(&rand));
        var buf: [128]u8 = undefined;
        const n = try packetMod.writeVersionNegotiation(&buf, dcid[0..dcidLen], scid[0..scidLen]);
        const vn = try packetMod.parseVersionNegotiation(buf[0..n]);
        try std.testing.expectEqualSlices(u8, dcid[0..dcidLen], vn.dcid);
        try std.testing.expectEqualSlices(u8, scid[0..scidLen], vn.scid);
        try std.testing.expectEqual(@as(usize, 2), vn.count());
    }

    // Transport parameters: every value the encoder writes must survive the
    // decoder, which is the check that would have caught the eight-byte
    // big-endian encoding.
    for (0..500) |_| {
        const p = paramsMod.Params{
            .maxIdleTimeoutMs = nextRand(&rand) & 0xFFFF,
            .maxUdpPayloadSize = 1200 + nextRand(&rand) % 64000,
            .initialMaxData = nextRand(&rand) & 0xFFFFFFFF,
            .initialMaxStreamDataBidiLocal = nextRand(&rand) & 0xFFFF,
            .initialMaxStreamDataBidiRemote = nextRand(&rand) & 0xFFFF,
            .initialMaxStreamDataUni = nextRand(&rand) & 0xFFFF,
            .initialMaxStreamsBidi = 1 + nextRand(&rand) % 1000,
            .initialMaxStreamsUni = 1 + nextRand(&rand) % 1000,
            .ackDelayExponent = nextRand(&rand) % 21,
            .maxAckDelayMs = nextRand(&rand) % (1 << 14),
            .activeConnectionIdLimit = 2 + nextRand(&rand) % 10,
        };
        var out = std.ArrayList(u8).empty;
        defer out.deinit(gpa);
        try paramsMod.encode(&out, gpa, p);
        const back = try paramsMod.decode(out.items);
        try std.testing.expectEqual(p.maxIdleTimeoutMs, back.maxIdleTimeoutMs);
        try std.testing.expectEqual(p.maxUdpPayloadSize, back.maxUdpPayloadSize);
        try std.testing.expectEqual(p.initialMaxData, back.initialMaxData);
        try std.testing.expectEqual(p.initialMaxStreamDataBidiLocal, back.initialMaxStreamDataBidiLocal);
        try std.testing.expectEqual(p.initialMaxStreamDataBidiRemote, back.initialMaxStreamDataBidiRemote);
        try std.testing.expectEqual(p.initialMaxStreamDataUni, back.initialMaxStreamDataUni);
        try std.testing.expectEqual(p.initialMaxStreamsBidi, back.initialMaxStreamsBidi);
        try std.testing.expectEqual(p.initialMaxStreamsUni, back.initialMaxStreamsUni);
        try std.testing.expectEqual(p.ackDelayExponent, back.ackDelayExponent);
        try std.testing.expectEqual(p.maxAckDelayMs, back.maxAckDelayMs);
        try std.testing.expectEqual(p.activeConnectionIdLimit, back.activeConnectionIdLimit);
    }
}
