//! QUIC connection state machine (RFC 9000 sections 7-10).
//!
//! Assembles the layer modules into a working endpoint:
//!   * three packet-number spaces (Initial / Handshake / 1-RTT) each with
//!     own keys, next-PN, largest-acked, and ACK tracker
//!   * receive path: parse -> header-unprotect -> PN reconstruct ->
//!     AEAD open -> frame dispatch
//!   * send path: coalesce frames -> seal -> header-protect -> datagram
//!   * anti-amplification (3x received bytes) until address validation
//!   * idle timeout, closing/draining terminal states
//!   * CRYPTO stream reassembly handed to a pluggable TLS driver
//!
//! The TlsDriver interface lets the transport be fully exercised without
//! the TLS 1.3 engine; the loopback tests below wire the TLS engine
//! (protocols/tls/engine.zig) through CRYPTO frames, with QUIC packet
//! keys derived via protocols/tls/quicTls.zig (RFC 9001).

const std = @import("std");
const Allocator = std.mem.Allocator;

const varint = @import("varint.zig");
const packetMod = @import("packet.zig");
const protect = @import("protect.zig");
const crypto = @import("crypto.zig");
const frames = @import("frames.zig");
const acktrMod = @import("acktr.zig");
const lossMod = @import("loss.zig");
const ccMod = @import("cc.zig");
const paramsMod = @import("params.zig");
const qstream = @import("stream.zig");
const tlsEngine = @import("../tls/engine.zig");
const qtls = @import("../tls/quicTls.zig");
const ths = @import("../tls/handshake.zig");
const h3conn = @import("../http3/connection.zig");
const h3frame = @import("../http3/frame.zig");
const h3qpack = @import("../http3/qpack.zig");

pub const Error = error{
    ProtocolViolation,
    AuthenticationFailed,
    FlowControlViolation,
    /// Peer transport parameters were missing, malformed, or
    /// inconsistent (RFC 9000 Section 7.4 / RFC 9001 Section 7.4).
    TransportParameterError,
    /// A server sent Version Negotiation listing no version we speak
    /// (RFC 9368 Section 2.1). The attempt is abandoned; retrying the
    /// version we already offered would only loop.
    VersionNegotiationFailed,
    /// The peer's Version Information failed the downgrade check
    /// (RFC 9368 Section 4). Signalled to the peer as
    /// VERSION_NEGOTIATION_ERROR, transport error code 0x11.
    VersionNegotiationError,
    /// Send window exhausted (connection or stream). Retry after the
    /// peer raises MAX_DATA / MAX_STREAM_DATA.
    SendBlocked,
    OutOfMemory,
    AmplificationBlocked,
    ConnectionClosed,
    Draining,
    TlsDriverFailed,
    BufferTooSmall,
};

pub const Role = enum { client, server };

/// VERSION_NEGOTIATION_ERROR (RFC 9368 section 10.2). Registered at 0x11 --
/// the same number as the version_information transport parameter, which
/// lives in a different registry.
pub const VERSION_NEGOTIATION_ERROR: u64 = 0x11;

/// True when we speak more than one version, which is what makes Version
/// Information meaningful. RFC 9369 section 4 requires any endpoint
/// supporting version 2 to send, process and validate it.
pub fn supportsVersionNegotiation() bool {
    return packetMod.preferredVersions.len > 1;
}

pub const SpaceKind = enum(u2) { initial = 0, handshake = 1, application = 2 };

pub const CryptoChunk = struct { offset: u64, data: []const u8 };
const CryptoSegment = struct { offset: u64, data: []u8 };

/// Keys + bookkeeping for one packet-number space.
pub const PnSpace = struct {
    kind: SpaceKind,
    nextPn: u64 = 0,
    largestAcked: ?u64 = null,
    acktr: acktrMod.AckTracker,
    /// Protection keys once installed (null until TLS provides them).
    keysRx: ?crypto.ProtectionKeys = null,
    keysTx: ?crypto.ProtectionKeys = null,
    /// Receive keys for the previous key phase, kept so that a packet
    /// reordered behind the update still decrypts (RFC 9001 section 6.1).
    ///
    /// The old code kept the previous keys only in locals for the length of
    /// one trial, so a packet from the previous phase that arrived *after*
    /// the advance had completed could not be decrypted at all. RFC 9001
    /// calls discarding early "interpreted as packet loss by the peer", and
    /// section 6.1 asks for retention beyond the first success.
    keysRxPrev: ?crypto.ProtectionKeys = null,
    /// The key phase bit those retained keys belong to. The bit is the same
    /// for two consecutive phases, so on its own it cannot say which set of
    /// keys to try (RFC 9001 section 6.2).
    rxPrevPhase: bool = false,
    /// Highest packet number decrypted with the retained keys, used to
    /// expire them once the reordering window has passed.
    highestRxPnPrev: i64 = -1,
    /// Key phase currently written for 1-RTT (RFC 9001 6). It used to be
    /// hardcoded to false on every packet, so the phase never moved and the
    /// 1-RTT keys never rotated.
    keyPhase: bool = false,
    /// Application secrets, retained because a key update derives the next
    /// phase from the current secret and protection keys cannot be inverted
    /// back into one.
    txSecret: ?[32]u8 = null,
    rxSecret: ?[32]u8 = null,
    /// Packets encrypted under the current keys, counted to trigger update.
    packetsInPhase: u64 = 0,
    /// Phase bit we put on outgoing 1-RTT packets, and the one we expect on
    /// incoming ones. Kept separate because each side updates independently.
    txKeyPhase: bool = false,
    rxKeyPhase: bool = false,
    /// Highest received PN for duplicate suppression.
    highestRxPn: i64 = -1,
    gpa: Allocator,
    /// ACK-eliciting packets sent and not yet acknowledged, with their
    /// plaintext payloads retained for probe retransmission.
    sent: std.ArrayList(lossMod.SentPacket) = .empty,
    sentData: std.ArrayList([]u8) = .empty,
    inFlightBytes: usize = 0,
    inFlightAckEliciting: u64 = 0,
    lastAckElicitingTsMs: ?u64 = null,
    /// Largest peer-acknowledged PN in this space (loss threshold).
    ackedMax: ?u64 = null,
    /// Earliest time a time-threshold loss check must run (null = none).
    lossTimeMs: ?u64 = null,
    // Outgoing ACK state (acknowledgment frequency).
    ackQueued: bool = false,
    ackElicitingCount: u64 = 0,
    ackDeadlineMs: ?u64 = null,
    largestRecvTsMs: u64 = 0,

    pub fn init(allocator: Allocator, kind: SpaceKind) PnSpace {
        return .{ .kind = kind, .acktr = acktrMod.AckTracker.init(allocator), .gpa = allocator };
    }

    pub fn deinit(self: *PnSpace) void {
        self.acktr.deinit();
        for (self.sentData.items) |p| self.gpa.free(p);
        self.sentData.deinit(self.gpa);
        self.sent.deinit(self.gpa);
    }
};

/// TLS driver seam: consumes ordered CRYPTO data, produces handshake
/// bytes to transmit and installs keys when levels complete. `nowMs`
/// threads the connection clock through so handshake sends carry real
/// timestamps for loss recovery (never wall-clock-skewed literals).
pub const TlsDriver = struct {
    ctx: ?*anyopaque = null,
    /// Feed handshake data received from the peer.
    onData: ?*const fn (ctx: ?*anyopaque, conn: *Connection, data: []const u8, nowMs: u64) Error!void = null,
    /// Called after connection setup to kick off the client flight.
    start: ?*const fn (ctx: ?*anyopaque, conn: *Connection, nowMs: u64) Error!void = null,
};

pub const Callbacks = struct {
    ctx: ?*anyopaque = null,
    /// Borrowed slices (`data`, `reason`) alias the packet plaintext
    /// buffer and are valid only for the duration of the callback:
    /// copy anything retained past return.
    onStreamData: ?*const fn (ctx: ?*anyopaque, sid: u64, data: []const u8, fin: bool) void = null,
    onNewStream: ?*const fn (ctx: ?*anyopaque, sid: u64) void = null,
    onClose: ?*const fn (ctx: ?*anyopaque, errCode: u64, reason: []const u8) void = null,
    onHandshakeDone: ?*const fn (ctx: ?*anyopaque) void = null,
    /// Peer reset a stream. Connection-level `onClose` is reserved for
    /// CONNECTION_CLOSE; stream resets route here.
    onStreamReset: ?*const fn (ctx: ?*anyopaque, sid: u64, code: u64) void = null,
    /// Peer asked us to stop sending on a stream. The stack already
    /// queued the matching RESET_STREAM reply.
    onStopSending: ?*const fn (ctx: ?*anyopaque, sid: u64, code: u64) void = null,
};

pub const Config = struct {
    maxIdleTimeoutMs: u64 = 30_000,
    initialMaxData: u64 = 1 << 20,
    maxUdpPayload: usize = 1472,
    isServer: bool = false,
};

pub const State = enum {
    initial,
    handshake,
    established,
    closing,
    draining,
    closed,
};

pub const MAX_DATAGRAM = 1500;
pub const MAX_PEER_CONNECTION_IDS = 16;
const MAX_CRYPTO_SEGMENTS = 1024;

/// Floor on how often a PMTU probe may be sent. RFC 9000 ties probing to
/// the PTO; a fixed interval keeps this state machine trivial.
const PROBE_INTERVAL_MS = 300;

pub const CidEntry = struct {
    sequence: u64,
    cid: [20]u8 = undefined,
    cidLen: u8 = 0,
    statelessResetToken: [16]u8 = undefined,
    retired: bool = false,
};

/// A control frame waiting for the next outgoing packet. Close reasons
/// are owned (duped at queue time, freed on drain).
pub const QueuedControl = struct {
    frame: frames.Frame,
    ownedReason: ?[]u8 = null,
};

/// Rotates transmit keys to the next key phase (RFC 9001 6).
///
/// The secret advances with the "quic ku" label, protection keys and IVs
/// are re-derived from it, and the phase bit flips. Receive keeps its own
/// phase: each side updates independently, which is why the peer is what
/// tells us to move.
/// Packets we may protect under one set of keys before rotating.
///
/// RFC 9001 section 6 ties the update to the AEAD confidentiality limit,
/// which is what makes it mandatory rather than discretionary: past that
/// many packets the AEAD leaks key-dependent information. The figure is a
/// property of the cipher, not of QUIC, so a single constant would either
/// rotate too eagerly or -- for the weakest cipher -- not often enough.
/// AES-128-GCM is the tight one at 2^21; the 256-bit and ChaCha ciphers get
/// 2^23.
/// How far the current key phase may run past the retained previous phase
/// before those keys are dropped (RFC 9001 section 6.1).
///
/// A reordered packet only has to beat its own reordering, and the update
/// that created the second phase is itself a packet the network may have
/// delayed. A thousand packets is far beyond any plausible reordering while
/// still bounding the key material held.
const KEY_PHASE_REORDER_WINDOW: i64 = 1024;

pub const Connection = struct {
    allocator: Allocator,
    /// Kept for path validation: probing needs fresh unpredictable data
    /// per PATH_CHALLENGE (RFC 9000 section 8.2.1).
    io: std.Io,
    role: Role,
    /// QUIC version of the packet that established this connection.
    /// Determines which initial salt applies (RFC 9001 5.2, RFC 9369).
    /// Defaults to v1 for callers that construct a Connection directly.
    version: u32 = 0x00000001,
    cfg: Config,
    cbs: Callbacks = .{},
    tls: TlsDriver = .{},

    state: State = .initial,

    // Flow control.
    maxData: u64 = 1 << 20,
    dataSent: u64 = 0,
    dataReceived: u64 = 0,
    maxDataRemote: u64 = 1 << 20,
    /// Fallback per-stream send windows (peer's MAX_STREAM_DATA
    /// entries, once known, take precedence per stream). Seeded from
    /// transport parameters when exchanged, else compiled defaults.
    sendWindowBidi: u64 = 65536,
    sendWindowUni: u64 = 65536,

    // Connection IDs (RFC 9000 allows CIDs up to 20 bytes).
    dcid: [20]u8 = undefined, // our source cid / peer's destination
    dcidLen: u8 = 8,
    scid: [20]u8 = undefined, // what we advertise
    scidLen: u8 = 8,
    /// The DCID this endpoint first used (client: chosen at init).
    /// Validates the server's originalDestinationConnectionId.
    origDcid: [20]u8 = undefined,
    origDcidLen: u8 = 0,

    // Peer CID table (NEW_CONNECTION_ID entries).
    peerCids: std.ArrayList(CidEntry) = .empty,

    // Connection IDs we have issued, including the one in use. The peer
    // needs a spare set to migrate with: RFC 9000 section 9.1 is
    // explicit that a migrated path must not reuse the same CID, or the
    // change of address becomes trivially linkable to the old one.
    localCids: std.ArrayList(CidEntry) = .empty,
    nextCidSeq: u64 = 1,
    cidsIssued: bool = false,
    retirePriorTo: u64 = 0,

    // Stream-level flow control and reorder buffers.
    maxStreamData: std.AutoHashMapUnmanaged(u64, u64) = undefined,
    recvStreamEnd: std.AutoHashMapUnmanaged(u64, u64) = undefined,
    streams: std.AutoHashMapUnmanaged(u64, *qstream.Stream) = undefined,
    maxStreamsBidiRemote: u64 = 0,
    maxStreamsUniRemote: u64 = 0,

    // Loss detection.
    recovery: lossMod.Recovery = .{},
    /// Congestion window gating application-space sends (RFC 9002
    /// NewReno). Handshake and control traffic always flows.
    cc: ccMod.NewReno = ccMod.NewReno.init(1200),
    /// ACK-eliciting bytes in flight across all spaces.
    bytesInFlight: usize = 0,
    /// Scratch for ACK range generation (reused per packet, no churn).
    ackScratch: std.ArrayList(acktrMod.Block) = .empty,
    /// Scratch for newly-acked / declared-lost packets.
    scratchSent: std.ArrayList(lossMod.SentPacket) = .empty,
    /// Set while dispatching the current datagram when any received
    /// frame is ack-eliciting.
    rxAckEliciting: bool = false,

    /// Control frames queued by the stack or the application, drained
    /// into the next outgoing packet so resets and window updates never
    /// starve behind bulk data.
    queuedControl: std.ArrayList(QueuedControl) = .empty,
    /// Highest stream send offset per stream (new-byte accounting for
    /// connection flow control; resends do not consume window twice).
    sendStreamEnd: std.AutoHashMapUnmanaged(u64, u64) = undefined,
    /// Limits we advertise (bumped on STREAMS_BLOCKED).
    maxStreamsBidiLocal: u64 = 128,
    maxStreamsUniLocal: u64 = 128,

    // Packet-number spaces.
    spaces: [3]PnSpace = undefined,

    // 0-RTT early data state
    zeroRttKeysTx: ?crypto.ProtectionKeys = null,
    zeroRttKeysRx: ?crypto.ProtectionKeys = null,
    earlyDataAccepted: bool = false,
    earlyDataRejected: bool = false,
    maxEarlyData: u64 = 0,
    earlyDataBytesReceived: u64 = 0,

    // Transport parameters (peer's).
    peerParams: ?paramsMod.Params = null,
    /// Version we first sent an Initial with (RFC 9368 section 1.2). A
    /// Version Negotiation packet listing this version must be ignored: it
    /// is the downgrade signal, and acting on it would let an off-path
    /// attacker steer us to a version of their choosing.
    originalVersion: u32 = 0x00000001,
    /// Set once we have acted on a Version Negotiation packet. RFC 9368
    /// section 4 forbids acting on a second one, and it also means the
    /// server must authenticate the negotiated version during the
    /// handshake, which is checked in the transport parameters.
    versionNegotiated: bool = false,

    // Path MTU discovery (RFC 9000 section 14). `pathMtu` is the largest
    // UDP payload we believe the current path carries; probes raise it.
    // It never drops below what we advertise in our own
    // max_udp_payload_size, because agreeing on that value is the point
    // of the parameter and the path already carries it both ways.
    pathMtu: usize = 1472,
    probeData: [8]u8 = @splat(0),
    probeTarget: usize = 0,
    probeOutstanding: bool = false,
    probeSentMs: u64 = 0,

    // CRYPTO reassembly per space (offset -> contiguous).
    cryptoBuf: [3]std.ArrayList(u8) = undefined,
    cryptoRecvOff: [3]u64 = .{ 0, 0, 0 },
    cryptoSendOff: [3]u64 = .{ 0, 0, 0 },
    cryptoOut: [3]std.ArrayList(u8) = undefined,
    cryptoPending: [3]std.ArrayList(CryptoSegment) = undefined,

    // Anti-amplification (server side).
    bytesReceived: u64 = 0,
    bytesSent: u64 = 0,
    addressValidated: bool = false,

    // Timers (ms domain, caller-driven clock).
    lastActivityMs: u64 = 0,

    /// Bytes of the last datagram consumed (coalesced-packet support).
    rxConsumed: usize = 0,

    /// Serialized output accumulated by send operations.
    outbuf: std.ArrayList(u8) = .empty,

    /// `io` supplies the entropy for the connection IDs. There is
    /// deliberately no seed parameter: one invites callers to pass a
    /// clock value, and a predictable CID lets an off-path attacker
    /// correlate or hijack a flow (RFC 9000 Section 8.2).
    pub fn init(allocator: Allocator, io: std.Io, role: Role, cfg: Config) !*Connection {
        const self = try allocator.create(Connection);
        self.* = .{
            .allocator = allocator,
            .io = io,
            .role = role,
            .cfg = cfg,
        };
        for (0..3) |i| {
            self.spaces[i] = PnSpace.init(allocator, @enumFromInt(i));
        }
        for (&self.cryptoBuf) |*b| b.* = .empty;
        for (&self.cryptoOut) |*b| b.* = .empty;
        for (&self.cryptoPending) |*b| b.* = .empty;
        self.outbuf = .empty;
        self.peerCids = .empty;
        self.localCids = .empty;
        self.localCids.append(self.allocator, .{
            .sequence = 0,
            .cidLen = @intCast(self.scidLen),
            .cid = self.scid,
        }) catch return error.OutOfMemory;
        self.maxStreamData = .empty;
        self.recvStreamEnd = .empty;
        self.sendStreamEnd = .empty;
        self.streams = .empty;

        // Local CIDs from OS entropy (8-byte default for the initial
        // handshake). Unpredictable, so an off-path observer cannot use
        // them to track or inject into a flow.
        self.scidLen = 8;
        try io.randomSecure(self.scid[0..self.scidLen]);
        if (role == .client) {
            self.dcidLen = 8;
            try io.randomSecure(self.dcid[0..self.dcidLen]); // chosen DCID for Initial
            @memcpy(self.origDcid[0..self.dcidLen], self.dcid[0..self.dcidLen]);
            self.origDcidLen = self.dcidLen;
        }
        return self;
    }

    pub fn deinit(self: *Connection) void {
        for (&self.spaces) |*s| s.deinit();
        for (&self.cryptoBuf) |*b| b.deinit(self.allocator);
        for (&self.cryptoOut) |*b| b.deinit(self.allocator);
        for (&self.cryptoPending) |*b| {
            for (b.items) |segment| self.allocator.free(segment.data);
            b.deinit(self.allocator);
        }
        self.outbuf.deinit(self.allocator);
        self.peerCids.deinit(self.allocator);
        self.localCids.deinit(self.allocator);
        self.maxStreamData.deinit(self.allocator);
        self.recvStreamEnd.deinit(self.allocator);
        self.sendStreamEnd.deinit(self.allocator);
        for (self.queuedControl.items) |*q| {
            if (q.ownedReason) |r| self.allocator.free(r);
        }
        self.queuedControl.deinit(self.allocator);
        var it = self.streams.valueIterator();
        while (it.next()) |sp| {
            sp.*.deinit();
            self.allocator.destroy(sp.*);
        }
        self.streams.deinit(self.allocator);
        self.ackScratch.deinit(self.allocator);
        self.scratchSent.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn spaceFor(self: *Connection, lt: packetMod.LongType) *PnSpace {
        return switch (lt) {
            .initial => &self.spaces[0],
            .handshake => &self.spaces[1],
            else => &self.spaces[2],
        };
    }

    // Key installation (driven by TLS driver)

    /// Installs Initial keys derived from the original DCID.
    /// Derives Initial protection keys from the connection's version.
    ///
    /// The salt is version-specific: v2 (RFC 9369) uses a different one from
    /// v1, so this used to derive v1 keys unconditionally, which made
    /// `initialSaltV2` unreachable and would fail AEAD validation on the very
    /// first packet of any peer that negotiated v2.
    ///
    /// Note this was found while chasing a different failure, not this one:
    /// the peer that exposed it offered [v1, v2] but actually sent v1, so its
    /// Initial keys were derived correctly either way. The bug is real and
    /// the plumbing was needed to prove it was not the culprit.
    pub fn installInitialKeys(self: *Connection) Error!void {
        return self.installInitialKeysFrom(self.dcid[0..self.dcidLen]);
    }

    /// Derives Initial keys from an explicit Destination Connection ID
    /// (RFC 9001 section 5.2). The server needs this because the ID the
    /// client chose for us and the ID we address the client by are
    /// different, and only the former feeds the key derivation.
    fn installInitialKeysFrom(self: *Connection, clientDcid: []const u8) Error!void {
        const secrets = crypto.initialSecrets(clientDcid, self.version) catch return Error.TlsDriverFailed;
        const sp = &self.spaces[0];
        // The version selects the labels, not just the salt (RFC 9369
        // section 3.3.2). Passing the version only as far as the salt left
        // version 2 deriving a correct secret and keys nothing else could
        // read.
        sp.keysTx = crypto.initialProtectionForVersion(secrets, if (self.role == .client) .client else .server, self.version);
        sp.keysRx = crypto.initialProtectionForVersion(secrets, if (self.role == .client) .server else .client, self.version);
    }

    /// Installs Handshake or 1-RTT keys provided by the TLS layer.
    pub fn installKeys(
        self: *Connection,
        kind: SpaceKind,
        txSecret: [32]u8,
        rxSecret: [32]u8,
    ) !void {
        const sp = &self.spaces[@intFromEnum(kind)];
        // The version selects the HKDF labels (RFC 9369 section 3.3.2).
        // `deriveProtectionKeys` defaults to version 1, so on a version 2
        // connection this produced keys no peer can read.
        sp.keysTx = crypto.deriveProtectionKeysForVersion(txSecret, self.version);
        sp.keysRx = crypto.deriveProtectionKeysForVersion(rxSecret, self.version);
        sp.txSecret = txSecret;
        sp.rxSecret = rxSecret;
        sp.txKeyPhase = false;
        sp.rxKeyPhase = false;
        sp.packetsInPhase = 0;
        // New keys from the handshake start a fresh phase, so nothing is
        // retained from whatever came before.
        sp.keysRxPrev = null;
        sp.rxPrevPhase = false;
        sp.highestRxPnPrev = -1;
    }

    fn confidentialityLimit(cipher: crypto.Cipher) u64 {
        return switch (cipher) {
            .aes128Gcm => 1 << 21,
            .aes256Gcm, .chacha20Poly1305 => 1 << 23,
        };
    }

    pub fn initiateKeyUpdate(self: *Connection) !void {
        const sp = &self.spaces[@intFromEnum(SpaceKind.application)];
        const cur = sp.txSecret orelse return Error.TlsDriverFailed;
        const next = crypto.nextApplicationSecret(cur);
        sp.keysTx = crypto.deriveNextPhaseKeys(next, sp.keysTx.?);
        sp.txSecret = next;
        sp.txKeyPhase = !sp.txKeyPhase;
        sp.packetsInPhase = 0;
    }

    /// Moves receive keys to the next phase after the peer flipped the bit.
    ///
    /// Whether the derived keys actually open the packet is decided by the
    /// caller's decryption attempt, not here: that is how "peer updated" is
    /// told apart from "packet is corrupt".
    pub fn advanceRxKeyPhase(self: *Connection) bool {
        const sp = &self.spaces[@intFromEnum(SpaceKind.application)];
        const cur = sp.rxSecret orelse return false;
        const next = crypto.nextApplicationSecret(cur);
        // RFC 9001 section 6.1: the endpoint MUST retain old keys until it has
        // unprotected a packet sent with the new ones, and SHOULD keep them
        // for some time after that. They are held here rather than in the
        // caller's frame so that retention outlives a single decryption
        // attempt.
        sp.keysRxPrev = sp.keysRx;
        sp.rxPrevPhase = sp.rxKeyPhase;
        sp.highestRxPnPrev = sp.highestRxPn;
        sp.keysRx = crypto.deriveNextPhaseKeys(next, sp.keysRx.?);
        sp.rxSecret = next;
        // Only the receive phase moves. The peer updating says nothing about
        // when we update: each side rotates on its own confidentiality limit,
        // and folding both into one field made a peer-initiated update flip
        // the bit we put on outgoing packets, which the peer then drops.
        sp.rxKeyPhase = !sp.rxKeyPhase;
        return true;
    }

    /// Forgets the retained previous-phase keys once the reordering window
    /// they were kept for has passed (RFC 9001 section 6.1).
    ///
    /// Retention is bounded by packet number rather than kept forever: a peer
    /// on the same secret can keep sending, and there is no reason to hold a
    /// second key set for the life of the connection. The window is wide
    /// because it has to cover loss on a path where the update was the
    /// trigger for the delay.
    fn expirePreviousRxPhase(self: *Connection) void {
        const sp = &self.spaces[@intFromEnum(SpaceKind.application)];
        if (sp.keysRxPrev == null) return;
        if (sp.highestRxPn < 0) return;
        if (sp.highestRxPnPrev < 0) {
            // Nothing decrypted under the retained keys yet, so there is
            // nothing they could still be needed for.
            sp.keysRxPrev = null;
            return;
        }
        if (sp.highestRxPn > sp.highestRxPnPrev + KEY_PHASE_REORDER_WINDOW) {
            sp.keysRxPrev = null;
        }
    }

    pub fn installZeroRttKeys(self: *Connection, secret: [32]u8, isTx: bool) void {
        const keys = crypto.deriveProtectionKeysForVersion(secret, self.version);
        if (isTx) {
            self.zeroRttKeysTx = keys;
        } else {
            self.zeroRttKeysRx = keys;
        }
    }

    pub fn discardZeroRtt(self: *Connection) void {
        self.zeroRttKeysTx = null;
        self.zeroRttKeysRx = null;
        self.earlyDataRejected = true;
        self.earlyDataAccepted = false;
    }

    /// Queues TLS handshake bytes for later packetization as CRYPTO frames.
    pub fn queueCrypto(self: *Connection, kind: SpaceKind, data: []const u8) Error!u64 {
        if (data.len > MAX_DATAGRAM) return Error.BufferTooSmall;
        const idx = @intFromEnum(kind);
        const offset = self.cryptoSendOff[idx];
        self.cryptoSendOff[idx] = std.math.add(u64, offset, data.len) catch return Error.BufferTooSmall;
        self.cryptoOut[idx].appendSlice(self.allocator, data) catch return Error.OutOfMemory;
        return offset;
    }

    /// Peeks queued CRYPTO bytes while retaining their absolute stream offset.
    /// Call `consumeCrypto` after the frame has been serialized.
    pub fn takeCrypto(self: *Connection, kind: SpaceKind, maxBytes: usize) ?CryptoChunk {
        const idx = @intFromEnum(kind);
        const queued = self.cryptoOut[idx].items;
        if (queued.len == 0) return null;
        const take = @min(maxBytes, queued.len);
        const result: CryptoChunk = .{ .offset = self.cryptoSendOff[idx] - queued.len, .data = queued[0..take] };
        return result;
    }

    /// Consumes bytes previously returned by `takeCrypto` after packetization.
    pub fn consumeCrypto(self: *Connection, kind: SpaceKind, count: usize) bool {
        const idx = @intFromEnum(kind);
        if (count > self.cryptoOut[idx].items.len) return false;
        self.cryptoOut[idx].replaceRange(self.allocator, 0, count, &.{}) catch return false;
        return true;
    }

    pub fn discardInitialKeys(self: *Connection) void {
        self.spaces[0].keysTx = null;
        self.spaces[0].keysRx = null;
    }

    // Send path

    /// Queues a control frame for the next outgoing packet. Close
    /// reasons are copied; the caller retains its slice.
    pub fn queueControlFrame(self: *Connection, f: frames.Frame) Error!void {
        var owned: ?[]u8 = null;
        if (f == .connectionClose) {
            owned = try self.allocator.dupe(u8, f.connectionClose.reason);
        }
        errdefer if (owned) |r| self.allocator.free(r);
        try self.queuedControl.append(self.allocator, .{ .frame = f, .ownedReason = owned });
    }

    /// Encodes all queued control frames into `payload`, freeing any
    /// owned close reasons. Queued frames ride ahead of bulk data.
    fn drainControlQueue(self: *Connection, payload: *std.ArrayList(u8)) Error!void {
        for (self.queuedControl.items) |*q| {
            if (q.frame == .connectionClose) {
                q.frame.connectionClose.reason = q.ownedReason orelse "";
            }
            frames.encode(payload, self.allocator, q.frame) catch |e| switch (e) {
                error.OutOfMemory => return Error.OutOfMemory,
                else => return Error.ProtocolViolation,
            };
            if (q.ownedReason) |r| self.allocator.free(r);
        }
        self.queuedControl.clearRetainingCapacity();
    }

    /// Sends queued control frames immediately (no-op when empty).
    pub fn flushControl(self: *Connection, kind: SpaceKind, nowMs: u64) Error!void {
        if (self.queuedControl.items.len == 0) return;
        var payload = std.ArrayList(u8).empty;
        defer payload.deinit(self.allocator);
        try self.drainControlQueue(&payload);
        try self.packetize(kind, &payload, nowMs);
    }

    /// Sends RESET_STREAM immediately (stream error). `finalSize` must
    /// equal the stream's send offset (RFC 9000 Section 19.4).
    pub fn sendResetStream(self: *Connection, sid: u64, code: u64, finalSize: u64, nowMs: u64) Error!void {
        try self.queueControlFrame(.{ .resetStream = .{ .streamId = sid, .errorCode = code, .finalSize = finalSize } });
        try self.flushControl(.application, nowMs);
    }

    /// Sends STOP_SENDING immediately.
    pub fn sendStopSending(self: *Connection, sid: u64, code: u64, nowMs: u64) Error!void {
        try self.queueControlFrame(.{ .stopSending = .{ .streamId = sid, .errorCode = code } });
        try self.flushControl(.application, nowMs);
    }

    /// Raises our receive window and sends MAX_DATA immediately.
    pub fn sendMaxData(self: *Connection, maximum: u64, nowMs: u64) Error!void {
        if (maximum > self.maxData) self.maxData = maximum;
        try self.queueControlFrame(.{ .maxData = .{ .maximum = self.maxData } });
        try self.flushControl(.application, nowMs);
    }

    /// Raises a stream receive window and sends MAX_STREAM_DATA.
    pub fn sendMaxStreamData(self: *Connection, sid: u64, maximum: u64, nowMs: u64) Error!void {
        if (self.streams.get(sid)) |st| {
            if (maximum > st.recvMaxOffset) st.recvMaxOffset = maximum;
        }
        try self.queueControlFrame(.{ .maxStreamData = .{ .streamId = sid, .maximum = maximum } });
        try self.flushControl(.application, nowMs);
    }

    /// Raises a stream-count limit and sends MAX_STREAMS.
    pub fn sendMaxStreams(self: *Connection, bidi: bool, maximum: u64, nowMs: u64) Error!void {
        if (bidi) {
            if (maximum > self.maxStreamsBidiLocal) self.maxStreamsBidiLocal = maximum;
        } else {
            if (maximum > self.maxStreamsUniLocal) self.maxStreamsUniLocal = maximum;
        }
        try self.queueControlFrame(.{ .maxStreams = .{ .maximum = maximum, .bidi = bidi } });
        try self.flushControl(.application, nowMs);
    }

    /// Sends CONNECTION_CLOSE immediately (`isApp` selects the
    /// application variant carrying H3/QPACK codes).
    pub fn sendConnectionClose(self: *Connection, code: u64, reason: []const u8, isApp: bool, nowMs: u64) Error!void {
        try self.queueControlFrame(.{ .connectionClose = .{
            .errorCode = code,
            .triggeringFrameType = 0,
            .reason = reason,
            .application = isApp,
        } });
        try self.flushControl(.application, nowMs);
    }

    /// Sends STREAM bytes with flow-control gating and window
    /// accounting. Resends of already-counted ranges do not consume
    /// window twice. Returns `error.SendBlocked` when the connection or
    /// stream window is exhausted; retry after MAX_DATA /
    /// MAX_STREAM_DATA arrives.
    pub fn sendStreamChecked(
        self: *Connection,
        sid: u64,
        offset: u64,
        data: []const u8,
        fin: bool,
        nowMs: u64,
    ) Error!void {
        const bidi = (sid & 0x02) == 0;
        const streamLim = self.maxStreamData.get(sid) orelse
            (if (bidi) self.sendWindowBidi else self.sendWindowUni);
        const end = std.math.add(u64, offset, data.len) catch return Error.BufferTooSmall;
        if (end > streamLim) return Error.SendBlocked;
        if (self.dataSent +| data.len > self.maxDataRemote) return Error.SendBlocked;
        // Congestion gate (application bulk data only; handshake and
        // control traffic always flows so recovery can never deadlock).
        // The +128 covers header/tag/queued-control slack.
        if (self.bytesInFlight + data.len + 128 > self.cc.bytesInFlightLimit()) return Error.SendBlocked;
        // A datagram may not exceed what the peer said it can receive or what
        // the path is known to carry (RFC 9000 section 14). A write larger
        // than that must be split by the caller; reporting SendBlocked puts
        // it on the same retry path the congestion gate already uses,
        // instead of emitting a datagram the peer is entitled to drop.
        const budget = self.maxSendDatagram();
        if (data.len > budget) return Error.SendBlocked;
        const oldEnd = self.sendStreamEnd.get(sid) orelse 0;
        if (end > oldEnd) {
            self.dataSent +|= end - oldEnd;
            try self.sendStreamEnd.put(self.allocator, sid, end);
        }
        var payload = std.ArrayList(u8).empty;
        defer payload.deinit(self.allocator);
        try self.drainControlQueue(&payload);
        frames.encode(&payload, self.allocator, .{ .stream = .{
            .id = sid,
            .offset = offset,
            .data = data,
            .fin = fin,
        } }) catch |e| switch (e) {
            error.OutOfMemory => return Error.OutOfMemory,
            else => return Error.ProtocolViolation,
        };
        try self.packetize(.application, &payload, nowMs);
    }

    /// Queues one protected packet into outbuf.
    pub fn sendFrames(
        self: *Connection,
        kind: SpaceKind,
        builder: anytype,
        nowMs: u64,
    ) Error!void {
        var payload = std.ArrayList(u8).empty;
        defer payload.deinit(self.allocator);
        try self.drainControlQueue(&payload);
        try builder(self.allocator, &payload);
        if (payload.items.len == 0) {
            frames.encode(&payload, self.allocator, .ping) catch return Error.ProtocolViolation;
        }
        try self.packetize(kind, &payload, nowMs);
    }

    /// Protects one packet from already-built frames into outbuf.
    fn packetize(
        self: *Connection,
        kind: SpaceKind,
        payload: *std.ArrayList(u8),
        nowMs: u64,
    ) Error!void {
        switch (self.state) {
            .closing, .draining, .closed => return Error.ConnectionClosed,
            else => {},
        }
        const sp = &self.spaces[@intFromEnum(kind)];
        const isZeroRtt = (kind == .application and sp.keysTx == null and self.zeroRttKeysTx != null);
        const keys = if (isZeroRtt)
            self.zeroRttKeysTx.?
        else
            (sp.keysTx orelse return Error.TlsDriverFailed);

        // Server anti-amplification gate until address validation.
        if (self.role == .server and !self.addressValidated) {
            const budget = self.bytesReceived *| 3;
            if (self.bytesSent >= budget) return Error.AmplificationBlocked;
        }

        // Queued ACKs ride first so the peer can release its own
        // recovery state promptly.
        if (sp.ackQueued) {
            self.ackScratch.clearRetainingCapacity();
            sp.acktr.generateBlocks(&self.ackScratch, self.allocator, 32) catch return Error.OutOfMemory;
            if (self.ackScratch.items.len > 0) {
                const largest = self.ackScratch.items[0].highest;
                const delay = nowMs -| sp.largestRecvTsMs;
                frames.encodeAckFromBlocks(payload, self.allocator, largest, delay, self.ackScratch.items, null) catch |e| switch (e) {
                    error.OutOfMemory => return Error.OutOfMemory,
                    else => return Error.ProtocolViolation,
                };
            }
            sp.ackQueued = false;
            sp.ackElicitingCount = 0;
            sp.ackDeadlineMs = null;
        }

        const pn = sp.nextPn;
        const pnLen: usize = 2;
        var pnBytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &pnBytes, @intCast(pn & 0xFFFFFFFF), .big);

        var buf: [MAX_DATAGRAM]u8 = undefined;
        const hdrLen = if (isZeroRtt)
            packetMod.writeLongHeader(buf[0..], .{
                .type = .zeroRtt,
                // The version in a long header is the one in use, not a constant. Writing v1
                // here made a version 2 connection send version 1 headers: our parser reads
                // the version off the wire, our writer never put it there, and two copies
                // of this code agreed -- so every test passed and a real peer did not.
                .version = self.version,
                .dcid = self.dcid[0..self.dcidLen],
                .scid = self.scid[0..self.scidLen],
                .token = "",
                .pnLen = pnLen,
                .protectedPayloadLen = payload.items.len + 16,
            }) catch return Error.BufferTooSmall
        else if (kind == .application)
            packetMod.writeShortHeader(buf[0..], .{
                .keyPhase = sp.txKeyPhase,
                .dcid = self.dcid[0..self.dcidLen],
                .pnLen = pnLen,
            }) catch return Error.BufferTooSmall
        else
            packetMod.writeLongHeader(buf[0..], .{
                .type = if (kind == .initial) .initial else .handshake,
                // The version in a long header is the one in use, not a constant. Writing v1
                // here made a version 2 connection send version 1 headers: our parser reads
                // the version off the wire, our writer never put it there, and two copies
                // of this code agreed -- so every test passed and a real peer did not.
                .version = self.version,
                .dcid = self.dcid[0..self.dcidLen],
                .scid = self.scid[0..self.scidLen],
                .token = "",
                .pnLen = pnLen,
                .protectedPayloadLen = payload.items.len + 16,
            }) catch return Error.BufferTooSmall;

        const aadLen = hdrLen + pnLen;
        @memcpy(buf[hdrLen..][0..pnLen], pnBytes[4 - pnLen ..]);

        // Ensure enough ciphertext for the header-protection sample
        // (sampleOff+16 <= wire): pad with PADDING frames if needed.
        const minPayload = 4 + 16 - pnLen;
        if (payload.items.len < minPayload) {
            try payload.appendNTimes(self.allocator, 0x00, minPayload - payload.items.len);
        }

        var ct: [MAX_DATAGRAM]u8 = undefined;
        var tag: [16]u8 = undefined;
        protect.sealWithKeys(ct[0..payload.items.len], &tag, payload.items, buf[0..aadLen], keys, pn);

        var wireLen: usize = aadLen;
        @memcpy(buf[wireLen..][0..payload.items.len], ct[0..payload.items.len]);
        wireLen += payload.items.len;
        @memcpy(buf[wireLen..][0..16], tag[0..]);
        wireLen += 16;

        // Header protection LAST: masks first byte + pn-field bytes with a
        // sample drawn from the ciphertext (RFC 9001 section 5.4).
        const sampleOff = hdrLen + 4;
        if (sampleOff + 16 > wireLen) return Error.BufferTooSmall;
        var sample: [16]u8 = undefined;
        @memcpy(&sample, buf[sampleOff..][0..16]);
        const mask = switch (keys.cipher) {
            .aes128Gcm, .aes256Gcm => blk: {
                var hp16: [16]u8 = undefined;
                @memcpy(&hp16, keys.hp[0..16]);
                break :blk protect.hpMaskAesCtx(std.crypto.core.aes.Aes128.initEnc(hp16), &sample);
            },
            .chacha20Poly1305 => blk: {
                var hp32: [32]u8 = undefined;
                @memcpy(&hp32, keys.hp[0..32]);
                break :blk protect.hpMaskChacha(hp32, &sample);
            },
        };
        buf[0] ^= mask[0] & @as(u8, if (kind != .application or isZeroRtt) 0x0F else 0x1F);
        for (0..pnLen) |i| buf[hdrLen + i] ^= mask[1 + i];

        try self.outbuf.appendSlice(self.allocator, buf[0..wireLen]);
        self.bytesSent += wireLen;
        if (payloadHasAckEliciting(payload.items)) {
            sp.sent.append(self.allocator, .{
                .pn = sp.nextPn,
                .tsMs = nowMs,
                .inFlightBytes = wireLen,
                .ackEliciting = true,
            }) catch return Error.OutOfMemory;
            const copy = self.allocator.dupe(u8, payload.items) catch return Error.OutOfMemory;
            errdefer self.allocator.free(copy);
            sp.sentData.append(self.allocator, copy) catch {
                self.allocator.free(copy);
                return Error.OutOfMemory;
            };
            sp.inFlightBytes +|= wireLen;
            self.bytesInFlight +|= wireLen;
            sp.inFlightAckEliciting +|= 1;
            sp.lastAckElicitingTsMs = nowMs;
        }
        sp.nextPn += 1;

        // RFC 9001 section 6: rotate before the AEAD confidentiality limit
        // is reached, rather than when an application asks. Without this the
        // phase bit never moved on its own and the limit that motivates the
        // whole mechanism was never enforced.
        if (kind == .application and !isZeroRtt) {
            sp.packetsInPhase += 1;
            if (sp.packetsInPhase >= confidentialityLimit(sp.keysTx.?.cipher)) {
                // Best effort: with no application secret installed yet there is
                // nothing to rotate, so drop the counter rather than spin.
                self.initiateKeyUpdate() catch {
                    sp.packetsInPhase = 0;
                };
            }
        }
    }

    /// True when the built payload carries anything beyond ACK, PADDING,
    /// PING, and CONNECTION_CLOSE (which are never retransmitted).
    fn payloadHasAckEliciting(payload: []const u8) bool {
        var pos: usize = 0;
        while (pos < payload.len) {
            const f = frames.decode(payload, &pos) catch return true;
            switch (f) {
                .padding, .ping, .ack, .connectionClose => {},
                else => return true,
            }
        }
        return false;
    }

    /// Removes a tracked sent packet (acknowledged or superseded),
    /// releasing its payload and window accounting.
    fn removeSent(self: *Connection, sp: *PnSpace, idx: usize) void {
        const p = sp.sent.items[idx];
        const pay = sp.sentData.items[idx];
        self.allocator.free(pay);
        _ = sp.sent.swapRemove(idx);
        _ = sp.sentData.swapRemove(idx);
        sp.inFlightBytes -|= p.inFlightBytes;
        self.bytesInFlight -|= p.inFlightBytes;
        sp.inFlightAckEliciting -|= 1;
    }

    fn indexOfPn(list: []const lossMod.SentPacket, pn: u64) ?usize {
        for (list, 0..) |p, i| {
            if (p.pn == pn) return i;
        }
        return null;
    }

    /// Removes newly-acked packets in [lo, hi], collecting copies for
    /// congestion and RTT accounting.
    fn ackRangeRemove(self: *Connection, sp: *PnSpace, lo: u64, hi: u64) Error!void {
        var i: usize = 0;
        while (i < sp.sent.items.len) {
            const p = sp.sent.items[i];
            if (p.pn >= lo and p.pn <= hi) {
                try self.scratchSent.append(self.allocator, p);
                self.removeSent(sp, i);
            } else {
                i += 1;
            }
        }
    }

    /// Processes one received ACK frame: retires newly-acked packets
    /// (RTT sample from the largest, per-packet CC growth), runs loss
    /// detection over the remainder (congestion event plus immediate
    /// retransmit on new loss), and frees the frame's range list.
    fn onAckFrame(self: *Connection, sp: *PnSpace, a: frames.Ack, nowMs: u64) Error!void {
        if (sp.ackedMax) |old| {
            if (a.largestAcknowledged > old) sp.ackedMax = a.largestAcknowledged;
        } else {
            sp.ackedMax = a.largestAcknowledged;
        }
        if (self.recovery.largestAckedPn) |old| {
            if (a.largestAcknowledged > old) self.recovery.largestAckedPn = a.largestAcknowledged;
        } else {
            self.recovery.largestAckedPn = a.largestAcknowledged;
        }

        self.scratchSent.clearRetainingCapacity();
        const firstLo = a.largestAcknowledged -| a.firstRange;
        try self.ackRangeRemove(sp, firstLo, a.largestAcknowledged);
        var prevLow = firstLo;
        for (a.ranges) |r| {
            if (r.gap + 2 > prevLow) break;
            const curHigh = prevLow - r.gap - 2;
            const curLo = curHigh -| r.length;
            try self.ackRangeRemove(sp, curLo, curHigh);
            prevLow = curLo;
        }

        var sampleTs: ?u64 = null;
        var samplePn: u64 = 0;
        for (self.scratchSent.items) |p| {
            self.cc.onPacketAcked(p.inFlightBytes, p.tsMs);
            if (sampleTs == null or p.pn > samplePn) {
                samplePn = p.pn;
                sampleTs = p.tsMs;
            }
        }
        if (sampleTs) |ts| {
            self.recovery.rtt.onAckReceived(ts, nowMs, self.recovery.cfg.maxAckDelayMs);
            self.recovery.onAckOfInFlight();
        }
        try self.runLossDetection(sp, nowMs);
        // Note: `a.ranges` is freed by the dispatch caller, not here.
    }

    /// Runs time/packet-threshold loss detection over a space: congestion
    /// event (plus persistent-congestion collapse) and immediate
    /// retransmit of newly declared lost packets.
    fn runLossDetection(self: *Connection, sp: *PnSpace, nowMs: u64) Error!void {
        self.recovery.largestAckedPn = sp.ackedMax;
        self.recovery.lossTimeMs = sp.lossTimeMs;
        self.recovery.detectLost(sp.sent.items, nowMs, &self.scratchSent, self.allocator) catch
            return Error.OutOfMemory;
        sp.lossTimeMs = self.recovery.lossTimeMs;
        if (self.scratchSent.items.len == 0) return;
        self.cc.onCongestionEvent(nowMs);
        if (self.recovery.persistentCongestion()) self.cc.onPersistentCongestion();
        for (self.scratchSent.items) |lost| {
            const idx = indexOfPn(sp.sent.items, lost.pn) orelse continue;
            try self.retransmitEntry(sp, idx, nowMs);
        }
    }

    /// Re-emits one unacked packet's frames (minus ACK/PADDING) under a
    /// fresh packet number, transferring payload ownership to the new
    /// tracking entry.
    fn retransmitEntry(self: *Connection, sp: *PnSpace, idx: usize, nowMs: u64) Error!void {
        const stored = sp.sentData.items[idx];
        var rebuilt = std.ArrayList(u8).empty;
        defer rebuilt.deinit(self.allocator);
        var pos: usize = 0;
        var any = false;
        while (pos < stored.len) {
            const f = frames.decode(stored, &pos) catch break;
            switch (f) {
                .ack, .padding => {},
                else => {
                    frames.encode(&rebuilt, self.allocator, f) catch |e| switch (e) {
                        error.OutOfMemory => return Error.OutOfMemory,
                        else => return Error.ProtocolViolation,
                    };
                    any = true;
                },
            }
        }
        const kind: SpaceKind = sp.kind;
        if (!any) {
            // Nothing retransmittable (only ACK/PADDING): drop tracking.
            self.removeSent(sp, idx);
            return;
        }
        // Packetize first so a send failure keeps the old entry (and
        // its payload) tracked for the next probe.
        try self.packetize(kind, &rebuilt, nowMs);
        self.removeSent(sp, idx);
    }

    /// Sends one PTO probe for a space: oldest unacked payload, else a
    /// bare PING. Probes bypass the congestion gate (one packet only).
    fn sendProbe(self: *Connection, spaceIdx: usize, nowMs: u64) Error!void {
        const sp = &self.spaces[spaceIdx];
        const kind: SpaceKind = @enumFromInt(spaceIdx);
        if (sp.sent.items.len > 0) {
            try self.retransmitEntry(sp, 0, nowMs);
            return;
        }
        var payload = std.ArrayList(u8).empty;
        defer payload.deinit(self.allocator);
        frames.encode(&payload, self.allocator, .ping) catch |e| switch (e) {
            error.OutOfMemory => return Error.OutOfMemory,
            else => return Error.ProtocolViolation,
        };
        try self.packetize(kind, &payload, nowMs);
    }

    /// Drives loss and PTO timers; call every pump iteration with the
    /// clock. Retransmits declare themselves through the normal send
    /// path (fresh packet numbers, re-accounted windows).
    pub fn pollTimeouts(self: *Connection, nowMs: u64) Error!void {
        switch (self.state) {
            .closing, .draining, .closed => return,
            else => {},
        }
        // Probing needs 1-RTT keys and a peer whose limits we know.
        if (self.state == .established and self.spaces[2].keysTx != null and self.peerParams != null) {
            self.maybeProbePath(nowMs) catch {};
            if (self.state == .established and !self.cidsIssued and self.peerParams != null) {
                self.issueConnectionIds(nowMs) catch {};
            }
        }
        for (&self.spaces, 0..) |*sp, idx| {
            if (sp.lossTimeMs) |lt| {
                if (nowMs >= lt and sp.sent.items.len > 0) {
                    try self.runLossDetection(sp, nowMs);
                }
            }
            if (sp.inFlightAckEliciting > 0) {
                const pto = self.recovery.ptoDuration(sp.kind == .application);
                const last = sp.lastAckElicitingTsMs orelse nowMs;
                if (nowMs -| last >= pto) {
                    self.recovery.onPtoExpired();
                    try self.sendProbe(idx, nowMs);
                }
            }
        }
    }
    // Receive path

    /// Processes one UDP datagram, iterating over COALESCED packets.
    pub fn receiveDatagram(self: *Connection, dgram: []const u8, nowMs: u64) Error!void {
        switch (self.state) {
            .draining, .closed => return Error.Draining,
            else => {},
        }
        self.bytesReceived += dgram.len;
        self.lastActivityMs = nowMs;

        var off: usize = 0;
        while (off < dgram.len) {
            const slice = dgram[off..];
            if (slice.len < 5) return;
            const first = slice[0];
            // Padding out to the datagram boundary is not a packet.
            // A real packet always has the header form (0x80) or the
            // fixed bit (0x40) set in its first byte, so an all-zero
            // tail can only be PADDING. Without this the trailing zeros
            // of a 1200-byte Initial were handed to the short header
            // path and rejected as a malformed packet, which turned every
            // padded datagram from a real client into a failed receive.
            if (first == 0) return;
            if ((first & 0x80) != 0 and std.mem.readInt(u32, slice[1..5], .big) == 0) {
                try self.receiveVersionNegotiation(slice, nowMs);
                return;
            }
            if ((first & 0x80) != 0) {
                self.rxConsumed = 0;
                try self.receiveLong(slice, nowMs);
                if (self.rxConsumed == 0) return;
                off += self.rxConsumed;
            } else {
                try self.receiveShort(slice, nowMs);
                off = dgram.len; // short packet spans the rest
            }
        }
    }

    /// Queues a Version Negotiation reply for the datagram just received.
    ///
    /// The connection IDs are echoed back swapped, which is how the peer
    /// tells the reply belongs to its own connection. Appended straight to
    /// the output buffer: a VN carries no frames and must go out even when
    /// the connection has nothing else to send.
    /// Checks the peer's Version Information against what we negotiated
    /// (RFC 9368 section 4).
    ///
    /// The Version Negotiation packet that started this is unauthenticated, so on
    /// its own it only proves that somebody on the path can inject packets. What
    /// makes the result trustworthy is that the server's Chosen Version and
    /// Available Versions arrive inside transport parameters, which the TLS
    /// transcript authenticates.
    ///
    /// The rules, as applied to a client:
    ///
    ///  - If we reacted to a VN packet, Version Information must be present.
    ///  - The Chosen Version must be one we offered.
    ///  - The Chosen Version must be the version actually in use.
    ///  - The Available Versions must imply the same choice we made. If we had
    ///    been handed that list plus the version in use, we would have picked
    ///    the same one -- otherwise an attacker has steered us.
    ///
    /// Servers may complete a handshake without it, and a client that never
    /// reacted to a VN packet may too, so a missing parameter is only fatal in
    /// the case the RFC singles out.
    pub fn validatePeerVersionInfo(
        self: *Connection,
        peer: ?paramsMod.VersionInformation,
    ) Error!void {
        if (peer) |vi| {
            // RFC 9368 section 4: the client validates that the server's Chosen
            // Version was sent by the client as part of its Available Versions.
            if (!vi.offers(vi.chosen)) return Error.VersionNegotiationError;

            // ...and that it equals the Negotiated Version, even when the version
            // in the long headers changed. Otherwise a forger could influence the
            // negotiated version just by forging a long header field.
            if (vi.chosen != self.version) return Error.VersionNegotiationError;

            // Re-derive the choice the server's own list implies. Its ordering
            // carries no semantics, so it is unioned with the version in use and
            // run through the same preference order the VN packet went through.
            if (self.versionNegotiated) {
                // Named separately in RFC 9368 section 4, though it is already
                // implied by the check above: a server listing nothing cannot
                // list the version it claims to have chosen.
                if (vi.availableCount() == 0) return Error.VersionNegotiationError;
                const implied = self.impliedVersion(vi);
                if (implied != self.version) return Error.VersionNegotiationError;
            }
            return;
        }

        // Absent. Fatal only if we acted on a VN packet, and then only when the
        // connection is not on version 1: RFC 9368 section 8 lets a client that
        // started on version 1 proceed as though the parameter had said
        // 0x00000001 with that version alone, which is what a version 1 only
        // server will send. A version 2 connection gets no such allowance.
        if (!self.versionNegotiated) return;
        if (self.originalVersion == 0x00000001 and self.version == 0x00000001) return;
        return Error.VersionNegotiationError;
    }

    /// The version we would have chosen had the server listed these Available
    /// Versions alongside the one it actually selected.
    fn impliedVersion(self: *Connection, vi: paramsMod.VersionInformation) ?u32 {
        var buf: [17]u32 = undefined;
        var n: usize = 0;
        for (0..vi.availableCount()) |i| {
            buf[n] = vi.availableAt(i);
            n += 1;
        }
        buf[n] = self.version;
        n += 1;
        return packetMod.selectNegotiatedVersion(packetMod.VersionSlice{ .items = buf[0..n] });
    }

    /// Discards the first flight and restarts the handshake under a new
    /// version (RFC 9368 section 2.1).
    ///
    /// Only what the version actually invalidates is reset. Flow control and
    /// the congestion estimate are not, because neither depends on the wire
    /// version and throwing away an RTT sample would cost more than it buys.
    /// What does have to go: the packets we sent, which were protected under
    /// the old salt and labels and cannot be retransmitted; the packet
    /// numbers, which restart with a new connection; the Initial keys,
    /// which are derived from the version's salt; and any early data, which
    /// RFC 9369 section 5 scopes to the connection that issued it.
    fn restartForNewVersion(self: *Connection, nowMs: u64) Error!void {
        // 0-RTT keys and resumption material came from a connection under the
        // previous version, and RFC 9368 section 7.2/7.3 do not carry either
        // across one.
        self.zeroRttKeysTx = null;
        self.zeroRttKeysRx = null;
        self.earlyDataAccepted = false;
        self.earlyDataRejected = true;

        for (&self.spaces) |*sp| {
            sp.keysTx = null;
            sp.keysRx = null;
            sp.txSecret = null;
            sp.rxSecret = null;
            sp.txKeyPhase = false;
            sp.rxKeyPhase = false;
            sp.packetsInPhase = 0;
            sp.keysRxPrev = null;
            sp.rxPrevPhase = false;
            sp.highestRxPnPrev = -1;
            sp.nextPn = 0;
            sp.largestAcked = null;
            sp.highestRxPn = -1;
            sp.inFlightBytes = 0;
            sp.inFlightAckEliciting = 0;
            sp.lastAckElicitingTsMs = null;
            sp.ackedMax = null;
            sp.lossTimeMs = null;
            sp.ackQueued = false;
            sp.ackElicitingCount = 0;
            sp.ackDeadlineMs = null;
            // Sent packets hold no owned frames, only the accounting that
            // would make the peer believe they are still in flight.
            sp.sent.clearRetainingCapacity();
            for (sp.sentData.items) |d| self.allocator.free(d);
            sp.sentData.clearRetainingCapacity();
        }

        // TLS has a transcript that describes an abandoned attempt.
        for (&self.cryptoBuf) |*b| b.clearRetainingCapacity();
        for (&self.cryptoRecvOff) |*o| o.* = 0;
        for (&self.cryptoPending) |*q| {
            for (q.items) |seg| self.allocator.free(seg.data);
            q.clearRetainingCapacity();
        }

        self.installInitialKeys() catch return Error.TlsDriverFailed;
        if (self.tls.start) |cb| try cb(self.tls.ctx, self, nowMs);
    }

    /// Acts on a Version Negotiation packet (RFC 9000 section 6.2,
    /// RFC 9368 section 2.1).
    ///
    /// The packet is unauthenticated and unsourced, so almost every decision
    /// here is about refusing it rather than acting on it. The checks, in
    /// order:
    ///
    ///  - Servers ignore these outright; only a server sends them.
    ///  - The two connection IDs must be the ones we sent, swapped. This is
    ///    the only thing proving the sender saw our Initial.
    ///  - Once any other packet has been processed we ignore it, so a VN
    ///    arriving late cannot disturb a handshake already under way.
    ///  - A VN listing our Original Version is ignored. That is the downgrade
    ///    case: the server would be telling us the version we used is one it
    ///    accepts, which means the packet is forged.
    ///  - A second VN is ignored, for the same reason.
    ///
    /// Surviving all of that, we pick the best mutually supported version and
    /// start again with it. The first flight is discarded: it was protected
    /// under the old version's salt and labels, and packet numbers restart
    /// because this is conceptually a new connection.
    fn receiveVersionNegotiation(self: *Connection, dgram: []const u8, nowMs: u64) Error!void {
        if (self.role != .client) return;
        if (self.versionNegotiated) return;
        if (self.state != .initial) return;
        if (self.peerParams != null) return;

        const vn = packetMod.parseVersionNegotiation(dgram) catch return;

        // RFC 9000 section 17.2.1: the server echoes our source ID as its
        // destination, and the destination we chose as its source.
        if (!std.mem.eql(u8, vn.dcid, self.scid[0..self.scidLen])) return;
        if (self.origDcidLen != 0 and !std.mem.eql(u8, vn.scid, self.origDcid[0..self.origDcidLen])) return;

        // The downgrade signal. A server that speaks our Original Version
        // has no reason to send this at all.
        for (0..vn.count()) |i| {
            if (vn.versionAt(i) == self.originalVersion) return;
        }

        const chosen = packetMod.selectNegotiatedVersion(packetMod.VersionNegotiationList{ .vn = vn }) orelse {
            // RFC 9368 section 2.1: no mutually supported version means the
            // attempt is over. Silently retrying the same version would just
            // loop against a server that will never speak it.
            return Error.VersionNegotiationFailed;
        };

        self.version = chosen;
        self.versionNegotiated = true;
        self.restartForNewVersion(nowMs) catch return Error.TlsDriverFailed;
    }

    fn sendVersionNegotiation(self: *Connection, dgram: []const u8) void {
        if (dgram.len < 6) return;
        const dcidLen = dgram[5];
        const scidOff = 6 + dcidLen;
        if (scidOff >= dgram.len) return;
        const scidLen = dgram[scidOff];
        const scidStart = scidOff + 1;
        if (scidStart + scidLen > dgram.len) return;
        var buf: [128]u8 = undefined;
        const n = packetMod.writeVersionNegotiation(
            &buf,
            dgram[scidStart..][0..scidLen],
            dgram[6..][0..dcidLen],
        ) catch return;
        self.outbuf.appendSlice(self.allocator, buf[0..n]) catch return;
    }

    /// Largest UDP payload we may put on the wire right now.
    ///
    /// RFC 9000 section 14 caps us at the peer's max_udp_payload_size and at
    /// the path MTU we have established, whichever is smaller. The peer's
    /// value used to be ignored entirely, so a peer advertising the
    /// 1200-byte minimum would still have had 1500-byte datagrams sent at
    /// it -- which it may drop, and which will not survive a path that size.
    pub fn maxSendDatagram(self: *const Connection) usize {
        return @min(self.maxSendDatagramCeiling(), self.pathMtu);
    }

    /// Upper bound on a datagram: the peer's advertised maximum and our own
    /// receive buffer, ignoring the MTU we are still trying to raise
    /// (otherwise a probe could never target more than we already believe).
    fn maxSendDatagramCeiling(self: *const Connection) usize {
        const peerMax: usize = if (self.peerParams) |p|
            @min(@as(usize, @intCast(p.maxUdpPayloadSize)), MAX_DATAGRAM)
        else
            MAX_DATAGRAM;
        return peerMax;
    }

    /// Accepts a PATH_RESPONSE against the outstanding probe. Split out so
    /// the acceptance rule can be tested without driving a full packet
    /// through the receive path.
    fn handlePathResponseForTest(self: *Connection, data: [8]u8) Error!void {
        if (!self.probeOutstanding) return;
        if (!std.mem.eql(u8, &data, &self.probeData)) return;
        self.probeOutstanding = false;
        self.pathMtu = @max(self.pathMtu, self.probeTarget);
        self.probeTarget = @min(self.probeTarget * 2, self.maxSendDatagramCeiling());
    }

    /// Sends a padded PATH_CHALLENGE to test whether the path carries more
    /// than `pathMtu` (RFC 9000 section 14.2, step 3). Padding to the target
    /// is what makes the test meaningful: a small packet would fit
    /// regardless, so a loss shows up as a missing PATH_RESPONSE.
    /// Applies a RETIRE_CONNECTION_ID, split out so the retirement rule can
    /// be tested without assembling a full packet.
    fn handleRetireForTest(self: *Connection, sequence: u64, nowMs: u64) Error!void {
        var found = false;
        for (self.localCids.items) |*c| {
            if (c.sequence != sequence) continue;
            if (c.retired) return Error.ProtocolViolation;
            c.retired = true;
            found = true;
        }
        if (!found) return Error.ProtocolViolation;
        self.cidsIssued = false;
        _ = nowMs;
    }

    /// How many connection IDs we keep available to the peer, per its
    /// active_connection_id_limit. RFC 9000 section 5.1.1 requires at least
    /// two, so there is always one to migrate to while the old one is still
    /// in use.
    fn cidTarget(self: *const Connection) usize {
        const limit: usize = if (self.peerParams) |p|
            @min(@as(usize, @intCast(p.activeConnectionIdLimit)), MAX_PEER_CONNECTION_IDS)
        else
            2;
        return @max(limit, 2);
    }

    /// Issues spare connection IDs so the peer can migrate onto a new path
    /// without reusing the CID that identified the old one (RFC 9000
    /// section 9.1). Runs once the handshake is done, when the peer's
    /// active_connection_id_limit is known and 1-RTT frames can be sent.
    fn issueConnectionIds(self: *Connection, nowMs: u64) Error!void {
        const target = self.cidTarget();
        var active: usize = 0;
        for (self.localCids.items) |c| {
            if (!c.retired) active += 1;
        }
        while (active < target) : (active += 1) {
            var entry = CidEntry{
                .sequence = self.nextCidSeq,
                .cidLen = @intCast(self.scidLen),
            };
            self.nextCidSeq += 1;
            self.io.randomSecure(&entry.cid) catch |e| switch (e) {
                error.EntropyUnavailable, error.Canceled => return Error.TlsDriverFailed,
            };
            // A reset token lets the peer recognise a stateless reset as
            // belonging to this connection rather than an orphan packet.
            self.io.randomSecure(&entry.statelessResetToken) catch |e| switch (e) {
                error.EntropyUnavailable, error.Canceled => return Error.TlsDriverFailed,
            };
            self.queueControlFrame(.{ .newConnectionId = .{
                .sequence = entry.sequence,
                .retirePriorTo = self.nextCidSeq,
                .cid = entry.cid[0..entry.cidLen],
                .statelessResetToken = entry.statelessResetToken,
            } }) catch |e| switch (e) {
                error.OutOfMemory => return Error.OutOfMemory,
                else => return Error.ProtocolViolation,
            };
            self.localCids.append(self.allocator, entry) catch return Error.OutOfMemory;
        }
        self.cidsIssued = true;
        self.flushControl(.application, nowMs) catch |e| switch (e) {
            error.OutOfMemory => return Error.OutOfMemory,
            else => {},
        };
    }

    /// Forces a PATH_CHALLENGE on the next tick, bypassing the interval
    /// that paces MTU probing. Used when the peer appears to have moved: the
    /// new path has to be proven before we treat it as the real one
    /// (RFC 9000 section 9.2).
    pub fn requestPathValidation(self: *Connection, nowMs: u64) void {
        if (self.spaces[2].keysTx == null) return; // nothing to probe with yet
        // Reset the pacing so the challenge is not delayed by an unrelated
        // probe sent moments ago, and target the address we already trust.
        self.probeOutstanding = false;
        self.probeSentMs = nowMs -| PROBE_INTERVAL_MS;
    }

    fn maybeProbePath(self: *Connection, nowMs: u64) Error!void {
        if (self.probeOutstanding) return;
        if (self.probeTarget == 0) self.probeTarget = @min(self.pathMtu * 2, self.maxSendDatagramCeiling());
        if (self.probeTarget <= self.pathMtu) return;
        if (nowMs < self.probeSentMs +| PROBE_INTERVAL_MS) return;
        self.probeSentMs = nowMs;
        self.probeOutstanding = true;

        // A predictable challenge would let an off-path attacker answer for
        // the peer, so a failed read must abort the probe rather than reuse
        // a stale value.
        self.io.randomSecure(&self.probeData) catch |e| switch (e) {
            error.EntropyUnavailable, error.Canceled => return Error.TlsDriverFailed,
        };
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(self.allocator);
        frames.encode(&payload, self.allocator, .{ .pathChallenge = .{ .data = self.probeData } }) catch |e| switch (e) {
            error.OutOfMemory => return Error.OutOfMemory,
            else => return Error.ProtocolViolation,
        };
        // Reserve room for the short header, the packet number, the AEAD tag
        // and the header-protection sample the minimum packet must allow.
        const overhead = 1 + self.dcidLen + 4 + 16 + 16;
        if (self.probeTarget > overhead + payload.items.len) {
            try payload.appendNTimes(self.allocator, 0x00, self.probeTarget - overhead - payload.items.len);
        }
        self.packetize(.application, &payload, nowMs) catch |e| switch (e) {
            // Probing is best effort: a failure here just means we retry on
            // a later tick.
            error.OutOfMemory => return Error.OutOfMemory,
            else => {
                self.probeOutstanding = false;
                return;
            },
        };
    }

    fn receiveLong(self: *Connection, dgram: []const u8, nowMs: u64) Error!void {
        const parsed = packetMod.parseLongHeader(dgram) catch |e| switch (e) {
            error.UnsupportedVersion => {
                // Answer with our supported set. Ignoring the packet is what this
                // used to do, leaving a peer that offers only a version we do not
                // speak with no reply at all, where RFC 9000 6 requires a
                // negotiation it can act on.
                if (dgram.len >= 6) self.sendVersionNegotiation(dgram);
                return;
            },
            else => return Error.ProtocolViolation,
        };

        const isZeroRtt = parsed.header.type == .zeroRtt;
        // RFC 9000 section 5.3: a packet addressed to a connection ID we
        // did not issue is not ours. Dropping it here is also what makes a
        // wrong addressing convention visible instead of silently failing
        // to interoperate. A server does not apply it to an Initial: that
        // DCID is what the client chose to find the server, and a
        // retransmitted Initial repeats it.
        const serverInitial = self.role == .server and parsed.header.type == .initial;
        if (!serverInitial and !std.mem.eql(u8, parsed.header.dcid, self.scid[0..self.scidLen])) return;

        // RFC 9000 section 7.2: the client takes the server's Source
        // Connection ID from its first flight and addresses everything after
        // it there. The DCID we chose only ever got us to this server, so
        // keeping it would send our Handshake packets nowhere.
        if (self.role == .client and self.state != .established and parsed.header.scid.len > 0) {
            if (parsed.header.scid.len <= 20) {
                @memcpy(self.dcid[0..parsed.header.scid.len], parsed.header.scid);
                self.dcidLen = @intCast(parsed.header.scid.len);
            }
        }

        const spIdx: usize = if (isZeroRtt) 2 else switch (parsed.header.type) {
            .initial => 0,
            .handshake => 1,
            else => return,
        };
        const sp = &self.spaces[spIdx];
        const keys: crypto.ProtectionKeys = if (isZeroRtt) blk: {
            if (self.role != .server) return; // 0-RTT is client -> server only
            const zk = self.zeroRttKeysRx orelse {
                const payloadLen = std.math.cast(usize, parsed.header.length) orelse return;
                self.rxConsumed = parsed.header.pnOffset + payloadLen;
                return;
            };
            break :blk zk;
        } else (sp.keysRx orelse return Error.TlsDriverFailed);

        const pnOffset = parsed.header.pnOffset;
        // Too large for our buffer: drop it silently. RFC 9000 section 13
        // forbids closing a connection over a datagram we cannot process,
        // and doing so turned a peer that overran our advertised
        // max_udp_payload_size into a dead connection instead of a lost
        // packet.
        if (dgram.len > MAX_DATAGRAM) return;
        var work: [MAX_DATAGRAM]u8 = undefined;
        @memcpy(work[0..dgram.len], dgram);

        // Header protection removal (RFC 9001 section 5.4.2).
        const sampleOff = pnOffset + 4;
        if (dgram.len < sampleOff + 16) return Error.ProtocolViolation;
        var sample: [16]u8 = undefined;
        @memcpy(&sample, work[sampleOff..][0..16]);
        const mask = switch (keys.cipher) {
            .aes128Gcm, .aes256Gcm => blk: {
                var hp16: [16]u8 = undefined;
                @memcpy(&hp16, keys.hp[0..16]);
                break :blk protect.hpMaskAesCtx(std.crypto.core.aes.Aes128.initEnc(hp16), &sample);
            },
            .chacha20Poly1305 => blk: {
                var hp32: [32]u8 = undefined;
                @memcpy(&hp32, keys.hp[0..32]);
                break :blk protect.hpMaskChacha(hp32, &sample);
            },
        };
        work[0] ^= mask[0] & 0x0F;

        // Reserved bits must be zero once unprotected.
        if (work[0] & 0x0C != 0) {
            return Error.ProtocolViolation;
        }
        const pnLen: usize = (@as(usize, work[0]) & 0x03) + 1;
        for (0..pnLen) |i| work[pnOffset + i] ^= mask[1 + i];
        var pnTrunc: u64 = 0;
        for (0..pnLen) |i| pnTrunc = (pnTrunc << 8) | work[pnOffset + i];

        const expected: u64 = if (sp.largestAcked) |la| la + 1 else 0;
        const pn = protect.reconstructPn(expected, pnTrunc, pnLen);

        const aadLen = pnOffset + pnLen;
        const payloadLen = std.math.cast(usize, parsed.header.length) orelse return Error.ProtocolViolation;
        const declaredEnd = std.math.add(usize, pnOffset, payloadLen) catch return Error.ProtocolViolation;
        if (declaredEnd < aadLen + 16 or dgram.len < declaredEnd) return Error.ProtocolViolation;
        const ctLen = declaredEnd - aadLen - 16;

        var pt: [MAX_DATAGRAM]u8 = undefined;
        protect.openWithKeys(pt[0..ctLen], work[aadLen..][0..ctLen], work[declaredEnd - 16 ..][0..16].*, work[0..aadLen], keys, pn) catch {
            protect.openWithKeys(pt[0..ctLen], work[aadLen..][0..ctLen], work[declaredEnd - 16 ..][0..16].*, work[0..aadLen], keys, pn) catch
                return Error.AuthenticationFailed;
        };

        if (isZeroRtt) {
            if (self.maxEarlyData > 0) {
                self.earlyDataBytesReceived +|= ctLen;
                if (self.earlyDataBytesReceived > self.maxEarlyData) {
                    return Error.FlowControlViolation;
                }
            }
        }

        sp.highestRxPn = @max(sp.highestRxPn, @as(i64, @intCast(@min(pn, 1 << 62))));
        sp.largestAcked = if (sp.largestAcked) |old| @max(old, pn) else pn;
        sp.acktr.add(pn) catch |e| switch (e) {
            // Duplicates carry no new information: drop without
            // redelivering to the application or arming ACKs.
            error.DuplicatePacket => {
                self.rxConsumed = declaredEnd;
                return;
            },
            error.OutOfMemory => return Error.OutOfMemory,
        };
        sp.largestRecvTsMs = nowMs;

        self.rxConsumed = declaredEnd;
        self.rxAckEliciting = false;
        try self.dispatchFrames(sp, pt[0..ctLen], nowMs);
        self.afterPacketReceived(sp, pn, nowMs);
    }
    fn receiveShort(self: *Connection, dgram: []const u8, nowMs: u64) Error!void {
        var sp = &self.spaces[2];
        var keys = sp.keysRx orelse return Error.TlsDriverFailed;

        var work: [MAX_DATAGRAM]u8 = undefined;
        // Same rule as the long header path (RFC 9000 section 13): a
        // datagram we cannot fit is dropped, never fatal.
        if (dgram.len > work.len) return;
        @memcpy(work[0..dgram.len], dgram);

        const pnOffset = 1 + self.scidLen; // peer uses OUR scid as dcid

        // RFC 9000 section 5.3, as in the long header path: a packet for a
        // connection ID we did not issue is not ours. Checked before any
        // key is touched, so a stray packet costs nothing and a wrong
        // addressing convention cannot hide behind a decryption failure.
        if (!std.mem.eql(u8, work[1..pnOffset], self.scid[0..self.scidLen])) return;
        if (dgram.len < pnOffset + 20) return Error.ProtocolViolation;

        var sample: [16]u8 = undefined;
        @memcpy(&sample, work[pnOffset + 4 ..][0..16]);
        const mask = switch (keys.cipher) {
            .aes128Gcm, .aes256Gcm => blk: {
                var hp16: [16]u8 = undefined;
                @memcpy(&hp16, keys.hp[0..16]);
                break :blk protect.hpMaskAesCtx(std.crypto.core.aes.Aes128.initEnc(hp16), &sample);
            },
            .chacha20Poly1305 => blk: {
                var hp32: [32]u8 = undefined;
                @memcpy(&hp32, keys.hp[0..32]);
                break :blk protect.hpMaskChacha(hp32, &sample);
            },
        };
        work[0] ^= mask[0] & 0x1F;
        if (work[0] & 0x18 != 0) return Error.ProtocolViolation;
        const pnLen: usize = (@as(usize, work[0]) & 0x03) + 1;
        for (0..pnLen) |i| work[pnOffset + i] ^= mask[1 + i];
        var pnTrunc: u64 = 0;
        for (0..pnLen) |i| pnTrunc = (pnTrunc << 8) | work[pnOffset + i];

        const expected: u64 = if (sp.largestAcked) |la| la + 1 else 0;
        const pn = protect.reconstructPn(expected, pnTrunc, pnLen);

        const aadLen = pnOffset + pnLen;
        if (dgram.len < aadLen + 16) return Error.ProtocolViolation;
        const ctLen = dgram.len - aadLen - 16;

        // The key phase bit arrives header-protected, so only the correct
        // phase's HP key unmasks it into a meaningful value. Read it here,
        // after unmasking; before that it is noise.
        const peerPhase = (work[0] & 0x04) != 0;

        var pt: [MAX_DATAGRAM]u8 = undefined;

        if (peerPhase != sp.rxKeyPhase) {
            // The bit is the same for two consecutive phases, so it cannot
            // tell us whether this is a packet from the phase we are in or
            // one from the phase before it (RFC 9001 section 6.2). Try the
            // retained previous-phase keys first: a packet reordered behind
            // the update looks exactly like the peer updating again, and
            // advancing on it would discard the phase we still need.
            var openedWithPrev = false;
            if (sp.keysRxPrev) |prev| {
                if (sp.rxPrevPhase == peerPhase) {
                    if (protect.tryOpen(pt[0..ctLen], work[aadLen..][0..ctLen], work[aadLen + ctLen ..][0..16].*, work[0..aadLen], prev, pn)) {
                        openedWithPrev = true;
                        keys = prev;
                        sp.highestRxPnPrev = @max(sp.highestRxPnPrev, @as(i64, @intCast(@min(pn, 1 << 62))));
                    }
                }
            }
            if (!openedWithPrev) {
                // Not a reordered packet from the previous phase, so try the
                // next one. Whether those keys actually open it is decided by
                // the attempt, which is how "peer updated" is told apart from
                // "packet is corrupt".
                const curKeys = sp.keysRx;
                const curSecret = sp.rxSecret;
                const curPhase = sp.rxKeyPhase;
                const curPrev = sp.keysRxPrev;
                const curPrevPhase = sp.rxPrevPhase;
                const curPrevHighest = sp.highestRxPnPrev;
                _ = self.advanceRxKeyPhase();
                const trial = sp.keysRx.?;
                if (protect.tryOpen(pt[0..ctLen], work[aadLen..][0..ctLen], work[aadLen + ctLen ..][0..16].*, work[0..aadLen], trial, pn)) {
                    keys = trial;
                } else {
                    // Neither phase opened it, so it is not an update.
                    // Restore fully: leaving the previous phase retained while
                    // having derived a phase we then discarded would drop a
                    // reordered packet that the retained keys would have
                    // opened.
                    sp.keysRx = curKeys;
                    sp.rxSecret = curSecret;
                    sp.rxKeyPhase = curPhase;
                    sp.keysRxPrev = curPrev;
                    sp.rxPrevPhase = curPrevPhase;
                    sp.highestRxPnPrev = curPrevHighest;
                    protect.openWithKeys(pt[0..ctLen], work[aadLen..][0..ctLen], work[aadLen + ctLen ..][0..16].*, work[0..aadLen], keys, pn) catch
                        return Error.AuthenticationFailed;
                }
            }
        } else {
            protect.openWithKeys(pt[0..ctLen], work[aadLen..][0..ctLen], work[aadLen + ctLen ..][0..16].*, work[0..aadLen], keys, pn) catch
                return Error.AuthenticationFailed;
        }

        sp.highestRxPn = @max(sp.highestRxPn, @as(i64, @intCast(@min(pn, 1 << 62))));
        self.expirePreviousRxPhase();
        sp.largestAcked = if (sp.largestAcked) |old| @max(old, pn) else pn;
        sp.acktr.add(pn) catch |e| switch (e) {
            // Duplicates carry no new information: drop without
            // redelivering to the application or arming ACKs.
            error.DuplicatePacket => {
                self.rxConsumed = dgram.len;
                return;
            },
            error.OutOfMemory => return Error.OutOfMemory,
        };
        sp.largestRecvTsMs = nowMs;

        self.rxConsumed = dgram.len;
        self.rxAckEliciting = false;
        try self.dispatchFrames(sp, pt[0..ctLen], nowMs);
        self.afterPacketReceived(sp, pn, nowMs);
    }

    /// Updates acknowledgment state after one received packet.
    /// Immediate ACK when the second eliciting packet arrives, on
    /// reordering, or in handshake spaces (latency-sensitive); otherwise
    /// arms the max-ack-delay timer drained by `pollAckTimers`.
    fn afterPacketReceived(self: *Connection, sp: *PnSpace, pn: u64, nowMs: u64) void {
        if (!self.rxAckEliciting) return;
        sp.ackElicitingCount += 1;
        const outOfOrder = if (sp.acktr.largestSeen) |ls| pn < ls else false;
        if (sp.ackElicitingCount >= 2 or outOfOrder or sp.kind != .application) {
            sp.ackQueued = true;
            sp.ackElicitingCount = 0;
            sp.ackDeadlineMs = null;
        } else if (sp.ackDeadlineMs == null) {
            sp.ackDeadlineMs = nowMs +| self.recovery.cfg.maxAckDelayMs;
        }
    }

    /// Arms/drains ACK timers; call every pump iteration with the clock.
    /// Pure state update: emission happens in `packetize`.
    pub fn pollAckTimers(self: *Connection, nowMs: u64) void {
        for (&self.spaces) |*sp| {
            if (sp.ackQueued) continue;
            if (sp.ackDeadlineMs) |dl| {
                if (nowMs >= dl) {
                    sp.ackQueued = true;
                    sp.ackDeadlineMs = null;
                    sp.ackElicitingCount = 0;
                }
            }
        }
    }

    fn isAckElicitingFrame(f: frames.Frame) bool {
        return switch (f) {
            .padding, .ping, .ack, .connectionClose => false,
            else => true,
        };
    }

    fn dispatchFrames(self: *Connection, sp: *PnSpace, plaintext: []const u8, nowMs: u64) Error!void {
        var pos: usize = 0;
        while (pos < plaintext.len) {
            const f = frames.decode(plaintext, &pos) catch |e| switch (e) {
                error.OutOfMemory => return Error.OutOfMemory,
                else => return Error.ProtocolViolation,
            };
            if (isAckElicitingFrame(f)) self.rxAckEliciting = true;
            switch (f) {
                .padding, .ping => {},
                .ack => |a| {
                    try self.onAckFrame(sp, a, nowMs);
                    if (a.ranges.len > 0) std.heap.page_allocator.free(a.ranges);
                },
                .crypto => |c| {
                    try self.receiveCrypto(sp.kind, c.offset, c.data, nowMs);
                },
                .stream => |s| {
                    const bidi = (s.id & 0x02) == 0;
                    const initiatorIsClient = (s.id & 0x01) == 0;
                    const initiatorIsSelf = (self.role == .client and initiatorIsClient) or (self.role == .server and !initiatorIsClient);
                    var stPtr = self.streams.get(s.id);
                    if (stPtr == null) {
                        const ns = try self.allocator.create(qstream.Stream);
                        ns.* = qstream.Stream.init(self.allocator, s.id, bidi, initiatorIsSelf);
                        if (self.maxStreamData.get(s.id)) |lim| ns.recvMaxOffset = lim;
                        try self.streams.put(self.allocator, s.id, ns);
                        stPtr = ns;
                        if (self.cbs.onNewStream) |cb| cb(self.cbs.ctx, s.id);
                    }
                    const st = stPtr.?;
                    const Sink = struct {
                        cbs: Callbacks,
                        sid: u64,
                        pub fn call(sinkSelf: *@This(), data: []const u8) !void {
                            if (sinkSelf.cbs.onStreamData) |cb| cb(sinkSelf.cbs.ctx, sinkSelf.sid, data, false);
                        }
                    };
                    var sink = Sink{ .cbs = self.cbs, .sid = s.id };
                    if (!st.fcAllows(s.offset, s.data.len)) return Error.FlowControlViolation;
                    _ = st.receive(s.offset, s.data, s.fin, &sink) catch |e| switch (e) {
                        error.FlowControlViolation => return Error.FlowControlViolation,
                        error.FinalSizeViolation => return Error.ProtocolViolation,
                        error.StreamReset => return,
                        else => return Error.OutOfMemory,
                    };
                    const end = s.offset + s.data.len;
                    const oldEnd = self.recvStreamEnd.get(s.id) orelse 0;
                    if (end > oldEnd) {
                        self.dataReceived +|= end - oldEnd;
                        try self.recvStreamEnd.put(self.allocator, s.id, end);
                    }
                    if (self.dataReceived > self.maxData) return Error.FlowControlViolation;
                    try self.maybeBumpMaxData();
                    if (s.fin and st.finOffset != null and st.recvOffset == st.finOffset.?) {
                        if (self.cbs.onStreamData) |cb| cb(self.cbs.ctx, s.id, &.{}, true);
                    }
                },
                .handshakeDone => {
                    self.state = .established;
                    if (self.cbs.onHandshakeDone) |cb| cb(self.cbs.ctx);
                },
                .connectionClose => |c| {
                    self.state = .draining;
                    if (self.cbs.onClose) |cb| cb(self.cbs.ctx, c.errorCode, c.reason);
                },
                .pathChallenge => |p| {
                    // Echo back as PATH_RESPONSE per RFC 9000 section 19.3.
                    self.queueControlFrame(.{ .pathResponse = .{ .data = p.data } }) catch |e| switch (e) {
                        error.OutOfMemory => return Error.OutOfMemory,
                        else => return Error.ProtocolViolation,
                    };
                },
                .maxData => |m| {
                    self.maxDataRemote = m.maximum;
                },
                .maxStreamData => |m| {
                    self.maxStreamData.put(self.allocator, m.streamId, m.maximum) catch return Error.OutOfMemory;
                },
                .maxStreams => |m| {
                    if (m.bidi) {
                        self.maxStreamsBidiRemote = m.maximum;
                    } else {
                        self.maxStreamsUniRemote = m.maximum;
                    }
                },
                .dataBlocked => {
                    // Peer is blocked on our maxData: raise the window and
                    // answer immediately (the peer is waiting on this).
                    self.maxData = @min(self.maxData *| 2, 1 << 30);
                    self.queueControlFrame(.{ .maxData = .{ .maximum = self.maxData } }) catch |e| switch (e) {
                        error.OutOfMemory => return Error.OutOfMemory,
                        else => return Error.ProtocolViolation,
                    };
                    self.flushControl(.application, nowMs) catch {};
                },
                .streamDataBlocked => |b| {
                    // Peer is blocked on a stream receive window: raise it
                    // and answer immediately.
                    if (self.streams.get(b.streamId)) |st| {
                        const raised = @min(st.recvMaxOffset *| 2, 1 << 30);
                        st.recvMaxOffset = raised;
                        self.queueControlFrame(.{ .maxStreamData = .{ .streamId = b.streamId, .maximum = raised } }) catch |e| switch (e) {
                            error.OutOfMemory => return Error.OutOfMemory,
                            else => return Error.ProtocolViolation,
                        };
                        self.flushControl(.application, nowMs) catch {};
                    }
                },
                .streamsBlocked => |b| {
                    // Peer is blocked on stream count: raise our advertised
                    // limit and answer immediately.
                    if (b.bidi) {
                        self.maxStreamsBidiLocal = @min(self.maxStreamsBidiLocal + 64, 65536);
                        self.queueControlFrame(.{ .maxStreams = .{ .maximum = self.maxStreamsBidiLocal, .bidi = true } }) catch |e| switch (e) {
                            error.OutOfMemory => return Error.OutOfMemory,
                            else => return Error.ProtocolViolation,
                        };
                    } else {
                        self.maxStreamsUniLocal = @min(self.maxStreamsUniLocal + 64, 65536);
                        self.queueControlFrame(.{ .maxStreams = .{ .maximum = self.maxStreamsUniLocal, .bidi = false } }) catch |e| switch (e) {
                            error.OutOfMemory => return Error.OutOfMemory,
                            else => return Error.ProtocolViolation,
                        };
                    }
                    self.flushControl(.application, nowMs) catch {};
                },
                .newConnectionId => |n| {
                    // RFC 9000 section 19.15: store peer's new CID.
                    for (self.peerCids.items) |c| {
                        if (c.sequence == n.sequence) return Error.ProtocolViolation;
                    }
                    var entry = CidEntry{
                        .sequence = n.sequence,
                        .cidLen = @intCast(@min(n.cid.len, 20)),
                        .statelessResetToken = n.statelessResetToken,
                    };
                    @memcpy(entry.cid[0..entry.cidLen], n.cid[0..entry.cidLen]);
                    // Retire older CIDs per retirePriorTo.
                    for (self.peerCids.items) |*c| {
                        if (n.retirePriorTo > 0 and c.sequence < n.retirePriorTo and !c.retired) {
                            c.retired = true;
                        }
                    }
                    var activeCount: usize = 0;
                    for (self.peerCids.items) |c| {
                        if (!c.retired) activeCount += 1;
                    }
                    if (!entry.retired and activeCount >= MAX_PEER_CONNECTION_IDS) return Error.ProtocolViolation;
                    self.peerCids.append(self.allocator, entry) catch return Error.OutOfMemory;
                },
                .retireConnectionId => |r| {
                    // RFC 9000 section 19.16: stop using that CID, and
                    // hand the peer a replacement so the active set does not
                    // shrink below what it expects. A sequence we never
                    // issued is a protocol violation.
                    var found = false;
                    for (self.localCids.items) |*c| {
                        if (c.sequence != r.sequence) continue;
                        if (c.retired) return Error.ProtocolViolation;
                        c.retired = true;
                        found = true;
                    }
                    if (!found) return Error.ProtocolViolation;
                    // Reissue to keep the count the peer is entitled to.
                    self.cidsIssued = false;
                },
                .stopSending => |s| {
                    // RFC 9000 section 19.5: answer with RESET_STREAM at
                    // once, then tell the application to abandon the
                    // stream. Final size is our send offset, if known.
                    const finalSize = self.sendStreamEnd.get(s.streamId) orelse 0;
                    self.queueControlFrame(.{ .resetStream = .{
                        .streamId = s.streamId,
                        .errorCode = s.errorCode,
                        .finalSize = finalSize,
                    } }) catch |e| switch (e) {
                        error.OutOfMemory => return Error.OutOfMemory,
                        else => return Error.ProtocolViolation,
                    };
                    if (self.cbs.onStopSending) |cb| cb(self.cbs.ctx, s.streamId, s.errorCode);
                    self.flushControl(.application, nowMs) catch {};
                },
                .resetStream => |r| {
                    // Peer reset a stream: mark stream state and route to
                    // the per-stream callback (connection-level onClose is
                    // reserved for CONNECTION_CLOSE).
                    if (self.streams.get(r.streamId)) |st| st.onReset(r.errorCode);
                    if (self.cbs.onStreamReset) |cb| cb(self.cbs.ctx, r.streamId, r.errorCode);
                },
                .newToken => {
                    // RFC 9000 section 19.7: store token for future address validation.
                },
                .pathResponse => |pr| {
                    // A response to our own probe is the only evidence that the
                    // padded packet made it through (RFC 9000 14.2 step 4). An
                    // unsolicited or stale response proves nothing and is dropped.
                    if (!self.probeOutstanding) break;
                    if (!std.mem.eql(u8, &pr.data, &self.probeData)) break;
                    self.probeOutstanding = false;
                    self.pathMtu = @max(self.pathMtu, self.probeTarget);
                    self.probeTarget = @min(self.probeTarget * 2, self.maxSendDatagramCeiling());
                },
            }
        }
    }

    /// Raises our receive window once it is more than half consumed,
    /// keeping the pipe full without waiting for DATA_BLOCKED. The
    /// update rides the next outgoing packet (no immediate flush).
    fn maybeBumpMaxData(self: *Connection) Error!void {
        if (self.maxData >= 1 << 30) return;
        if (self.dataReceived *| 2 <= self.maxData) return;
        self.maxData = @min(self.maxData *| 2, 1 << 30);
        try self.queueControlFrame(.{ .maxData = .{ .maximum = self.maxData } });
    }

    fn maybeDiscardInitial(self: *Connection) void {
        if (self.role == .client and self.spaces[1].keysTx != null) {
            self.discardInitialKeys();
        }
    }

    fn receiveCrypto(self: *Connection, kind: SpaceKind, offset: u64, data: []const u8, nowMs: u64) Error!void {
        const idx = @intFromEnum(kind);
        if (data.len == 0) return;
        const end = std.math.add(u64, offset, data.len) catch return Error.ProtocolViolation;
        const received = self.cryptoRecvOff[idx];
        if (end <= received) return;

        var start = offset;
        var source = data;
        if (start < received) {
            const skip: usize = @intCast(received - start);
            start = received;
            source = source[skip..];
        }
        if (start != received) {
            var pendingBytes: usize = 0;
            if (self.cryptoPending[idx].items.len >= MAX_CRYPTO_SEGMENTS) return Error.BufferTooSmall;
            for (self.cryptoPending[idx].items) |segment| {
                pendingBytes = std.math.add(usize, pendingBytes, segment.data.len) catch return Error.BufferTooSmall;
            }
            const pendingTotal = std.math.add(usize, pendingBytes, source.len) catch return Error.BufferTooSmall;
            if (pendingTotal > 1 << 20)
                return Error.BufferTooSmall;
            const copy = self.allocator.dupe(u8, source) catch return Error.OutOfMemory;
            self.cryptoPending[idx].append(self.allocator, .{ .offset = start, .data = copy }) catch {
                self.allocator.free(copy);
                return Error.OutOfMemory;
            };
            return;
        }

        try self.cryptoBuf[idx].appendSlice(self.allocator, source);
        self.cryptoRecvOff[idx] = std.math.add(u64, received, source.len) catch return Error.ProtocolViolation;
        while (true) {
            var found: ?usize = null;
            for (self.cryptoPending[idx].items, 0..) |segment, i| {
                if (segment.offset <= self.cryptoRecvOff[idx]) {
                    found = i;
                    break;
                }
            }
            const i = found orelse break;
            const segment = self.cryptoPending[idx].swapRemove(i);
            defer self.allocator.free(segment.data);
            const skip: usize = @intCast(self.cryptoRecvOff[idx] - segment.offset);
            if (skip >= segment.data.len) continue;
            const contiguous = segment.data[skip..];
            try self.cryptoBuf[idx].appendSlice(self.allocator, contiguous);
            self.cryptoRecvOff[idx] = std.math.add(u64, self.cryptoRecvOff[idx], contiguous.len) catch return Error.ProtocolViolation;
        }
        if (self.tls.onData) |cb| {
            try cb(self.tls.ctx, self, self.cryptoBuf[idx].items, nowMs);
            self.cryptoBuf[idx].clearRetainingCapacity();
        }
    }

    /// Kicks off the handshake (client role only).
    pub fn startHandshake(self: *Connection, nowMs: u64) Error!void {
        if (self.role != .client) return;
        // The version of our first flight is the Original Version
        // (RFC 9368 section 1.2). Fixed here and never changed by a later
        // negotiation, because a Version Negotiation packet listing it is
        // exactly what a downgrade attempt looks like.
        self.originalVersion = self.version;
        self.installInitialKeys() catch return Error.TlsDriverFailed;
        if (self.tls.start) |cb| try cb(self.tls.ctx, self, nowMs);
    }

    /// Server-side entry: install Initial keys from the DCID seen on the
    /// first datagram before processing it.
    /// `version` is the one from the peer's first long header; it selects the
    /// initial salt. Defaults to v1 so direct callers keep their behaviour.
    /// Adopts a client's first Initial: `clientDcid` is the ID it chose for
    /// us, `clientScid` is its own.
    ///
    /// These two are not interchangeable. Initial keys come from the former
    /// (RFC 9001 section 5.2), but everything we send afterwards has to be
    /// addressed to the latter (RFC 9000 section 7.2). Addressing our reply
    /// to `clientDcid` looked plausible and worked between two copies of
    /// this code, but a real client rejected every packet with
    /// unknown_connection_id, because the only ID it will accept as a
    /// destination is the one it sent us.
    pub fn acceptInitial(self: *Connection, clientDcid: []const u8, clientScid: []const u8, version: u32) Error!void {
        if (self.role != .server) return Error.ProtocolViolation;
        if (clientDcid.len > 20 or clientScid.len > 20) return Error.ProtocolViolation;
        self.version = version;
        self.installInitialKeysFrom(clientDcid) catch return Error.TlsDriverFailed;
        @memcpy(self.origDcid[0..clientDcid.len], clientDcid);
        self.origDcidLen = @intCast(clientDcid.len);
        @memcpy(self.dcid[0..clientScid.len], clientScid);
        self.dcidLen = @intCast(clientScid.len);
    }

    pub fn takeOutput(self: *Connection, gpa: Allocator) ![]u8 {
        defer self.outbuf = .empty;
        return self.outbuf.toOwnedSlice(gpa);
    }
};

/// Marker error used internally for short datagrams (kept private-ish).
const TruncatedPacket = struct {};

// Loopback integration: full handshake-shaped exchange between two
// Connections through an in-memory pipe. Packet protection (AEAD +
// header protection + PN coding) uses the installed packet keys
// throughout; the TLS message layer below is a deterministic driver
// standing in for tls13.zig.

const TestDriverCtx = struct {
    role: Role,
    doneInstalled: bool = false,

    const clientHello = "TEST-CLIENT-FLIGHT";
    const serverHello = "TEST-SERVER-FLIGHT";

    fn transcript() [32]u8 {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(clientHello);
        h.update(serverHello);
        var out: [32]u8 = undefined;
        h.final(&out);
        return out;
    }
};

/// Frame encode mapped into the connection error set (test helpers).
fn fe(gpa: Allocator, payload: *std.ArrayList(u8), f: frames.Frame) Error!void {
    frames.encode(payload, gpa, f) catch return Error.OutOfMemory;
}

test "loopback connection pair completes protected handshake and stream" {
    const a = std.testing.allocator;

    var client = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer client.deinit();
    var server = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
    defer server.deinit();

    const Hs = struct {
        // Server-side driver: on client flight -> install HS keys, reply.
        fn serverOnData(ctx: ?*anyopaque, conn: *Connection, data: []const u8, nowMs: u64) Error!void {
            const role: *Role = @ptrCast(@alignCast(ctx.?));
            _ = role;
            if (!std.mem.eql(u8, data, TestDriverCtx.clientHello)) return;

            const t = TestDriverCtx.transcript();
            const srvTx = crypto.deriveSecret(t, "server in");
            const srvRx = crypto.deriveSecret(t, "client in");
            try conn.installKeys(.handshake, srvTx, srvRx);
            conn.addressValidated = true;

            // Reply flight in Handshake space.
            const B = struct {
                pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
                    try fe(gpa, payload, .{ .crypto = .{ .offset = 0, .data = TestDriverCtx.serverHello } });
                }
            };
            try conn.sendFrames(.handshake, B.build, nowMs);

            // Also install app-space keys and confirm the handshake.
            const appBase = crypto.deriveSecret(t, "quic ap");
            try conn.installKeys(.application, appBase, appBase);
            const D = struct {
                pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
                    try fe(gpa, payload, .handshakeDone);
                }
            };
            try conn.sendFrames(.application, D.build, nowMs);
        }

        // Client-side driver: emit flight, preinstall HS keys symmetrically.
        fn clientStart(ctx: ?*anyopaque, conn: *Connection, nowMs: u64) Error!void {
            _ = ctx;
            try conn.installInitialKeys();
            const t = TestDriverCtx.transcript();
            const cliTx = crypto.deriveSecret(t, "client in");
            const cliRx = crypto.deriveSecret(t, "server in");
            try conn.installKeys(.handshake, cliTx, cliRx);
            try conn.installKeys(.application, cliRx, cliRx); // mirrored below

            const B = struct {
                pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
                    try fe(gpa, payload, .{ .crypto = .{ .offset = 0, .data = TestDriverCtx.clientHello } });
                }
            };
            try conn.sendFrames(.initial, B.build, nowMs);
        }

        fn clientOnData(ctx: ?*anyopaque, conn: *Connection, data: []const u8, _: u64) Error!void {
            _ = ctx;
            if (std.mem.eql(u8, data, TestDriverCtx.serverHello)) {
                // App keys arrive mirrored from server's choice.
                const t = TestDriverCtx.transcript();
                const appBase = crypto.deriveSecret(t, "quic ap");
                conn.installKeys(.application, appBase, appBase) catch return Error.TlsDriverFailed;
            }
        }
    };

    var serverRole: Role = .server;
    server.tls = .{ .ctx = &serverRole, .onData = Hs.serverOnData };
    client.tls = .{ .start = Hs.clientStart, .onData = Hs.clientOnData };

    // Client begins: produces Initial datagram.
    try client.startHandshake(50);
    const cOut = try client.takeOutput(a);
    defer a.free(cOut);
    try std.testing.expect(cOut.len >= 64);

    // Server accepts based on the DCID the client used.
    try server.acceptInitial(client.dcid[0..8], client.scid[0..8], 0x00000001);
    try server.receiveDatagram(cOut, 100);

    // Server produced Handshake + Application responses.
    const sOut = try server.takeOutput(a);
    defer a.free(sOut);
    try std.testing.expect(sOut.len > 64);

    // Client consumes server flight -> installs app keys -> established.
    client.receiveDatagram(sOut[0..], 200) catch |e| {
        return e;
    };
    try std.testing.expectEqual(State.established, client.state);

    // Exchange application STREAM data over 1-RTT (short header).
    const StreamSink = struct {
        var got: [64]u8 = undefined;
        var gotLen: usize = 0;
        fn onStream(_: ?*anyopaque, sid: u64, data: []const u8, fin: bool) void {
            _ = sid;
            _ = fin;
            @memcpy(got[gotLen..][0..data.len], data);
            gotLen += data.len;
        }
        fn onClose(_: ?*anyopaque, e: u64, reason: []const u8) void {
            _ = e;
            _ = reason;
        }
    };
    server.cbs = .{ .onStreamData = StreamSink.onStream };

    const SB = struct {
        pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
            try fe(gpa, payload, .{ .stream = .{ .id = 0, .offset = 0, .data = "ping-over-quic", .fin = false } });
        }
    };
    try client.sendFrames(.application, SB.build, 300);
    const c2 = try client.takeOutput(a);
    defer a.free(c2);
    try std.testing.expect(c2.len < 120); // short header packet is compact

    try server.receiveDatagram(c2, 400);
    try std.testing.expectEqualStrings("ping-over-quic", StreamSink.got[0..StreamSink.gotLen]);
}

// TLS-in-QUIC integration: the TLS 1.3 engine drives both ends
// through CRYPTO frames, with QUIC packet keys derived from the live
// handshake via tls/quicTls.zig (RFC 9001 Section 7). Packet protection
// (AEAD + header protection) applies throughout; a forged or reordered
// byte fails packet authentication or Finished verification instead of
// silently passing.
//
// Honest scope: server authentication here is key-continuity (the client
// verifies the server Finished MAC over the shared transcript, which
// proves both sides agree on every handshake byte and the ECDHE secret).
// X.509 chain validation against a trust store stays policy-level (see
// protocols/tls/verify.zig); the server flight carries an empty
// certificate list and an ECDSA signature from a deterministic test key.

const TlsHandshakeDriver = struct {
    engine: tlsEngine.Engine,
    /// Our own flight bytes (client: ClientHello; server: SH..Fin).
    flight: std.ArrayList(u8) = .empty,
    /// Accumulated inbound CRYPTO bytes for our space.
    incoming: std.ArrayList(u8) = .empty,
    /// Full peer flight retained for transcript binding + comparison.
    peerFlight: std.ArrayList(u8) = .empty,
    /// RFC 9001 chain point agreed with the peer (for test asserts).
    shared: ?[32]u8 = null,
    hsSecret: ?[32]u8 = null,
    flightDone: bool = false,
    sec1: [39]u8 = @splat(0),

    fn hashConcat(parts: []const []const u8) [32]u8 {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        for (parts) |p| h.update(p);
        var out: [32]u8 = undefined;
        h.final(&out);
        return out;
    }

    /// Drains queued CRYPTO bytes into packet(s) on the given space.
    fn sendQueued(conn: *Connection, kind: SpaceKind, nowMs: u64) Error!void {
        const B = struct {
            var target: ?*Connection = null;
            var skind: SpaceKind = .initial;
            pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
                const c = target orelse return;
                while (c.takeCrypto(skind, 1200)) |chunk| {
                    try fe(gpa, payload, .{ .crypto = .{ .offset = chunk.offset, .data = chunk.data } });
                    _ = c.consumeCrypto(skind, chunk.data.len);
                }
            }
        };
        if (conn.takeCrypto(kind, 1) == null) return;
        B.target = conn;
        B.skind = kind;
        try conn.sendFrames(kind, B.build, nowMs);
    }

    fn clientStart(ctx: ?*anyopaque, conn: *Connection, nowMs: u64) Error!void {
        const d: *TlsHandshakeDriver = @ptrCast(@alignCast(ctx.?));
        const ch = d.engine.produceClientHello(&.{"h2"}, &.{}, null, null) catch return Error.TlsDriverFailed;
        defer conn.allocator.free(ch);
        d.flight.appendSlice(conn.allocator, ch) catch return Error.OutOfMemory;
        _ = try conn.queueCrypto(.initial, ch);
        try sendQueued(conn, .initial, nowMs);
    }

    /// Consumes one complete handshake record from the front of `buf`.
    /// Returns the record (type + full message) or null when incomplete.
    fn takeRecord(buf: *std.ArrayList(u8)) ?struct { kind: u8, msg: []const u8 } {
        if (buf.items.len < 4) return null;
        const bodyLen: usize = (@as(usize, buf.items[1]) << 16) | (@as(usize, buf.items[2]) << 8) | buf.items[3];
        if (buf.items.len < 4 + bodyLen) return null;
        return .{ .kind = buf.items[0], .msg = buf.items[0 .. 4 + bodyLen] };
    }

    fn dropFront(buf: *std.ArrayList(u8), a: Allocator, n: usize) void {
        buf.replaceRange(a, 0, n, &.{}) catch {};
    }

    fn serverOnData(ctx: ?*anyopaque, conn: *Connection, data: []const u8, nowMs: u64) Error!void {
        const d: *TlsHandshakeDriver = @ptrCast(@alignCast(ctx.?));
        if (d.flightDone) return;
        d.incoming.appendSlice(conn.allocator, data) catch return Error.OutOfMemory;
        const rec = takeRecord(&d.incoming) orelse return;
        if (rec.kind != @intFromEnum(ths.HandshakeType.client_hello)) return Error.ProtocolViolation;
        const chMsg = rec.msg;
        d.engine.processClientHello(chMsg) catch return Error.TlsDriverFailed;
        var flight = d.engine.produceServerFlight(chMsg[4..], "", &d.sec1, &.{}, &.{}, null) catch return Error.TlsDriverFailed;
        defer flight.deinit(conn.allocator);

        d.flight.appendSlice(conn.allocator, flight.serverHello) catch return Error.OutOfMemory;
        d.flight.appendSlice(conn.allocator, flight.encryptedExtensions) catch return Error.OutOfMemory;
        d.flight.appendSlice(conn.allocator, flight.certificate) catch return Error.OutOfMemory;
        d.flight.appendSlice(conn.allocator, flight.certificateVerify) catch return Error.OutOfMemory;
        d.flight.appendSlice(conn.allocator, flight.finished) catch return Error.OutOfMemory;

        const shared = d.engine.sharedSecret32() orelse return Error.TlsDriverFailed;
        d.shared = shared;
        const chSh = hashConcat(&.{ chMsg, flight.serverHello });
        const hs = qtls.handshakeKeys(shared, chSh, conn.version);
        d.hsSecret = hs.hsSecret;
        // LevelKeys secrets are client-oriented (tx = client); mirror them.
        try conn.installKeys(.handshake, hs.keys.rxSecret, hs.keys.txSecret);

        // Bootstrap (RFC 9001 Section 4.1 pattern): ServerHello leaves in
        // an Initial packet so the peer can open it with Initial keys and
        // derive Handshake keys; EE..Finished follow in Handshake packets.
        _ = try conn.queueCrypto(.initial, flight.serverHello);
        try sendQueued(conn, .initial, nowMs);
        _ = try conn.queueCrypto(.handshake, flight.encryptedExtensions);
        _ = try conn.queueCrypto(.handshake, flight.certificate);
        _ = try conn.queueCrypto(.handshake, flight.certificateVerify);
        _ = try conn.queueCrypto(.handshake, flight.finished);
        try sendQueued(conn, .handshake, nowMs);

        const chSf = hashConcat(&.{ chMsg, d.flight.items });
        const ap = qtls.applicationKeys(hs.hsSecret, chSf, conn.version);
        try conn.installKeys(.application, ap.keys.rxSecret, ap.keys.txSecret);

        // Loopback simplification (documented): an authentic ClientHello
        // validates return routability, so no Retry token round trip.
        // Production deployments must gate amplification on Retry/token.
        conn.addressValidated = true;
        const DoneB = struct {
            pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
                try fe(gpa, payload, .handshakeDone);
            }
        };
        try conn.sendFrames(.application, DoneB.build, nowMs);
        d.flightDone = true;
    }

    fn clientOnData(ctx: ?*anyopaque, conn: *Connection, data: []const u8, _: u64) Error!void {
        const d: *TlsHandshakeDriver = @ptrCast(@alignCast(ctx.?));
        d.incoming.appendSlice(conn.allocator, data) catch return Error.OutOfMemory;
        d.peerFlight.appendSlice(conn.allocator, data) catch return Error.OutOfMemory;
        while (takeRecord(&d.incoming)) |rec| {
            switch (rec.kind) {
                @intFromEnum(ths.HandshakeType.server_hello) => {
                    d.engine.processServerHello(rec.msg) catch return Error.TlsDriverFailed;
                    const shared = d.engine.sharedSecret32() orelse return Error.TlsDriverFailed;
                    d.shared = shared;
                    const chSh = hashConcat(&.{ d.flight.items, rec.msg });
                    const hs = qtls.handshakeKeys(shared, chSh, conn.version);
                    d.hsSecret = hs.hsSecret;
                    try conn.installKeys(.handshake, hs.keys.txSecret, hs.keys.rxSecret);
                    conn.discardInitialKeys();
                },
                @intFromEnum(ths.HandshakeType.encrypted_extensions) => {
                    d.engine.processEncryptedExtensions(rec.msg) catch return Error.TlsDriverFailed;
                },
                @intFromEnum(ths.HandshakeType.certificate) => {
                    d.engine.processCertificate(rec.msg) catch return Error.TlsDriverFailed;
                },
                @intFromEnum(ths.HandshakeType.certificate_verify) => {
                    d.engine.processCertificateVerify(rec.msg) catch return Error.TlsDriverFailed;
                },
                @intFromEnum(ths.HandshakeType.finished) => {
                    // HMAC over the shared transcript: proves both sides
                    // agree on every handshake byte before 1-RTT starts.
                    d.engine.processFinished(rec.msg) catch return Error.TlsDriverFailed;
                    const hsSecret = d.hsSecret orelse return Error.TlsDriverFailed;
                    const chSf = hashConcat(&.{ d.flight.items, d.peerFlight.items });
                    const ap = qtls.applicationKeys(hsSecret, chSf, conn.version);
                    try conn.installKeys(.application, ap.keys.txSecret, ap.keys.rxSecret);
                },
                else => return Error.ProtocolViolation,
            }
            dropFront(&d.incoming, conn.allocator, rec.msg.len);
        }
    }
};

/// Runs a complete TLS 1.3 handshake between two QUIC Connections through
/// the TlsHandshakeDriver: Initial + Handshake + 1-RTT keys installed on
/// both ends, server handshakeDone sent. Shared by the QUIC/TLS and
/// HTTP/3 loopback tests so the handshake pump has one definition.
fn runTlsHandshake(
    a: Allocator,
    client: *Connection,
    server: *Connection,
    cliD: *TlsHandshakeDriver,
    srvD: *TlsHandshakeDriver,
) !void {
    // Deterministic P-256 signing identity (same construction as the
    // engine unit test): ECDSA signatures without PKI involvement.
    const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const ecKp = try EcdsaP256.KeyPair.generateDeterministic(@as([32]u8, @splat(0x42)));
    const ecSec = ecKp.secret_key.toBytes();
    var sec1: [39]u8 = undefined;
    sec1[0] = 0x30;
    sec1[1] = 0x25;
    sec1[2] = 0x02;
    sec1[3] = 0x01;
    sec1[4] = 0x01;
    sec1[5] = 0x04;
    sec1[6] = 0x20;
    @memcpy(sec1[7..], &ecSec);
    srvD.sec1 = sec1;

    client.tls = .{ .ctx = cliD, .start = TlsHandshakeDriver.clientStart, .onData = TlsHandshakeDriver.clientOnData };
    server.tls = .{ .ctx = srvD, .onData = TlsHandshakeDriver.serverOnData };

    try client.startHandshake(50);
    const c0 = try client.takeOutput(a);
    defer a.free(c0);
    try std.testing.expect(c0.len >= 64);

    try server.acceptInitial(client.dcid[0..8], client.scid[0..8], 0x00000001);
    try server.receiveDatagram(c0, 100);

    const s0 = try server.takeOutput(a);
    defer a.free(s0);
    try std.testing.expect(s0.len > 64);
    try client.receiveDatagram(s0, 200);
}

test "quic carries TLS 1.3 handshake end to end" {
    const a = std.testing.allocator;

    var cliD = TlsHandshakeDriver{ .engine = tlsEngine.Engine.initClient(std.Io.Threaded.global_single_threaded.io(), a, .{}) };
    defer cliD.flight.deinit(a);
    defer cliD.incoming.deinit(a);
    defer cliD.peerFlight.deinit(a);
    var srvD = TlsHandshakeDriver{ .engine = tlsEngine.Engine.initServer(std.Io.Threaded.global_single_threaded.io(), a, .{}) };
    defer srvD.flight.deinit(a);
    defer srvD.incoming.deinit(a);
    defer srvD.peerFlight.deinit(a);

    var client = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer client.deinit();
    var server = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
    defer server.deinit();

    try runTlsHandshake(a, client, server, &cliD, &srvD);

    // The server saw the exact ClientHello bytes the client sent.
    try std.testing.expectEqualSlices(u8, cliD.flight.items, srvD.incoming.items);
    // The client saw the exact server flight bytes.
    try std.testing.expectEqualSlices(u8, srvD.flight.items, cliD.peerFlight.items);

    // ECDHE agreement: both engines derived the same secret.
    try std.testing.expectEqualSlices(u8, &cliD.shared.?, &srvD.shared.?);
    // Engine key schedule matches the independent RFC 9001 chain.
    try std.testing.expectEqualSlices(u8, &cliD.engine.handshakeSecret.?, &cliD.hsSecret.?);
    try std.testing.expectEqualSlices(u8, &srvD.engine.handshakeSecret.?, &srvD.hsSecret.?);
    // Transcripts agree bit-for-bit (Finished HMAC already enforced it).
    var cTr = cliD.engine.transcript;
    var sTr = srvD.engine.transcript;
    try std.testing.expectEqualSlices(u8, &cTr.finish(), &sTr.finish());

    try std.testing.expectEqual(tlsEngine.Engine.State.handshakeComplete, cliD.engine.state);
    try std.testing.expectEqual(tlsEngine.Engine.State.serverFinishedSent, srvD.engine.state);
    try std.testing.expect(cliD.engine.apKeys != null);
    try std.testing.expect(srvD.engine.apKeys != null);
    try std.testing.expectEqual(State.established, client.state);

    // 1-RTT STREAM data under keys derived from the live handshake.
    const GotSink = struct {
        var got: [64]u8 = undefined;
        var gotLen: usize = 0;
        fn onStream(_: ?*anyopaque, sid: u64, data: []const u8, fin: bool) void {
            _ = sid;
            _ = fin;
            @memcpy(got[gotLen..][0..data.len], data);
            gotLen += data.len;
        }
    };
    client.cbs = .{ .onStreamData = GotSink.onStream };
    const SB = struct {
        pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
            try fe(gpa, payload, .{ .stream = .{ .id = 1, .offset = 0, .data = "tls-bound-stream", .fin = false } });
        }
    };
    try server.sendFrames(.application, SB.build, 300);
    const s1 = try server.takeOutput(a);
    defer a.free(s1);
    try client.receiveDatagram(s1, 400);
    try std.testing.expectEqualStrings("tls-bound-stream", GotSink.got[0..GotSink.gotLen]);
}

/// Moves one datagram from `from` to `to` (loopback pipe for tests).
fn pumpH3(from: *Connection, to: *Connection, nowMs: u64) !void {
    const a = from.allocator;
    const out = try from.takeOutput(a);
    defer a.free(out);
    try to.receiveDatagram(out, nowMs);
}
/// Sends `bytes` as one QUIC STREAM frame on `sid` at `offset`.
fn sendH3Stream(conn: *Connection, sid: u64, offset: u64, bytes: []const u8, fin: bool, nowMs: u64) !void {
    const B = struct {
        var sId: u64 = 0;
        var sOff: u64 = 0;
        var sFin: bool = false;
        var sData: []const u8 = "";
        pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
            try fe(gpa, payload, .{ .stream = .{ .id = sId, .offset = sOff, .data = sData, .fin = sFin } });
        }
    };
    B.sId = sid;
    B.sOff = offset;
    B.sFin = fin;
    B.sData = bytes;
    try conn.sendFrames(.application, B.build, nowMs);
}

/// Direction-aware STREAM accumulator for the HTTP/3 loopback test.
const H3LoopSink = struct {
    var cliBufs: [8][2048]u8 = undefined;
    var cliLens: [8]usize = @splat(0);
    var cliFins: [8]bool = @splat(false);
    var cliSids: [8]u64 = @splat(std.math.maxInt(u64));
    var srvBufs: [8][2048]u8 = undefined;
    var srvLens: [8]usize = @splat(0);
    var srvFins: [8]bool = @splat(false);
    var srvSids: [8]u64 = @splat(std.math.maxInt(u64));

    fn reset() void {
        cliLens = @splat(0);
        cliFins = @splat(false);
        cliSids = @splat(std.math.maxInt(u64));
        srvLens = @splat(0);
        srvFins = @splat(false);
        srvSids = @splat(std.math.maxInt(u64));
    }

    fn slot(sids: *[8]u64, sid: u64) usize {
        var i: usize = 0;
        while (i < sids.len) : (i += 1) {
            if (sids.*[i] == sid) return i;
        }
        i = 0;
        while (i < sids.len) : (i += 1) {
            if (sids.*[i] == std.math.maxInt(u64)) {
                sids.*[i] = sid;
                return i;
            }
        }
        unreachable;
    }

    fn store(bufs: *[8][2048]u8, lens: *[8]usize, fins: *[8]bool, sids: *[8]u64, sid: u64, data: []const u8, fin: bool) void {
        const i = slot(sids, sid);
        std.debug.assert(lens.*[i] + data.len <= bufs.*[i].len);
        @memcpy(bufs.*[i][lens.*[i]..][0..data.len], data);
        lens.*[i] += data.len;
        if (fin) fins.*[i] = true;
    }

    fn onCliStream(_: ?*anyopaque, sid: u64, data: []const u8, fin: bool) void {
        store(&cliBufs, &cliLens, &cliFins, &cliSids, sid, data, fin);
    }

    fn onSrvStream(_: ?*anyopaque, sid: u64, data: []const u8, fin: bool) void {
        store(&srvBufs, &srvLens, &srvFins, &srvSids, sid, data, fin);
    }

    fn find(sids: *[8]u64, lens: *[8]usize, bufs: *[8][2048]u8, sid: u64) ?[]const u8 {
        for (sids.*, 0..) |s, i| if (s == sid) return bufs.*[i][0..lens.*[i]];
        return null;
    }

    fn cliBytes(sid: u64) ?[]const u8 {
        return find(&cliSids, &cliLens, &cliBufs, sid);
    }

    fn srvBytes(sid: u64) ?[]const u8 {
        return find(&srvSids, &srvLens, &srvBufs, sid);
    }
};

test "http3 request over quic loopback reaches handler and returns response" {
    const a = std.testing.allocator;
    H3LoopSink.reset();

    var cliD = TlsHandshakeDriver{ .engine = tlsEngine.Engine.initClient(std.Io.Threaded.global_single_threaded.io(), a, .{}) };
    defer cliD.flight.deinit(a);
    defer cliD.incoming.deinit(a);
    defer cliD.peerFlight.deinit(a);
    var srvD = TlsHandshakeDriver{ .engine = tlsEngine.Engine.initServer(std.Io.Threaded.global_single_threaded.io(), a, .{}) };
    defer srvD.flight.deinit(a);
    defer srvD.incoming.deinit(a);
    defer srvD.peerFlight.deinit(a);

    var client = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer client.deinit();
    var server = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
    defer server.deinit();
    client.cbs = .{ .onStreamData = H3LoopSink.onCliStream };
    server.cbs = .{ .onStreamData = H3LoopSink.onSrvStream };

    try runTlsHandshake(a, client, server, &cliD, &srvD);
    try std.testing.expectEqual(State.established, client.state);

    var cliH3 = h3conn.Connection.init(a, .client);
    defer cliH3.deinit();
    var srvH3 = h3conn.Connection.init(a, .server);
    defer srvH3.deinit();

    // 1. Control streams: SETTINGS both directions on uni streams 2 / 3.
    const cliCtl = try cliH3.buildControlStream();
    defer a.free(cliCtl);
    try sendH3Stream(client, 2, 0, cliCtl, false, 500);
    try pumpH3(client, server, 501);
    {
        const got = H3LoopSink.srvBytes(2).?;
        var off: usize = 0;
        try std.testing.expectEqual(h3conn.CONTROL_STREAM_TYPE, try varint.decode(got, &off));
        const fr = try h3frame.parseFrame(got, &off);
        try std.testing.expectEqual(@as(u64, 0x4), fr.frameType);
        const entries = try h3frame.parseSettingsPayload(fr.payload, a);
        defer a.free(entries);
        try srvH3.processPeerSettings(entries);
        try std.testing.expect(srvH3.settingsReceived);
    }
    const srvCtl = try srvH3.buildControlStream();
    defer a.free(srvCtl);
    try sendH3Stream(server, 3, 0, srvCtl, false, 502);
    try pumpH3(server, client, 503);
    {
        const got = H3LoopSink.cliBytes(3).?;
        var off: usize = 0;
        try std.testing.expectEqual(h3conn.CONTROL_STREAM_TYPE, try varint.decode(got, &off));
        const fr = try h3frame.parseFrame(got, &off);
        try std.testing.expectEqual(@as(u64, 0x4), fr.frameType);
        const entries = try h3frame.parseSettingsPayload(fr.payload, a);
        defer a.free(entries);
        try cliH3.processPeerSettings(entries);
        try std.testing.expect(cliH3.settingsReceived);
    }

    // 2. QPACK encoder/decoder uni streams carry their type prefixes.
    const cliEnc = try h3conn.buildQpackEncoderStreamPrefix(a);
    defer a.free(cliEnc);
    const cliDec = try h3conn.buildQpackDecoderStreamPrefix(a);
    defer a.free(cliDec);
    // Short-header packets carry no length prefix, so each datagram holds
    // exactly one of them: pump after every send.
    try sendH3Stream(client, 6, 0, cliEnc, false, 504);
    try pumpH3(client, server, 505);
    try sendH3Stream(client, 10, 0, cliDec, false, 506);
    try pumpH3(client, server, 507);
    {
        var off: usize = 0;
        try std.testing.expectEqual(h3frame.UniStreamType.qpackEncoder, try varint.decode(H3LoopSink.srvBytes(6).?, &off));
        off = 0;
        try std.testing.expectEqual(h3frame.UniStreamType.qpackDecoder, try varint.decode(H3LoopSink.srvBytes(10).?, &off));
    }

    // 3. Request 1: GET /hello on client bidi stream 0.
    var cliQenc = h3qpack.Encoder.init(a);
    defer cliQenc.deinit();
    var rs = h3conn.RequestStream{ .id = 0, .allocator = a, .qpack = &cliQenc };
    const reqHead = try rs.buildRequestHeaders("GET", "https", "example.com", "/hello", &.{});
    defer a.free(reqHead);
    try sendH3Stream(client, 0, 0, reqHead, true, 508);
    try pumpH3(client, server, 509);

    // Server decodes HEADERS, dispatches by :path, and responds.
    const Handler = struct {
        fn route(path: []const u8) struct { status: u16, body: []const u8 } {
            if (std.mem.eql(u8, path, "/hello")) return .{ .status = 200, .body = "hello-h3" };
            return .{ .status = 404, .body = "not-found" };
        }
    };
    var respStatus: u16 = 0;
    var respBody: []const u8 = "";
    {
        const got = H3LoopSink.srvBytes(0).?;
        var off: usize = 0;
        const fr = try h3frame.parseFrame(got, &off);
        try std.testing.expectEqual(@as(u64, 0x1), fr.frameType);
        const fields = try srvH3.qdec.decodeSectionCounted(fr.payload, 0, null);
        defer srvH3.qdec.freeFields(fields);
        var path: []const u8 = "";
        var method: []const u8 = "";
        for (fields) |f| {
            if (std.mem.eql(u8, f.name, ":path")) {
                path = f.value;
            }
            if (std.mem.eql(u8, f.name, ":method")) {
                method = f.value;
            }
        }
        try std.testing.expectEqualStrings("GET", method);
        const r = Handler.route(path);
        var srvQenc = h3qpack.Encoder.init(a);
        defer srvQenc.deinit();
        var srs = h3conn.RequestStream{ .id = 0, .allocator = a, .qpack = &srvQenc };
        const respHead = try srs.buildResponseHeaders(r.status, &.{});
        defer a.free(respHead);
        const respData = try srs.buildData(r.body);
        defer a.free(respData);
        var respWire = std.ArrayList(u8).empty;
        defer respWire.deinit(a);
        try respWire.appendSlice(a, respHead);
        try respWire.appendSlice(a, respData);
        try sendH3Stream(server, 0, 0, respWire.items, true, 510);
    }
    try pumpH3(server, client, 511);
    {
        const got = H3LoopSink.cliBytes(0).?;
        var off: usize = 0;
        while (off < got.len) {
            const fr = try h3frame.parseFrame(got, &off);
            if (fr.frameType == 0x1) {
                const fields = try cliH3.qdec.decodeSectionCounted(fr.payload, 0, null);
                defer cliH3.qdec.freeFields(fields);
                for (fields) |f| {
                    if (std.mem.eql(u8, f.name, ":status")) {
                        respStatus = try std.fmt.parseInt(u16, f.value, 10);
                    }
                }
            } else if (fr.frameType == 0x0) {
                respBody = fr.payload;
            }
        }
    }
    try std.testing.expectEqual(@as(u16, 200), respStatus);
    try std.testing.expectEqualStrings("hello-h3", respBody);

    // 4. Request 2 on a fresh stream proves multiplexing + dispatch miss.
    var cliQenc2 = h3qpack.Encoder.init(a);
    defer cliQenc2.deinit();
    var rs2 = h3conn.RequestStream{ .id = 4, .allocator = a, .qpack = &cliQenc2 };
    const req2 = try rs2.buildRequestHeaders("GET", "https", "example.com", "/missing", &.{});
    defer a.free(req2);
    try sendH3Stream(client, 4, 0, req2, true, 512);
    try pumpH3(client, server, 513);
    {
        const got = H3LoopSink.srvBytes(4).?;
        var off: usize = 0;
        const fr = try h3frame.parseFrame(got, &off);
        const fields = try srvH3.qdec.decodeSectionCounted(fr.payload, 0, null);
        defer srvH3.qdec.freeFields(fields);
        var path: []const u8 = "";
        for (fields) |f| {
            if (std.mem.eql(u8, f.name, ":path")) {
                path = f.value;
            }
        }
        const r = Handler.route(path);
        try std.testing.expectEqual(@as(u16, 404), r.status);
        try std.testing.expectEqualStrings("not-found", r.body);
    }

    // 5. Graceful shutdown: GOAWAY on the server control stream.
    var idbuf: [8]u8 = undefined;
    const idlen = try varint.encode(&idbuf, 4);
    var go: [32]u8 = undefined;
    const ghlen = try h3frame.encodeFrameHeader(go[0..], 0x7, @intCast(idlen));
    @memcpy(go[ghlen..][0..idlen], idbuf[0..idlen]);
    const srvCtlLen = srvCtl.len;
    try sendH3Stream(server, 3, srvCtlLen, go[0 .. ghlen + idlen], true, 514);
    try pumpH3(server, client, 515);
    {
        const got = H3LoopSink.cliBytes(3).?;
        // Skip the stream-type prefix + SETTINGS already verified above.
        var prefixOff: usize = 0;
        _ = try varint.decode(got, &prefixOff);
        var fOff = prefixOff;
        _ = try h3frame.parseFrame(got, &fOff);
        const fr = try h3frame.parseFrame(got, &fOff);
        try std.testing.expectEqual(@as(u64, 0x7), fr.frameType);
        var idOff: usize = 0;
        try std.testing.expectEqual(@as(u64, 4), try varint.decode(fr.payload, &idOff));
    }
}

test "crypto transmit queue preserves offsets across partial drains" {
    const a = std.testing.allocator;
    var conn = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer conn.deinit();

    try std.testing.expectEqual(@as(u64, 0), try conn.queueCrypto(.initial, "client-hello"));
    try std.testing.expectEqual(@as(u64, 12), try conn.queueCrypto(.initial, "-tail"));

    const first = conn.takeCrypto(.initial, 6).?;
    try std.testing.expectEqual(@as(u64, 0), first.offset);
    try std.testing.expectEqualStrings("client", first.data);
    try std.testing.expect(conn.consumeCrypto(.initial, first.data.len));

    const second = conn.takeCrypto(.initial, 64).?;
    try std.testing.expectEqual(@as(u64, 6), second.offset);
    try std.testing.expectEqualStrings("-hello-tail", second.data);
    try std.testing.expect(conn.consumeCrypto(.initial, second.data.len));
    var huge: [1501]u8 = undefined;
    try std.testing.expectError(Error.BufferTooSmall, conn.queueCrypto(.initial, &huge));
}

test "crypto receive reassembles reordered and overlapping segments" {
    const a = std.testing.allocator;
    var conn = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer conn.deinit();

    try conn.receiveCrypto(.initial, 5, " world", 100);
    try std.testing.expectEqual(@as(u64, 0), conn.cryptoRecvOff[0]);
    try conn.receiveCrypto(.initial, 0, "hello", 101);
    try std.testing.expectEqual(@as(u64, 11), conn.cryptoRecvOff[0]);
    try std.testing.expectEqualStrings("hello world", conn.cryptoBuf[0].items);
    try conn.receiveCrypto(.initial, 3, "lo world", 102);
    try std.testing.expectEqual(@as(u64, 11), conn.cryptoRecvOff[0]);
}

// Control-plane send APIs: queued frames drain into packets, resets
// route per-stream, and flow-control windows gate sends while
// DATA_BLOCKED-style signals raise them immediately on both ends.

const CtlPair = struct {
    client: *Connection,
    server: *Connection,

    fn init(a: Allocator) !CtlPair {
        const client = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
        errdefer client.deinit();
        const server = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
        errdefer server.deinit();
        // Mirrored 1-RTT secrets (same loopback convention as the
        // handshake tests).
        const secret = @as([32]u8, @splat(0xA5));
        try client.installKeys(.application, secret, secret);
        try server.installKeys(.application, secret, secret);
        server.addressValidated = true;
        // Each side must address the other's issued connection ID. Short
        // header packets are checked against it now (RFC 9000 section 5.3),
        // so skipping this no longer works.
        @memcpy(server.dcid[0..client.scidLen], client.scid[0..client.scidLen]);
        server.dcidLen = client.scidLen;
        @memcpy(client.dcid[0..server.scidLen], server.scid[0..server.scidLen]);
        client.dcidLen = server.scidLen;
        return .{ .client = client, .server = server };
    }

    fn deinit(self: *CtlPair) void {
        self.client.deinit();
        self.server.deinit();
    }

    fn pumpCS(self: *CtlPair, a: Allocator) !void {
        const out = try self.client.takeOutput(a);
        defer a.free(out);
        try self.server.receiveDatagram(out, 900);
    }

    fn pumpSC(self: *CtlPair, a: Allocator) !void {
        const out = try self.server.takeOutput(a);
        defer a.free(out);
        try self.client.receiveDatagram(out, 901);
    }
};

const CtlRec = struct {
    resetSid: ?u64 = null,
    resetCode: u64 = 0,
    stopSid: ?u64 = null,
    stopCode: u64 = 0,
    closeCode: ?u64 = null,
    closeReasonBuf: [64]u8 = undefined,
    closeReasonLen: usize = 0,
    closeReason: []const u8 = "",

    fn cbs(self: *CtlRec) Callbacks {
        return .{
            .ctx = self,
            .onStreamReset = onReset,
            .onStopSending = onStop,
            .onClose = onClose,
        };
    }
    fn onReset(ctx: ?*anyopaque, sid: u64, code: u64) void {
        const r: *CtlRec = @ptrCast(@alignCast(ctx.?));
        r.resetSid = sid;
        r.resetCode = code;
    }
    fn onStop(ctx: ?*anyopaque, sid: u64, code: u64) void {
        const r: *CtlRec = @ptrCast(@alignCast(ctx.?));
        r.stopSid = sid;
        r.stopCode = code;
    }
    fn onClose(ctx: ?*anyopaque, code: u64, reason: []const u8) void {
        const r: *CtlRec = @ptrCast(@alignCast(ctx.?));
        r.closeCode = code;
        // The reason borrows packet plaintext: copy before return.
        const n = @min(reason.len, r.closeReasonBuf.len);
        @memcpy(r.closeReasonBuf[0..n], reason[0..n]);
        r.closeReasonLen = n;
        r.closeReason = r.closeReasonBuf[0..n];
    }
};

test "control queue drains into next packet and applies remotely" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();

    try pair.client.queueControlFrame(.{ .maxData = .{ .maximum = 2 << 20 } });
    try std.testing.expectEqual(@as(usize, 1), pair.client.queuedControl.items.len);
    const Empty = struct {
        pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
            _ = gpa;
            _ = payload;
        }
    };
    try pair.client.sendFrames(.application, Empty.build, 100);
    try std.testing.expectEqual(@as(usize, 0), pair.client.queuedControl.items.len);
    try pair.pumpCS(a);
    try std.testing.expectEqual(@as(u64, 2 << 20), pair.server.maxDataRemote);
}

test "stop sending triggers immediate reset reply" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    var crec = CtlRec{};
    var srec = CtlRec{};
    pair.client.cbs = crec.cbs();
    pair.server.cbs = srec.cbs();

    try pair.client.sendStopSending(4, 0x100, 100);
    try pair.pumpCS(a);
    try std.testing.expectEqual(@as(?u64, 4), srec.stopSid);
    try std.testing.expectEqual(@as(u64, 0x100), srec.stopCode);
    // The server answered with RESET_STREAM in the same exchange.
    try pair.pumpSC(a);
    try std.testing.expectEqual(@as(?u64, 4), crec.resetSid);
    try std.testing.expectEqual(@as(u64, 0x100), crec.resetCode);
    try std.testing.expect(crec.closeCode == null);
}

test "reset routes to stream callback and stream state, not close" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    var srec = CtlRec{};
    pair.server.cbs = srec.cbs();

    // Open stream 0 first so reset state has a stream to mark.
    try pair.client.sendStreamChecked(0, 0, "hello", false, 100);
    try pair.pumpCS(a);
    try pair.client.sendResetStream(0, 0x10C, 5, 101);
    try pair.pumpCS(a);
    try std.testing.expectEqual(@as(?u64, 0), srec.resetSid);
    try std.testing.expectEqual(@as(u64, 0x10C), srec.resetCode);
    try std.testing.expect(srec.closeCode == null);
    const st = pair.server.streams.get(0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?u64, 0x10C), st.resetError);
}

test "send stream checked gates windows and accounts once" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    const data = @as([100]u8, @splat(0xAB));

    try pair.client.sendStreamChecked(0, 0, &data, false, 100);
    try std.testing.expectEqual(@as(u64, 100), pair.client.dataSent);
    try std.testing.expectEqual(@as(u64, 100), pair.client.sendStreamEnd.get(0).?);
    // Resending the same range does not consume window twice.
    try pair.client.sendStreamChecked(0, 0, &data, false, 101);
    try std.testing.expectEqual(@as(u64, 100), pair.client.dataSent);

    pair.client.maxDataRemote = 50;
    try std.testing.expectError(Error.SendBlocked, pair.client.sendStreamChecked(4, 0, &data, false, 102));
    pair.client.maxDataRemote = 1 << 20;
    try pair.client.maxStreamData.put(std.testing.allocator, 4, 10);
    try std.testing.expectError(Error.SendBlocked, pair.client.sendStreamChecked(4, 0, &data, false, 103));
    try pair.client.maxStreamData.put(std.testing.allocator, 4, 1 << 20);
    try pair.client.sendStreamChecked(4, 0, &data, false, 104);
    try std.testing.expectEqual(@as(u64, 200), pair.client.dataSent);
}

test "data blocked raises window immediately on both ends" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();

    try pair.client.queueControlFrame(.{ .dataBlocked = .{ .limit = 1 << 20 } });
    try pair.client.flushControl(.application, 100);
    try pair.pumpCS(a);
    try std.testing.expectEqual(@as(u64, 2 << 20), pair.server.maxData);
    // The server answered with MAX_DATA without waiting for other sends.
    try pair.pumpSC(a);
    try std.testing.expectEqual(@as(u64, 2 << 20), pair.client.maxDataRemote);
}

test "receive flow control violation enforced" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    pair.server.maxData = 10;

    const data = @as([100]u8, @splat(0xCD));
    try pair.client.sendStreamChecked(0, 0, &data, false, 100);
    const out = try pair.client.takeOutput(a);
    defer a.free(out);
    try std.testing.expectError(Error.FlowControlViolation, pair.server.receiveDatagram(out, 101));
}

test "connection close roundtrip carries code and reason" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    var srec = CtlRec{};
    pair.server.cbs = srec.cbs();

    try pair.client.sendConnectionClose(0x100, "going away", true, 100);
    try pair.pumpCS(a);
    try std.testing.expectEqual(State.draining, pair.server.state);
    try std.testing.expectEqual(@as(?u64, 0x100), srec.closeCode);
    try std.testing.expectEqualStrings("going away", srec.closeReason);
}

test "stream data blocked raises the stream window" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();

    const data = @as([10]u8, @splat(0xEF));
    try pair.client.sendStreamChecked(0, 0, &data, false, 100);
    try pair.pumpCS(a);
    const st = pair.server.streams.get(0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 65535), st.recvMaxOffset);

    try pair.client.queueControlFrame(.{ .streamDataBlocked = .{ .streamId = 0, .limit = 65535 } });
    try pair.client.flushControl(.application, 101);
    try pair.pumpCS(a);
    try std.testing.expectEqual(@as(u64, 131070), st.recvMaxOffset);
    try pair.pumpSC(a);
    try std.testing.expectEqual(@as(u64, 131070), pair.client.maxStreamData.get(0).?);
}

test "max streams bumps advertise higher limits" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();

    try pair.client.sendMaxStreams(true, 256, 100);
    try std.testing.expectEqual(@as(u64, 256), pair.client.maxStreamsBidiLocal);
    try pair.pumpCS(a);
    try std.testing.expectEqual(@as(u64, 256), pair.server.maxStreamsBidiRemote);
}

// Reliability (RFC 9002): ACK generation, duplicate suppression, RTT
// sampling, PTO probes, loss declaration with congestion response and
// retransmission, and congestion-window send gating.

const EmptyBuild = struct {
    pub fn build(gpa: Allocator, payload: *std.ArrayList(u8)) Error!void {
        _ = gpa;
        _ = payload;
    }
};

test "acks arm on second packet and roundtrip through peer" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    const d = @as([10]u8, @splat(0x11));

    try pair.client.sendStreamChecked(0, 0, &d, false, 100);
    try pair.pumpCS(a);
    try std.testing.expect(!pair.server.spaces[2].ackQueued);
    try pair.client.sendStreamChecked(0, 10, &d, false, 101);
    try pair.pumpCS(a);
    try std.testing.expect(pair.server.spaces[2].ackQueued);

    try std.testing.expect(pair.client.spaces[2].sent.items.len > 0);
    try std.testing.expect(pair.client.bytesInFlight > 0);
    try pair.server.sendFrames(.application, EmptyBuild.build, 102);
    try std.testing.expect(!pair.server.spaces[2].ackQueued);
    try pair.pumpSC(a);
    try std.testing.expectEqual(@as(usize, 0), pair.client.spaces[2].sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), pair.client.bytesInFlight);
}

test "duplicate packets drop without redelivery" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    const d = @as([10]u8, @splat(0x22));

    try pair.client.sendStreamChecked(0, 0, &d, false, 100);
    const out = try pair.client.takeOutput(a);
    defer a.free(out);
    try pair.server.receiveDatagram(out, 110);
    const recv1 = pair.server.dataReceived;
    const st = pair.server.streams.get(0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 10), st.recvOffset);
    // Same datagram again: dropped, no state change, no error.
    try pair.server.receiveDatagram(out, 120);
    try std.testing.expectEqual(recv1, pair.server.dataReceived);
    try std.testing.expectEqual(@as(u64, 10), st.recvOffset);
}

test "rtt samples use real send and ack timestamps" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    const d = @as([10]u8, @splat(0x33));

    try pair.client.sendStreamChecked(0, 0, &d, false, 100);
    {
        const out = try pair.client.takeOutput(a);
        defer a.free(out);
        try pair.server.receiveDatagram(out, 110);
    }
    try pair.client.sendStreamChecked(0, 10, &d, false, 101);
    {
        const out = try pair.client.takeOutput(a);
        defer a.free(out);
        try pair.server.receiveDatagram(out, 111);
    }
    try pair.server.sendFrames(.application, EmptyBuild.build, 112);
    {
        const out = try pair.server.takeOutput(a);
        defer a.free(out);
        try pair.client.receiveDatagram(out, 150);
    }
    // Largest newly acked is pn 1 sent at 101, acked at 150.
    try std.testing.expectEqual(@as(u64, 49), pair.client.recovery.rtt.minRttMs);
    try std.testing.expectEqual(@as(u64, 49), pair.client.recovery.rtt.smoothedRttMs);
}

test "pto probe retransmits unacked data for real delivery" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    const d = @as([10]u8, @splat(0x44));

    try pair.client.sendStreamChecked(0, 0, &d, false, 100);
    const orig = try pair.client.takeOutput(a);
    defer a.free(orig);
    // PTO (499ms on fresh RTT state) fires: probe goes out, count bumps.
    try pair.client.pollTimeouts(700);
    try std.testing.expectEqual(@as(u32, 1), pair.client.recovery.ptoCount);
    {
        const probe = try pair.client.takeOutput(a);
        defer a.free(probe);
        try std.testing.expect(probe.len > 0);
        try pair.server.receiveDatagram(probe, 701);
    }
    const st = pair.server.streams.get(0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 10), st.recvOffset);
    // The original arriving late is a duplicate: no redelivery.
    const before = pair.server.dataReceived;
    try pair.server.receiveDatagram(orig, 702);
    try std.testing.expectEqual(before, pair.server.dataReceived);
    try std.testing.expectEqual(@as(u64, 10), st.recvOffset);
}

test "loss declaration halves cwnd and retransmits for real delivery" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();

    var pkts: [5][]u8 = undefined;
    var i: usize = 0;
    while (i < 5) : (i += 1) {
        const one = @as([1]u8, @splat(@intCast(0x50 + i)));
        try pair.client.sendStreamChecked(0, i, &one, false, 100 + i);
        pkts[i] = try pair.client.takeOutput(a);
    }
    defer {
        for (pkts) |p| a.free(p);
    }
    // Deliver all but pn 3 (offsets are 1:1 with pns here).
    try pair.server.receiveDatagram(pkts[0], 110);
    try pair.server.receiveDatagram(pkts[1], 111);
    try pair.server.receiveDatagram(pkts[2], 112);
    try pair.server.receiveDatagram(pkts[4], 113);
    try pair.server.sendFrames(.application, EmptyBuild.build, 114);
    {
        const ack = try pair.server.takeOutput(a);
        defer a.free(ack);
        try pair.client.receiveDatagram(ack, 120);
    }
    // pn 3 unacked with largest 4: below packet threshold, time pending.
    try std.testing.expect(pair.client.spaces[2].lossTimeMs != null);
    const cwndBefore = pair.client.cc.cwnd;
    try pair.client.pollTimeouts(500);
    const cwndAfter = pair.client.cc.cwnd;
    try std.testing.expect(cwndAfter < cwndBefore);
    // The retransmit completes the stream byte range on the server.
    {
        const out = try pair.client.takeOutput(a);
        defer a.free(out);
        try std.testing.expect(out.len > 0);
        try pair.server.receiveDatagram(out, 501);
    }
    const st = pair.server.streams.get(0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 5), st.recvOffset);
}

test "send blocks when congestion window exhausted" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    const chunk = @as([500]u8, @splat(0xAA));
    var blockedAt: usize = 0;
    var i: usize = 0;
    while (i < 500) : (i += 1) {
        pair.client.sendStreamChecked(0, i * 500, &chunk, false, 100) catch |e| {
            try std.testing.expectEqual(Error.SendBlocked, e);
            blockedAt = i;
            break;
        };
    }
    try std.testing.expect(blockedAt > 0);
    try std.testing.expect(blockedAt < 500);
}

test "out of order receipt acks immediately" {
    const a = std.testing.allocator;
    var pair = try CtlPair.init(a);
    defer pair.deinit();
    const d = @as([10]u8, @splat(0x55));

    var outs: [6][]u8 = undefined;
    var i: usize = 0;
    while (i < 6) : (i += 1) {
        try pair.client.sendStreamChecked(0, i * 10, &d, false, 100 + i);
        outs[i] = try pair.client.takeOutput(a);
    }
    defer {
        for (outs) |p| a.free(p);
    }
    // pn 5 first: single packet, in order so far, no immediate ack.
    try pair.server.receiveDatagram(outs[5], 110);
    try std.testing.expect(!pair.server.spaces[2].ackQueued);
    // pn 3 arrives below the max seen: gap, ack immediately.
    try pair.server.receiveDatagram(outs[3], 111);
    try std.testing.expect(pair.server.spaces[2].ackQueued);
}

// Deterministic replay of a real aioquic Client Initial. The live interop
// harness reaches the same code, but through a socket, a pump thread and a
// server loop, so a failure there cannot be pinned to a line. This feeds the
// exact bytes aioquic sends and reports what the packet-protection path
// actually computes.
/// Counter TLS driver used by the aioquic replay test below.
const ReplayTlsCtx = struct {
    crypto_seen: usize = 0,
    fn start(c: ?*anyopaque, conn: *Connection, nowMs: u64) Error!void {
        _ = c;
        _ = conn;
        _ = nowMs;
    }
    fn onData(c: ?*anyopaque, conn: *Connection, data: []const u8, nowMs: u64) Error!void {
        _ = conn;
        _ = nowMs;
        const box: *ReplayTlsCtx = @ptrCast(@alignCast(c.?));
        box.crypto_seen += data.len;
    }
};

test "replay aioquic client initial" {
    const a = std.testing.allocator;
    var nctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer nctx.deinit();

    const bytes = @embedFile("testdata/aioquic_client_initial.bin");

    const parsed = packetMod.parseLongHeader(bytes) catch |e| {
        std.debug.print("REPLAY parse-err {s}\n", .{@errorName(e)});
        return error.ReplayFailed;
    };
    std.debug.print("REPLAY type={s} ver=0x{X} dcidLen={d} scidLen={d} tokLen={d} pnOff={d} len={d}\n", .{
        @tagName(parsed.header.type), parsed.header.version,
        parsed.header.dcid.len,       parsed.header.scid.len,
        parsed.header.token.len,      parsed.header.pnOffset,
        parsed.header.length,
    });

    var srv = try Connection.init(a, nctx.io, .server, .{});
    defer srv.deinit();
    try srv.acceptInitial(parsed.header.dcid, parsed.header.scid, parsed.header.version);

    // A no-op TLS driver: enough to prove the packet was decrypted and its
    // CRYPTO frame handed upwards. Without it the driver is null and the
    // receive path fails after a *successful* decryption, which reads as a
    // packet-protection failure and is not one.
    var tlsctx = ReplayTlsCtx{};
    srv.tls = .{ .ctx = &tlsctx, .start = ReplayTlsCtx.start, .onData = ReplayTlsCtx.onData };

    // A single ClientHello spans several CRYPTO frames and QUIC expects the
    // handshake to keep pumping, so a one-shot call is expected to end in a
    // driver error. What matters is that it got there: bytes decrypted and
    // handed upwards is the claim this test makes.
    srv.receiveDatagram(bytes, 100) catch |e| {
        std.debug.print("REPLAY stopped with {s} after {d} CRYPTO bytes\n", .{ @errorName(e), tlsctx.crypto_seen });
    };

    // The real assertion: the packet was authenticated and its payload was
    // delivered. A decryption failure would deliver nothing and fail here.
    try std.testing.expect(tlsctx.crypto_seen > 0);
    try std.testing.expectEqual(@as(usize, 452), tlsctx.crypto_seen);
}

test "replay aioquic version 2 client initial" {
    // Same shape as the version 1 replay above, but the capture is a version 2
    // Initial (RFC 9369): the salt and the key labels differ from v1, so
    // decryption only succeeds if the version is threaded all the way into
    // Initial key derivation. A v1-only implementation authenticates nothing
    // here, which is the point of keeping this fixture.
    const a = std.testing.allocator;
    var nctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer nctx.deinit();

    const bytes = @embedFile("testdata/aioquic_v2_initial.bin");

    const parsed = packetMod.parseLongHeader(bytes) catch |e| {
        std.debug.print("REPLAY v2 parse-err {s}\n", .{@errorName(e)});
        return error.ReplayFailed;
    };
    try std.testing.expectEqual(@as(u32, 0x6B3343CF), parsed.header.version);

    var srv = try Connection.init(a, nctx.io, .server, .{});
    defer srv.deinit();
    try srv.acceptInitial(parsed.header.dcid, parsed.header.scid, parsed.header.version);

    var tlsctx = ReplayTlsCtx{};
    srv.tls = .{ .ctx = &tlsctx, .start = ReplayTlsCtx.start, .onData = ReplayTlsCtx.onData };

    srv.receiveDatagram(bytes, 100) catch |e| {
        std.debug.print("REPLAY v2 stopped with {s} after {d} CRYPTO bytes\n", .{ @errorName(e), tlsctx.crypto_seen });
    };

    // Authenticated and delivered: a wrong-version key derivation delivers 0.
    try std.testing.expect(tlsctx.crypto_seen > 0);
}

test "key update rotates 1-RTT keys and the peer follows the phase" {
    const a = std.testing.allocator;
    var ctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer ctx.deinit();

    var cli = try Connection.init(a, ctx.io, .client, .{});
    defer cli.deinit();
    var srv = try Connection.init(a, ctx.io, .server, .{});
    defer srv.deinit();

    const tx: [32]u8 = @splat(0xA1);
    const rx: [32]u8 = @splat(0xB2);
    try cli.installKeys(.application, tx, rx);
    try srv.installKeys(.application, rx, tx);

    // Both sides start in phase 0 with the keys they were installed with.
    try std.testing.expect(!cli.spaces[2].txKeyPhase);
    try std.testing.expectEqualSlices(u8, &tx, &cli.spaces[2].txSecret.?);

    // Rotating advances the secret with "quic ku", changes the derived keys,
    // and flips the phase bit that goes on the wire.
    const before = cli.spaces[2].txSecret.?;
    const beforeKey = cli.spaces[2].keysTx.?.key;
    try cli.initiateKeyUpdate();
    const after = cli.spaces[2].txSecret.?;
    try std.testing.expect(!std.mem.eql(u8, &before, &after));
    try std.testing.expectEqualSlices(u8, &crypto.nextApplicationSecret(before), after[0..]);
    try std.testing.expect(!std.mem.eql(u8, beforeKey[0..16], cli.spaces[2].keysTx.?.key[0..16]));
    try std.testing.expect(cli.spaces[2].txKeyPhase);

    // The receiver, still in phase 0, advances to meet it.
    try std.testing.expect(!srv.spaces[2].rxKeyPhase);
    try std.testing.expect(srv.advanceRxKeyPhase());
    try std.testing.expect(srv.spaces[2].rxKeyPhase);
    // Both ends now hold the same 1-RTT secret, from opposite directions.
    try std.testing.expectEqualSlices(u8, &cli.spaces[2].txSecret.?, &srv.spaces[2].rxSecret.?);

    // A second update returns to phase 0 and a further secret.
    try cli.initiateKeyUpdate();
    try std.testing.expect(!cli.spaces[2].txKeyPhase);
    try std.testing.expect(!std.mem.eql(u8, &after, &cli.spaces[2].txSecret.?));
}

test "a reordered packet from the previous key phase still decrypts" {
    const a = std.testing.allocator;
    var ctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer ctx.deinit();

    var cli = try Connection.init(a, ctx.io, .client, .{});
    defer cli.deinit();
    var srv = try Connection.init(a, ctx.io, .server, .{});
    defer srv.deinit();

    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    try srv.installKeys(.application, @splat(0xB2), @splat(0xA1));

    // A packet sealed under phase 0, held back while the peer updates.
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(a);
    frames.encode(&payload, a, .{ .ping = {} }) catch return;
    try cli.packetize(.application, &payload, 100);
    const datagram = try cli.takeOutput(a);
    defer a.free(datagram);

    try srv.receiveDatagram(datagram, 100);

    // The peer updates, so the held packet is now from the "wrong" phase.
    try cli.initiateKeyUpdate();
    _ = srv.advanceRxKeyPhase();
    try std.testing.expect(srv.spaces[2].rxKeyPhase);

    // Replaying it must not be dropped: the receive path falls back to the
    // previous keys when the candidate phase does not open the packet.
    // A duplicate is dropped by the ACK tracker; the point is that the
    // packet reaches the decrypt path at all rather than failing as an
    // unauthenticated packet.
    srv.receiveDatagram(datagram, 200) catch |e| switch (e) {
        error.AuthenticationFailed => return error.ReorderedPacketRejected,
        else => {},
    };
}

test "an unknown version is answered with version negotiation" {
    const a = std.testing.allocator;
    var ctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer ctx.deinit();

    var srv = try Connection.init(a, ctx.io, .server, .{});
    defer srv.deinit();

    // A long header with a version we do not speak. Layout mirrors a real
    // Initial: flag, version, dcid len, dcid, scid len, scid.
    const dcid = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const scid = [_]u8{ 9, 9, 9, 9, 9, 9, 9, 9 };
    var dgram: [64]u8 = undefined;
    dgram[0] = 0xC0;
    std.mem.writeInt(u32, dgram[1..5], 0x1A2A3A4A, .big); // unknown version
    dgram[5] = dcid.len;
    @memcpy(dgram[6..14], &dcid);
    dgram[14] = scid.len;
    @memcpy(dgram[15..23], &scid);

    // Ignored before, silently: the peer got nothing back at all.
    srv.receiveDatagram(dgram[0..23], 100) catch |e| switch (e) {
        error.ProtocolViolation => return error.UnexpectedRejection,
        else => {},
    };

    const out = srv.takeOutput(a) catch return;
    defer a.free(out);
    try std.testing.expect(out.len > 0);

    // What comes back is a VN naming the versions we speak, with the ids
    // swapped so the peer recognises the reply.
    try std.testing.expectEqual(@as(u8, 0x80), out[0]);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, out[1..5]);
    try std.testing.expectEqual(@as(u8, scid.len), out[5]);
    try std.testing.expectEqualSlices(u8, &scid, out[6..14]);

    // And the versions are ones the client can actually use.
    var sawV1 = false;
    var sawV2 = false;
    var pos: usize = 6 + scid.len;
    const dlen = out[pos];
    pos += 1 + dlen;
    while (pos + 4 <= out.len) : (pos += 4) {
        const v = std.mem.readInt(u32, out[pos..][0..4], .big);
        if (v == @intFromEnum(packetMod.Version.version1)) sawV1 = true;
        if (v == @intFromEnum(packetMod.Version.version2)) sawV2 = true;
    }
    try std.testing.expect(sawV1);
    try std.testing.expect(sawV2);
}

test "sends are capped by the peer's advertised max_udp_payload_size" {
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();

    // With no peer params the path MTU we assume is the limit, not our
    // buffer: we do not put 1500 bytes on a path we have not measured.
    try std.testing.expect(cli.peerParams == null);
    try std.testing.expectEqual(@as(usize, 1472), cli.maxSendDatagram());
    try std.testing.expect(cli.maxSendDatagram() < MAX_DATAGRAM);

    // A peer advertising the 1200-byte minimum must never see more, even
    // though our buffer would happily carry 1500.
    cli.peerParams = paramsMod.Params{ .maxUdpPayloadSize = 1200 };
    try std.testing.expectEqual(@as(usize, 1200), cli.maxSendDatagram());

    // Below the floor we believe for the path, so the peer wins.
    cli.peerParams = paramsMod.Params{ .maxUdpPayloadSize = 65527 };
    try std.testing.expectEqual(cli.pathMtu, cli.maxSendDatagram());
}

test "a write larger than one datagram is reported as blocked, not oversized" {
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    cli.peerParams = paramsMod.Params{ .maxUdpPayloadSize = 1200 };
    cli.state = .established;

    const big = @as([1400]u8, @splat(0x5A));
    // Larger than the peer accepts: the caller has to split it, which is the
    // same retry path a full congestion window already uses.
    try std.testing.expectError(
        Error.SendBlocked,
        cli.sendStreamChecked(0, 0, &big, false, 100),
    );

    // Within budget it goes through, and the offset advances.
    const fits: []const u8 = big[0..1000][0..];
    try cli.sendStreamChecked(0, 0, fits, false, 100);
    try std.testing.expectEqual(@as(u64, 1000), cli.sendStreamEnd.get(0).?);
}

test "a PATH_RESPONSE to our probe raises the path mtu, a stale one does not" {
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    // A peer willing to take 1500, while we start assuming 1472.
    cli.peerParams = paramsMod.Params{ .maxUdpPayloadSize = 1500 };
    try std.testing.expectEqual(@as(usize, 1472), cli.maxSendDatagram());

    // Without a probe in flight there is nothing to accept.
    cli.probeOutstanding = false;
    cli.probeTarget = 1500;
    cli.probeData = @splat(0x11);
    try cli.handlePathResponseForTest(@splat(0x11));
    try std.testing.expectEqual(@as(usize, 1472), cli.pathMtu);

    // Probe in flight, response for other data: still no change.
    cli.probeOutstanding = true;
    cli.probeData = @splat(0x22);
    try cli.handlePathResponseForTest(@splat(0x33));
    try std.testing.expectEqual(@as(usize, 1472), cli.pathMtu);
    try std.testing.expect(cli.probeOutstanding);

    // The matching response is the proof we were waiting for.
    try cli.handlePathResponseForTest(@splat(0x22));
    try std.testing.expectEqual(@as(usize, 1500), cli.pathMtu);
    try std.testing.expect(!cli.probeOutstanding);
    try std.testing.expectEqual(@as(usize, 1500), cli.maxSendDatagram());
}

test "an oversized datagram is dropped without killing the connection" {
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    cli.state = .established;

    // Bigger than the receive buffer. RFC 9000 section 13: a packet we
    // cannot process is discarded, never a reason to close.
    var huge: [MAX_DATAGRAM + 64]u8 = @splat(0xC0);
    huge[0] = 0x40; // looks like a short header
    cli.receiveDatagram(&huge, 100) catch |e| switch (e) {
        error.ProtocolViolation, error.AuthenticationFailed => {
            return error.ConnectionKilledByOversizedPacket;
        },
        else => {},
    };
    try std.testing.expectEqual(State.established, cli.state);
}

test "we issue spare connection ids so the peer can migrate off ours" {
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    cli.state = .established;

    // The CID in use counts towards the limit, and RFC 9000 5.1.1 floors
    // the limit at two, so at least one spare is always owed.
    try std.testing.expectEqual(@as(usize, 2), cli.cidTarget());
    try std.testing.expectEqual(@as(usize, 1), cli.localCids.items.len);
    try std.testing.expectEqual(@as(u64, 0), cli.localCids.items[0].sequence);

    cli.peerParams = paramsMod.Params{ .activeConnectionIdLimit = 4 };
    try std.testing.expectEqual(@as(usize, 4), cli.cidTarget());

    try cli.issueConnectionIds(100);
    try std.testing.expectEqual(@as(usize, 4), cli.localCids.items.len);
    try std.testing.expect(cli.cidsIssued);

    // Spare IDs are fresh and unpredictable, and none repeats.
    for (cli.localCids.items[1..]) |c| {
        try std.testing.expect(c.sequence > 0);
        for (cli.localCids.items) |other| {
            if (other.sequence == c.sequence) continue;
            try std.testing.expect(!std.mem.eql(u8, other.cid[0..other.cidLen], c.cid[0..c.cidLen]));
        }
    }
}

test "retiring one of our connection ids triggers a replacement" {
    const a = std.testing.allocator;
    var srv = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
    defer srv.deinit();
    try srv.installKeys(.application, @splat(0xA1), @splat(0xB2));
    srv.state = .established;
    srv.peerParams = paramsMod.Params{ .activeConnectionIdLimit = 3 };
    try srv.issueConnectionIds(100);
    const issued = srv.localCids.items.len;
    try std.testing.expectEqual(@as(usize, 3), issued);

    // The peer retires the first spare.
    const victim = srv.localCids.items[1].sequence;
    try srv.handleRetireForTest(victim, 200);
    try std.testing.expect(srv.localCids.items[1].retired);
    try std.testing.expect(!srv.cidsIssued); // a refill is pending

    // The refill keeps the active count at the limit. The retired
    // record stays in the list, marked, so a second retirement of
    // the same sequence is still detectable.
    try srv.issueConnectionIds(300);
    try std.testing.expectEqual(@as(usize, 4), srv.localCids.items.len);
    var active: usize = 0;
    for (srv.localCids.items) |c| {
        if (!c.retired) active += 1;
    }
    try std.testing.expectEqual(@as(usize, 3), active);

    // A sequence we never issued is a protocol violation, not a no-op.
    try std.testing.expectError(Error.ProtocolViolation, srv.handleRetireForTest(9999, 400));
}

test "a server addresses its replies to the client's own connection id" {
    const a = std.testing.allocator;
    var srv = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
    defer srv.deinit();

    const clientDcid = [_]u8{ 0xA1, 0xA2, 0xA3, 0xA4 };
    const clientScid = [_]u8{ 0xB1, 0xB2, 0xB3, 0xB4 };
    try srv.acceptInitial(&clientDcid, &clientScid, 0x00000001);

    // Everything we send is addressed to the client's SCID...
    try std.testing.expectEqualSlices(u8, &clientScid, srv.dcid[0..srv.dcidLen]);
    // ...while the DCID the client chose to find us is kept only for the
    // original_destination_connection_id parameter.
    try std.testing.expectEqualSlices(u8, &clientDcid, srv.origDcid[0..srv.origDcidLen]);

    // Initial keys come from the chosen DCID, which is what made the reply
    // decryptable but not recognisable.
    try std.testing.expect(srv.spaces[0].keysTx != null);
    try std.testing.expect(srv.spaces[0].keysRx != null);
}

test "a packet addressed to a connection id we never issued is dropped" {
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    cli.state = .established;

    // A short header packet claiming to be for us, but not carrying our SCID.
    var packet: [64]u8 = @splat(0x11);
    packet[0] = 0x40; // short header, fixed bit
    packet[1] = 0xEE; // wrong DCID

    // Dropped silently: this is not a connection error, just a packet that
    // is not ours.
    cli.receiveDatagram(&packet, 100) catch |e| switch (e) {
        error.ProtocolViolation, error.AuthenticationFailed => {
            return error.RejectedInsteadOfDropped;
        },
        else => {},
    };
    try std.testing.expectEqual(@as(i64, -1), cli.spaces[2].highestRxPn);
}

test "replay aioquic second flight: initial ack, handshake finished, 1rtt" {
    // Captured from aioquic 1.2.0 in the same run as the destination
    // connection ID below, so the Initial keys can be re-derived from it.
    // The client's Original Destination Connection ID for this run.
    const odcid = [_]u8{ 0xd8, 0x03, 0x34, 0xf5, 0x09, 0xa7, 0x46, 0xab };
    // The Source Connection ID the client used throughout.
    const clientScid = [_]u8{ 0x6e, 0xa4, 0x27, 0x4c, 0x00, 0xc5, 0x4d, 0xfc };

    const a = std.testing.allocator;
    var srv = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
    defer srv.deinit();
    try srv.acceptInitial(&odcid, &clientScid, 0x00000001);

    // Control: the first flight (ClientHello) with the same keys.
    var ctl = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
    defer ctl.deinit();
    try ctl.acceptInitial(&odcid, &clientScid, 0x00000001);
    const first = @embedFile("testdata/aioquic_first_flight.bin");
    ctl.receiveDatagram(first, 100) catch |e| switch (e) {
        error.AuthenticationFailed => return error.FirstFlightNotDecrypted,
        else => return e,
    };
    try std.testing.expect(ctl.spaces[0].highestRxPn >= 0);

    const flight = @embedFile("testdata/aioquic_second_flight.bin");
    // First packet of the datagram: an Initial carrying only an ACK.
    srv.receiveDatagram(flight, 100) catch |e| switch (e) {
        error.AuthenticationFailed => return error.SecondFlightNotDecrypted,
        else => return e,
    };
    // The ACK has to have been recorded for the space to have made progress.
    try std.testing.expect(srv.spaces[0].highestRxPn >= 1);
}

test "a peer-initiated key update does not move our transmit phase" {
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();
    var srv = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
    defer srv.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    try srv.installKeys(.application, @splat(0xB2), @splat(0xA1));

    // We have not updated; our outgoing phase bit is 0.
    try std.testing.expect(!cli.spaces[2].txKeyPhase);

    // The peer updates. Only its receive side may move.
    try std.testing.expect(srv.advanceRxKeyPhase());
    try std.testing.expect(srv.spaces[2].rxKeyPhase);
    try std.testing.expect(!srv.spaces[2].txKeyPhase);

    // Our transmit bit is untouched, because each side rotates on its own
    // limit and a peer update says nothing about ours. Folding both phases
    // into one field made this flip and the peer dropped our packets.
    try std.testing.expect(!cli.spaces[2].txKeyPhase);
    try std.testing.expect(!cli.spaces[2].rxKeyPhase);

    // Our own update moves only ours, and the two ends stay independent.
    try cli.initiateKeyUpdate();
    try std.testing.expect(cli.spaces[2].txKeyPhase);
    try std.testing.expect(!cli.spaces[2].rxKeyPhase);
    try std.testing.expect(srv.spaces[2].rxKeyPhase);
    try std.testing.expect(!srv.spaces[2].txKeyPhase);
}

test "1-RTT keys rotate on their own once the confidentiality limit is reached" {
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));

    const sp = &cli.spaces[@intFromEnum(SpaceKind.application)];
    var firstSecret = sp.txSecret.?;
    try std.testing.expect(!sp.txKeyPhase);

    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(a);
    frames.encode(&payload, a, .ping) catch return;

    // One short of the limit: the packet below it does not rotate.
    sp.packetsInPhase = Connection.confidentialityLimit(sp.keysTx.?.cipher) - 2;
    try cli.packetize(.application, &payload, 100);
    try std.testing.expectEqual(@as(u64, Connection.confidentialityLimit(sp.keysTx.?.cipher) - 1), sp.packetsInPhase);
    try std.testing.expect(!sp.txKeyPhase);
    try std.testing.expectEqualSlices(u8, &firstSecret, &sp.txSecret.?);

    // Reaching it rotates by itself, with no application involvement. The
    // count resets, so the budget starts again under the new keys.
    try cli.packetize(.application, &payload, 200);
    try std.testing.expect(sp.txKeyPhase);
    try std.testing.expect(!std.mem.eql(u8, &firstSecret, &sp.txSecret.?));
    try std.testing.expectEqual(@as(u64, 0), sp.packetsInPhase);
}

test "the key update limit follows the negotiated cipher" {
    // A single constant would be wrong in one direction or the other: too
    // eager for the ciphers that tolerate more, or not frequent enough for
    // AES-128-GCM, which is the one that actually sets the constraint.
    try std.testing.expectEqual(
        @as(u64, 1 << 21),
        Connection.confidentialityLimit(.aes128Gcm),
    );
    try std.testing.expectEqual(
        @as(u64, 1 << 23),
        Connection.confidentialityLimit(.aes256Gcm),
    );
    try std.testing.expectEqual(
        @as(u64, 1 << 23),
        Connection.confidentialityLimit(.chacha20Poly1305),
    );

    // The weakest cipher is also the strictest, which is the whole reason the
    // limit cannot be a constant.
    try std.testing.expect(
        Connection.confidentialityLimit(.aes128Gcm) <
            Connection.confidentialityLimit(.chacha20Poly1305),
    );
}

/// Compares `got` against a hex literal. Only used where a failure needs to
/// name the value: a wrong Initial key shows up at the peer as an AEAD
/// failure with no indication which key was wrong.
fn hexEq(got: []const u8, wantHex: []const u8) !void {
    var want: [64]u8 = undefined;
    _ = std.fmt.hexToBytes(&want, wantHex) catch return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, want[0..got.len], got);
}

/// Derives a client Initial packet protection key from the salt RFC 9369
/// section 3.3.1 publishes and a HKDF-Expand-Label label, using std's HKDF
/// directly rather than crypto.zig.
///
/// The point of not reusing crypto.zig is that the failure being guarded
/// against here -- version 2 deriving keys under the version 1 labels -- is
/// inside crypto.zig. A test that asked crypto.zig what it would do would
/// agree with it even when it was wrong.
fn initialKeyForTest(dcid: []const u8, comptime label: []const u8) ![16]u8 {
    // RFC 9369 section 3.3.1.
    const salt = [_]u8{
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
        0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
        0xf9, 0xbd, 0x2e, 0xd9,
    };
    const initialSecret = std.crypto.kdf.hkdf.HkdfSha256.extract(&salt, dcid);
    const clientInitialSecret = expandLabel(initialSecret, "client in", 32);
    // The output length is part of the encoded info, so a 16-byte key does
    // not derive from the same call as a 32-byte one.
    const full = expandLabel(clientInitialSecret, label, 16);
    var out: [16]u8 = undefined;
    @memcpy(&out, full[0..16]);
    return out;
}

/// One HKDF-Expand-Label step (RFC 8446 section 7.1). `label` is the bare
/// label; the "tls13 " prefix is added here.
fn expandLabel(secret: [32]u8, comptime label: []const u8, comptime outLen: u16) [32]u8 {
    var info: [2 + 1 + 64 + 1]u8 = undefined;
    const fullLabel = "tls13 " ++ label;
    const infoLen = 2 + 1 + fullLabel.len + 1;
    var w: usize = 0;
    std.mem.writeInt(u16, info[0..2], outLen, .big);
    w = 2;
    info[w] = @intCast(fullLabel.len);
    w += 1;
    @memcpy(info[w..][0..fullLabel.len], fullLabel);
    w += fullLabel.len;
    info[w] = 0;
    w += 1;
    var out: [32]u8 = undefined;
    std.crypto.kdf.hkdf.HkdfSha256.expand(&out, info[0..infoLen], secret);
    return out;
}

/// A Version Negotiation packet built the way a server builds one: the
/// client connection IDs echoed swapped, followed by the offered versions.
/// `vnBytes` keeps the layout of a real capture so these tests exercise the
/// same shape rather than a convenient one.
fn buildVnForTest(
    scid: []const u8,
    origDcid: []const u8,
    versions: []const u32,
    buf: []u8,
) !usize {
    var pos: usize = 0;
    buf[pos] = 0x80; // long header, Unused 0
    pos += 1;
    std.mem.writeInt(u32, buf[pos..][0..4], 0, .big);
    pos += 4;
    buf[pos] = @intCast(scid.len);
    pos += 1;
    @memcpy(buf[pos..][0..scid.len], scid);
    pos += scid.len;
    buf[pos] = @intCast(origDcid.len);
    pos += 1;
    @memcpy(buf[pos..][0..origDcid.len], origDcid);
    pos += origDcid.len;
    for (versions) |v| {
        std.mem.writeInt(u32, buf[pos..][0..4], v, .big);
        pos += 4;
    }
    return pos;
}

/// A client that has sent its first flight, with the Original Version set.
fn vnClientForTest(a: Allocator) !*Connection {
    const cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    errdefer cli.deinit();
    try cli.startHandshake(0);
    return cli;
}

test "a client acts on a real aioquic Version Negotiation packet" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    try std.testing.expectEqual(@as(u32, 0x00000001), cli.version);

    // Replayed verbatim: the capture below was produced by aioquic 1.2.0,
    // so its layout, its greased Unused byte and its swapped connection IDs
    // are the peer's, not ours. The client is given the IDs that capture
    // echoes, which is what a real server would have seen.
    const captured = @embedFile("testdata/aioquic_version_negotiation.bin");
    const ids = try packetMod.parseVersionNegotiation(captured);
    @memcpy(cli.scid[0..8], ids.dcid);
    cli.scidLen = 8;
    @memcpy(cli.dcid[0..8], ids.scid);
    cli.dcidLen = 8;
    @memcpy(cli.origDcid[0..8], ids.scid);
    cli.origDcidLen = 8;

    // Give the connection early data so that clearing it later means
    // something. Resumption material and 0-RTT keys are scoped to the
    // connection that obtained them and do not survive a version change
    // (RFC 9368 sections 7.2 and 7.3).
    const early = @as([32]u8, @splat(0x5C));
    cli.installZeroRttKeys(early, true);
    cli.installZeroRttKeys(early, false);

    try cli.receiveDatagram(captured, 10);

    // The packet offers only v2.
    try std.testing.expectEqual(@as(u32, 0x6B3343CF), cli.version);
    try std.testing.expect(cli.versionNegotiated);
    // The Original Version is deliberately not moved: it is what a forged
    // packet is checked against.
    try std.testing.expectEqual(@as(u32, 0x00000001), cli.originalVersion);

    // Initial keys must be rederived under the new version's salt and
    // labels, or every packet we send now fails AEAD validation at the peer.
    // Expected here is derived from the salt RFC 9369 section 3.3.1 publishes,
    // using std's HKDF directly rather than our own derivation. Going through
    // crypto.zig would make this test agree with the code even when the code
    // was wrong, which is the failure mode that let version 2 derive keys
    // under the version 1 labels unnoticed.
    const sp = &cli.spaces[0];
    const want = try initialKeyForTest(cli.dcid[0..cli.dcidLen], "quicv2 key");
    try std.testing.expectEqualSlices(u8, &want, sp.keysTx.?.key[0..16]);

    // And it must not be what version 1 would have produced for the same
    // connection ID.
    const v1Key = try initialKeyForTest(cli.dcid[0..cli.dcidLen], "quic key");
    try std.testing.expect(!std.mem.eql(u8, sp.keysTx.?.key[0..16], v1Key[0..]));

    // 0-RTT does not cross a version boundary (RFC 9368 section 7.3).
    try std.testing.expect(cli.zeroRttKeysTx == null);
    try std.testing.expect(cli.zeroRttKeysRx == null);
    try std.testing.expect(cli.earlyDataRejected);
    try std.testing.expect(!cli.earlyDataAccepted);
}

test "Version Negotiation restarts the handshake rather than reusing it" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    // Dirty the first flight: a packet in flight, an acknowledged stream
    // offset, and buffered CRYPTO data from the abandoned attempt.
    const sp = &cli.spaces[0];
    sp.nextPn = 7;
    sp.inFlightBytes = 1200;
    sp.inFlightAckEliciting = 3;
    sp.largestAcked = 6;
    sp.highestRxPn = 42;
    sp.ackElicitingCount = 2;
    try sp.sent.append(a, .{ .pn = 6, .tsMs = 0, .inFlightBytes = 1200, .ackEliciting = true });
    try sp.sentData.append(a, try a.dupe(u8, "discard me"));
    try cli.cryptoBuf[0].appendSlice(a, "abandoned transcript");
    cli.cryptoRecvOff[0] = 19;

    var buf: [128]u8 = undefined;
    const n = try buildVnForTest(cli.scid[0..cli.scidLen], cli.dcid[0..cli.dcidLen], &[_]u32{0x6B3343CF}, &buf);
    try cli.receiveDatagram(buf[0..n], 10);

    // A version switch is a new connection: packet numbers restart and
    // nothing from the old flight is still counted as in flight.
    try std.testing.expectEqual(@as(u64, 0), sp.nextPn);
    try std.testing.expectEqual(@as(usize, 0), sp.inFlightBytes);
    try std.testing.expectEqual(@as(u64, 0), sp.inFlightAckEliciting);
    try std.testing.expectEqual(@as(i64, -1), sp.highestRxPn);
    try std.testing.expectEqual(@as(u64, 0), sp.ackElicitingCount);
    try std.testing.expect(sp.largestAcked == null);
    try std.testing.expectEqual(@as(usize, 0), sp.sent.items.len);
    try std.testing.expectEqual(@as(usize, 0), sp.sentData.items.len);

    // The CRYPTO transcript of the abandoned attempt must not be fed to
    // the new handshake, or the transcript hashes will not match.
    try std.testing.expectEqual(@as(usize, 0), cli.cryptoBuf[0].items.len);
    try std.testing.expectEqual(@as(u64, 0), cli.cryptoRecvOff[0]);
}

test "a Version Negotiation packet listing our own version is a downgrade attempt" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    // We offered v1 and the packet lists v1. A real server that speaks the
    // version we sent would not send this at all, so it cannot be trusted.
    var buf: [128]u8 = undefined;
    const n = try buildVnForTest(cli.scid[0..cli.scidLen], cli.dcid[0..cli.dcidLen], &[_]u32{ 0x00000001, 0x6B3343CF }, &buf);
    try cli.receiveDatagram(buf[0..n], 10);

    try std.testing.expectEqual(@as(u32, 0x00000001), cli.version);
    try std.testing.expect(!cli.versionNegotiated);
}

test "a Version Negotiation packet echoing the wrong connection IDs is ignored" {
    const a = std.testing.allocator;

    // Wrong destination: the server did not echo the ID we sent as source.
    {
        var cli = try vnClientForTest(a);
        defer cli.deinit();
        var buf: [128]u8 = undefined;
        const n = try buildVnForTest("not-ours", cli.dcid[0..cli.dcidLen], &[_]u32{0x6B3343CF}, &buf);
        try cli.receiveDatagram(buf[0..n], 10);
        try std.testing.expect(!cli.versionNegotiated);
        try std.testing.expectEqual(@as(u32, 0x00000001), cli.version);
    }

    // Right destination, wrong source.
    {
        var cli = try vnClientForTest(a);
        defer cli.deinit();
        var buf: [128]u8 = undefined;
        const n = try buildVnForTest(cli.scid[0..cli.scidLen], "bogus-dcid", &[_]u32{0x6B3343CF}, &buf);
        try cli.receiveDatagram(buf[0..n], 10);
        try std.testing.expect(!cli.versionNegotiated);
    }
}

test "only one Version Negotiation packet is acted on" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    // A second Version Negotiation packet must not restart the handshake
    // again (RFC 9368 section 4). Asserted on the handshake restart itself
    // rather than on the resulting version: with only two versions we speak,
    // a second packet naming the other one is refused anyway by the
    // downgrade rule, so checking the version could not tell the two rules
    // apart.
    var starts: usize = 0;
    const S = struct {
        fn cb(ctx: ?*anyopaque, conn: *Connection, nowMs: u64) Error!void {
            _ = conn;
            _ = nowMs;
            const p: *usize = @ptrCast(@alignCast(ctx.?));
            p.* += 1;
        }
    };
    cli.tls.start = S.cb;
    cli.tls.ctx = @ptrCast(&starts);

    var buf: [128]u8 = undefined;
    const n = try buildVnForTest(cli.scid[0..cli.scidLen], cli.dcid[0..cli.dcidLen], &[_]u32{0x6B3343CF}, &buf);
    try cli.receiveDatagram(buf[0..n], 10);
    try std.testing.expectEqual(@as(u32, 0x6B3343CF), cli.version);
    try std.testing.expectEqual(@as(usize, 1), starts);

    // A well-formed reply with the same connection IDs, offering the
    // version we are already on.
    const n2 = try buildVnForTest(cli.scid[0..cli.scidLen], cli.dcid[0..cli.dcidLen], &[_]u32{0x6B3343CF}, &buf);
    try cli.receiveDatagram(buf[0..n2], 20);
    try std.testing.expectEqual(@as(usize, 1), starts);
    try std.testing.expectEqual(@as(u32, 0x6B3343CF), cli.version);
}

test "Version Negotiation listing nothing we speak ends the attempt" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    // Reserved for exercising negotiation, plus a version we do not have.
    var buf: [128]u8 = undefined;
    const n = try buildVnForTest(cli.scid[0..cli.scidLen], cli.dcid[0..cli.dcidLen], &[_]u32{ 0x0a0a0a0a, 0xfaceb00c }, &buf);
    try std.testing.expectError(Error.VersionNegotiationFailed, cli.receiveDatagram(buf[0..n], 10));
}

test "a server ignores Version Negotiation packets" {
    const a = std.testing.allocator;
    const srv = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .server, .{});
    defer srv.deinit();

    var buf: [128]u8 = undefined;
    const n = try buildVnForTest(srv.scid[0..srv.scidLen], srv.dcid[0..srv.dcidLen], &[_]u32{0x6B3343CF}, &buf);
    try srv.receiveDatagram(buf[0..n], 10);
    try std.testing.expect(!srv.versionNegotiated);
    try std.testing.expectEqual(@as(u32, 0x00000001), srv.version);
}

test "reserved versions are never selected" {
    // 0x?a?a?a?a is reserved to check that a peer ignores values it cannot
    // speak (RFC 9000 section 6.3), so a list of them offers nothing.
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();
    var buf: [128]u8 = undefined;
    const n = try buildVnForTest(cli.scid[0..cli.scidLen], cli.dcid[0..cli.dcidLen], &[_]u32{ 0x1a2a3a4a, 0xdadadada }, &buf);
    try std.testing.expectError(Error.VersionNegotiationFailed, cli.receiveDatagram(buf[0..n], 10));
}

/// A Version Information parameter as a server would send it.
fn versionInfoForTest(out: *std.ArrayList(u8), gpa: Allocator, chosen: u32, available: []const u32) !void {
    try paramsMod.encodeVersionInformation(out, gpa, chosen, available);
}

test "version_information round-trips through encode and parse" {
    const a = std.testing.allocator;
    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    try versionInfoForTest(&out, a, 0x6B3343CF, &[_]u32{ 0x6B3343CF, 0x00000001 });

    const vi = (try paramsMod.parseVersionInformation(out.items)).?;
    try std.testing.expectEqual(@as(u32, 0x6B3343CF), vi.chosen);
    try std.testing.expectEqual(@as(usize, 2), vi.availableCount());
    try std.testing.expect(vi.offers(0x00000001));
    try std.testing.expect(vi.offers(0x6B3343CF));
    // The client's own Available Versions must include its Chosen Version,
    // so this is a property we assert rather than assume.
    try std.testing.expect(vi.offers(vi.chosen));
}

test "malformed version_information is rejected" {
    const a = std.testing.allocator;

    // Shorter than a Chosen Version.
    {
        var block = std.ArrayList(u8).empty;
        defer block.deinit(a);
        try block.appendSlice(a, &[_]u8{ 0x11, 0x02, 0, 1 });
        try std.testing.expectError(
            paramsMod.Error.InvalidParameter,
            paramsMod.parseVersionInformation(block.items),
        );
    }
    // Length not a whole number of 4-byte entries after the Chosen Version.
    {
        var block = std.ArrayList(u8).empty;
        defer block.deinit(a);
        try block.appendSlice(a, &[_]u8{ 0x11, 0x06, 0, 0, 0, 1, 0x0A, 0x0B });
        try std.testing.expectError(
            paramsMod.Error.InvalidParameter,
            paramsMod.parseVersionInformation(block.items),
        );
    }
    // Chosen Version of zero is the value that marks a VN packet, so it can
    // never name a version to use.
    {
        var block = std.ArrayList(u8).empty;
        defer block.deinit(a);
        try block.appendSlice(a, &[_]u8{ 0x11, 0x08, 0, 0, 0, 0, 0, 0, 0, 1 });
        try std.testing.expectError(
            paramsMod.Error.InvalidParameter,
            paramsMod.parseVersionInformation(block.items),
        );
    }
    // An Available Version of zero, same reasoning.
    {
        var block = std.ArrayList(u8).empty;
        defer block.deinit(a);
        try block.appendSlice(a, &[_]u8{ 0x11, 0x08, 0, 0, 0, 1, 0, 0, 0, 0 });
        try std.testing.expectError(
            paramsMod.Error.InvalidParameter,
            paramsMod.parseVersionInformation(block.items),
        );
    }
    // Two copies: one for the check and one for anything reading it later.
    {
        var block = std.ArrayList(u8).empty;
        defer block.deinit(a);
        try versionInfoForTest(&block, a, 0x00000001, &[_]u32{0x00000001});
        try versionInfoForTest(&block, a, 0x00000001, &[_]u32{0x00000001});
        try std.testing.expectError(
            paramsMod.Error.DuplicateParameter,
            paramsMod.parseVersionInformation(block.items),
        );
    }
}

test "a server naming a version we never offered is refused" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    // Chosen Version 0xfaceb00c, which is in neither our preference order
    // nor the Available Versions we sent.
    var block = std.ArrayList(u8).empty;
    defer block.deinit(a);
    try versionInfoForTest(&block, a, 0xfaceb00c, &[_]u32{0xfaceb00c});
    const vi = (try paramsMod.parseVersionInformation(block.items)).?;
    try std.testing.expectError(Error.VersionNegotiationError, cli.validatePeerVersionInfo(vi));
}

test "a Chosen Version missing from its own Available Versions is refused" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    // The version in use matches, so this is not caught by comparing the
    // Chosen Version to the connection: the only thing wrong is that the
    // server did not list the version it claims to be using. RFC 9368
    // section 4 requires the client to check that the server's Chosen
    // Version was one the client offered, and a server whose list omits its
    // own choice is describing something we never agreed to.
    cli.version = 0x6B3343CF;
    var block = std.ArrayList(u8).empty;
    defer block.deinit(a);
    try versionInfoForTest(&block, a, 0x6B3343CF, &[_]u32{0x00000001});
    const vi = (try paramsMod.parseVersionInformation(block.items)).?;
    try std.testing.expect(!vi.offers(vi.chosen));
    try std.testing.expectError(Error.VersionNegotiationError, cli.validatePeerVersionInfo(vi));
}

test "a version 1 connection may proceed without Version Information" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    // RFC 9368 section 8: a client that is starting a version 1 connection in
    // response to a Version Negotiation packet, and finds the parameter
    // missing, proceeds as though the server had sent 0x00000001 with that
    // version alone. That is what a version 1 only server does, so refusing
    // it here would make version negotiation unusable against exactly the
    // peers it exists to reach.
    cli.versionNegotiated = true;
    cli.originalVersion = 0x00000001;
    cli.version = 0x00000001;
    try cli.validatePeerVersionInfo(null);
}

test "a server whose Available Versions imply a downgrade is refused" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    // The genuine downgrade this check exists to catch. We started on
    // version 2 and ended up on version 1, and the server now says it chose
    // version 1 while also claiming to support version 2. A server that
    // supports version 2 and that saw us offer it -- which our Available
    // Versions told it -- would not have picked the version we did not
    // prefer. Either the packet was forged or the server is not what it
    // claims; both are refusals.
    cli.originalVersion = 0x6B3343CF;
    cli.version = 0x00000001;
    cli.versionNegotiated = true;

    var block = std.ArrayList(u8).empty;
    defer block.deinit(a);
    try versionInfoForTest(&block, a, 0x00000001, &[_]u32{ 0x00000001, 0x6B3343CF });
    const vi = (try paramsMod.parseVersionInformation(block.items)).?;
    try std.testing.expectError(Error.VersionNegotiationError, cli.validatePeerVersionInfo(vi));
}

test "a server listing no Available Versions after negotiation is refused" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    var buf: [128]u8 = undefined;
    const n = try buildVnForTest(cli.scid[0..cli.scidLen], cli.dcid[0..cli.dcidLen], &[_]u32{0x6B3343CF}, &buf);
    try cli.receiveDatagram(buf[0..n], 10);

    // RFC 9368 section 4 names this case directly: an empty list after
    // reacting to a VN packet is a refusal, not a shrug. It is also what a
    // forger has to send to keep the list from implying a different choice,
    // since an empty list unions with nothing.
    var block = std.ArrayList(u8).empty;
    defer block.deinit(a);
    try versionInfoForTest(&block, a, 0x6B3343CF, &[_]u32{});
    const vi = (try paramsMod.parseVersionInformation(block.items)).?;
    try std.testing.expectEqual(@as(usize, 0), vi.availableCount());
    try std.testing.expectError(Error.VersionNegotiationError, cli.validatePeerVersionInfo(vi));
}

test "an honest server's Available Versions pass the same check" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    var buf: [128]u8 = undefined;
    const n = try buildVnForTest(cli.scid[0..cli.scidLen], cli.dcid[0..cli.dcidLen], &[_]u32{0x6B3343CF}, &buf);
    try cli.receiveDatagram(buf[0..n], 10);

    // We prefer version 2, and the server says it offers both. Knowing that
    // beforehand we would have picked version 2, which is what we picked.
    var block = std.ArrayList(u8).empty;
    defer block.deinit(a);
    try versionInfoForTest(&block, a, 0x6B3343CF, &[_]u32{ 0x6B3343CF, 0x00000001 });
    const vi = (try paramsMod.parseVersionInformation(block.items)).?;
    try cli.validatePeerVersionInfo(vi);
}

test "a Chosen Version that is not the one in use is refused" {
    const a = std.testing.allocator;
    var cli = try vnClientForTest(a);
    defer cli.deinit();

    // The server claims to be using version 1 while our long headers say
    // version 2. A forger could cause this by touching a header field.
    cli.version = 0x6B3343CF;
    var block = std.ArrayList(u8).empty;
    defer block.deinit(a);
    try versionInfoForTest(&block, a, 0x00000001, &[_]u32{ 0x00000001, 0x6B3343CF });
    const vi = (try paramsMod.parseVersionInformation(block.items)).?;
    try std.testing.expectError(Error.VersionNegotiationError, cli.validatePeerVersionInfo(vi));
}

test "version_information may be absent unless we acted on a packet" {
    const a = std.testing.allocator;

    // A connection that never saw a VN packet: absent is fine. RFC 9368
    // section 4 lets a client complete in this case, and a version 1 only
    // peer will not send it.
    {
        var cli = try vnClientForTest(a);
        defer cli.deinit();
        try cli.validatePeerVersionInfo(null);
    }

    // We reacted to a VN packet and the connection ended up on version 2,
    // which RFC 9368 section 8 gives no allowance for: the negotiated version
    // has to be authenticated.
    {
        var cli = try vnClientForTest(a);
        defer cli.deinit();
        var buf: [128]u8 = undefined;
        const n = try buildVnForTest(cli.scid[0..cli.scidLen], cli.dcid[0..cli.dcidLen], &[_]u32{0x6B3343CF}, &buf);
        try cli.receiveDatagram(buf[0..n], 10);
        try std.testing.expectEqual(@as(u32, 0x6B3343CF), cli.version);
        try std.testing.expectError(Error.VersionNegotiationError, cli.validatePeerVersionInfo(null));
    }
}

test "the client's offered versions match the selection order" {
    // The parameter we send and the order selectNegotiatedVersion walks must
    // be the same list. If they drift, the downgrade check compares the
    // server's list against a different preference than the one used to
    // choose, and would accept downgrades it is meant to refuse.
    try std.testing.expectEqualSlices(u32, &packetMod.preferredVersions, paramsMod.preferredVersionsOrdered());
    try std.testing.expectEqual(@as(usize, 2), paramsMod.preferredVersionsOrdered().len);
    // A client must include its Chosen Version in its Available Versions.
    for (paramsMod.preferredVersionsOrdered()) |v| {
        try std.testing.expect(v == packetMod.preferredVersions[0] or v == packetMod.preferredVersions[1]);
    }
}

test "a packet held back across a key update still decrypts afterwards" {
    const a = std.testing.allocator;
    var ctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer ctx.deinit();

    var cli = try Connection.init(a, ctx.io, .client, .{});
    defer cli.deinit();
    var srv = try Connection.init(a, ctx.io, .server, .{});
    defer srv.deinit();

    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    try srv.installKeys(.application, @splat(0xB2), @splat(0xA1));
    // Short header packets are matched against the connection ID the peer
    // issued (RFC 9000 section 5.3), so each side has to address the other.
    @memcpy(srv.dcid[0..cli.scidLen], cli.scid[0..cli.scidLen]);
    srv.dcidLen = cli.scidLen;
    @memcpy(cli.dcid[0..srv.scidLen], srv.scid[0..srv.scidLen]);
    cli.dcidLen = srv.scidLen;

    const sp = &srv.spaces[2];

    // Packet 0, sealed under phase 0 and then delayed by the network.
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(a);
    frames.encode(&payload, a, .{ .ping = {} }) catch return;
    try cli.packetize(.application, &payload, 100);
    const held = try cli.takeOutput(a);
    defer a.free(held);

    // Packet 1, also phase 0, overtakes it. The server is still in phase 0
    // and has now seen a higher packet number from that phase.
    payload.clearRetainingCapacity();
    frames.encode(&payload, a, .{ .ping = {} }) catch return;
    try cli.packetize(.application, &payload, 101);
    {
        const out = try cli.takeOutput(a);
        defer a.free(out);
        try srv.receiveDatagram(out, 110);
    }
    try std.testing.expectEqual(@as(i64, 1), sp.highestRxPn);
    try std.testing.expect(sp.keysRxPrev == null);

    // The peer updates. Packet 2 goes out under phase 1 and moves the server
    // forward, so the retained keys are now genuinely previous-phase.
    try cli.initiateKeyUpdate();
    payload.clearRetainingCapacity();
    frames.encode(&payload, a, .{ .ping = {} }) catch return;
    try cli.packetize(.application, &payload, 120);
    {
        const out = try cli.takeOutput(a);
        defer a.free(out);
        try srv.receiveDatagram(out, 130);
    }
    try std.testing.expect(sp.rxKeyPhase);
    try std.testing.expect(sp.keysRxPrev != null);

    // Now the delayed packet arrives. Its key phase bit is the same as the
    // one we are in, because the bit repeats every two phases, so it cannot
    // be told apart from a further peer update by that alone (RFC 9001 6.2).
    // Before old keys were retained this failed authentication, and the peer
    // counted it as loss.
    try srv.receiveDatagram(held, 140);
    try std.testing.expect(sp.keysRxPrev != null);
    try std.testing.expectEqual(@as(i64, 2), sp.highestRxPn);
}

test "retained previous-phase keys are dropped once the window has passed" {
    const a = std.testing.allocator;
    var ctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer ctx.deinit();

    var cli = try Connection.init(a, ctx.io, .client, .{});
    defer cli.deinit();
    var srv = try Connection.init(a, ctx.io, .server, .{});
    defer srv.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    try srv.installKeys(.application, @splat(0xB2), @splat(0xA1));
    const sp = &srv.spaces[2];

    // Reach the previous phase first, so there is a window to move past.
    sp.highestRxPn = 10;
    _ = srv.advanceRxKeyPhase();
    try std.testing.expect(sp.keysRxPrev != null);
    try std.testing.expectEqual(@as(i64, 10), sp.highestRxPnPrev);

    // Still inside the window: retained.
    sp.highestRxPn = 10 + KEY_PHASE_REORDER_WINDOW - 1;
    srv.expirePreviousRxPhase();
    try std.testing.expect(sp.keysRxPrev != null);

    // Past it: dropped, so a long-lived connection does not hold a second key
    // set forever.
    sp.highestRxPn = 10 + KEY_PHASE_REORDER_WINDOW + 1;
    srv.expirePreviousRxPhase();
    try std.testing.expect(sp.keysRxPrev == null);
}

test "the header protection key survives a key update" {
    // RFC 9001 section 6.1: the header protection key is not updated. This is
    // load-bearing rather than an omission: header protection is what protects
    // the key phase bit, so changing the key with the phase would make the bit
    // unreadable without already knowing the answer.
    const a = std.testing.allocator;
    var ctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer ctx.deinit();

    var cli = try Connection.init(a, ctx.io, .client, .{});
    defer cli.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xA1));

    const sp = &cli.spaces[2];
    const hp0: [16]u8 = sp.keysTx.?.hp[0..16].*;
    const key0: [16]u8 = sp.keysTx.?.key[0..16].*;
    try std.testing.expectEqual(@as(usize, 16), sp.keysTx.?.hpLen);

    // One update: the phase bit toggles, so an even number would end up back
    // where it started.
    try cli.initiateKeyUpdate();
    try std.testing.expect(sp.txKeyPhase);

    // Header protection key unchanged, packet protection key changed.
    try std.testing.expectEqualSlices(u8, hp0[0..], sp.keysTx.?.hp[0..sp.keysTx.?.hpLen][0..16]);
    try std.testing.expect(!std.mem.eql(u8, key0[0..], sp.keysTx.?.key[0..16]));

    // And the receive side behaves the same way.
    const rxHp: [16]u8 = sp.keysRx.?.hp[0..16].*;
    _ = cli.advanceRxKeyPhase();
    try std.testing.expectEqualSlices(u8, rxHp[0..], sp.keysRx.?.hp[0..sp.keysRx.?.hpLen][0..16]);
}

test "a key update round-trips against a peer that keeps one header key" {
    // Both endpoints here follow RFC 9001 section 6.1 rather than each other:
    // this is the arrangement a real peer produces, and it only works because
    // the header protection key is carried across the update.
    const a = std.testing.allocator;
    var ctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer ctx.deinit();

    var cli = try Connection.init(a, ctx.io, .client, .{});
    defer cli.deinit();
    var srv = try Connection.init(a, ctx.io, .server, .{});
    defer srv.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    try srv.installKeys(.application, @splat(0xB2), @splat(0xA1));
    @memcpy(srv.dcid[0..cli.scidLen], cli.scid[0..cli.scidLen]);
    srv.dcidLen = cli.scidLen;
    @memcpy(cli.dcid[0..srv.scidLen], srv.scid[0..srv.scidLen]);
    cli.dcidLen = srv.scidLen;

    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(a);

    // Traffic in phase 0.
    frames.encode(&payload, a, .{ .ping = {} }) catch return;
    try cli.packetize(.application, &payload, 100);
    {
        const out = try cli.takeOutput(a);
        defer a.free(out);
        try srv.receiveDatagram(out, 101);
    }

    // Update, then traffic in phase 1. The receiver has to unmask the header
    // with a key it derived in phase 0 to learn which phase this is.
    try cli.initiateKeyUpdate();
    payload.clearRetainingCapacity();
    frames.encode(&payload, a, .{ .ping = {} }) catch return;
    try cli.packetize(.application, &payload, 110);
    {
        const out = try cli.takeOutput(a);
        defer a.free(out);
        try srv.receiveDatagram(out, 111);
    }
    try std.testing.expect(srv.spaces[2].rxKeyPhase);

    // And the reverse direction. The server has not rotated its own transmit
    // keys, so it still sends in phase 0, and the client -- which did rotate
    // its transmit keys but not its receive keys -- must accept that without
    // moving. This is the separation the two phase fields exist for.
    payload.clearRetainingCapacity();
    frames.encode(&payload, a, .{ .ping = {} }) catch return;
    try srv.packetize(.application, &payload, 120);
    {
        const out = try srv.takeOutput(a);
        defer a.free(out);
        try cli.receiveDatagram(out, 121);
    }
    try std.testing.expect(!cli.spaces[2].rxKeyPhase);
    try cli.installKeys(.application, @splat(0xB2), @splat(0xA1));
    _ = srv.advanceRxKeyPhase();
}

test "previous-phase keys are expired by the receive path, not only on demand" {
    // The expiry test above calls the helper directly, which leaves the call
    // site in the receive path unverified: removing it changed no result. This
    // drives it through an actual delivery instead.
    const a = std.testing.allocator;
    var ctx = @import("../../sockets/tcp.zig").IoContext.init(a) catch return;
    defer ctx.deinit();

    var cli = try Connection.init(a, ctx.io, .client, .{});
    defer cli.deinit();
    var srv = try Connection.init(a, ctx.io, .server, .{});
    defer srv.deinit();
    try cli.installKeys(.application, @splat(0xA1), @splat(0xB2));
    try srv.installKeys(.application, @splat(0xB2), @splat(0xA1));
    @memcpy(srv.dcid[0..cli.scidLen], cli.scid[0..cli.scidLen]);
    srv.dcidLen = cli.scidLen;
    @memcpy(cli.dcid[0..srv.scidLen], srv.scid[0..srv.scidLen]);
    cli.dcidLen = srv.scidLen;

    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(a);

    // One packet in phase 0, so the server has a previous phase with a
    // packet number in it.
    frames.encode(&payload, a, .{ .ping = {} }) catch return;
    try cli.packetize(.application, &payload, 100);
    {
        const out = try cli.takeOutput(a);
        defer a.free(out);
        try srv.receiveDatagram(out, 101);
    }

    // Move the server into phase 1 without needing 1024 packets: the retained
    // keys come from the phase 0 delivery above, and the current phase is
    // then placed past the window.
    const sp = &srv.spaces[2];
    _ = srv.advanceRxKeyPhase();
    try std.testing.expect(sp.keysRxPrev != null);
    sp.highestRxPn = sp.highestRxPnPrev + KEY_PHASE_REORDER_WINDOW + 1;

    // A single delivery in the new phase must be enough to drop them.
    try cli.initiateKeyUpdate();
    payload.clearRetainingCapacity();
    frames.encode(&payload, a, .{ .ping = {} }) catch return;
    try cli.packetize(.application, &payload, 110);
    {
        const out = try cli.takeOutput(a);
        defer a.free(out);
        try srv.receiveDatagram(out, 111);
    }
    try std.testing.expect(sp.keysRxPrev == null);
}

test "long headers carry the version in use, not a constant" {
    // The writer used to hardcode version 1 while the parser read the version
    // off the wire. Both ends of a self-test therefore agreed, and a peer that
    // had actually negotiated version 2 received version 1 headers and
    // dropped every Handshake packet. Found by running against aioquic with
    // version 2 only.
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();

    for ([_]u32{ 0x00000001, 0x6B3343CF }) |version| {
        cli.version = version;
        try cli.installInitialKeys();

        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(a);
        frames.encode(&payload, a, .{ .ping = {} }) catch return;
        try cli.packetize(.initial, &payload, 100);
        const out = try cli.takeOutput(a);
        defer a.free(out);

        try std.testing.expectEqual(version, std.mem.readInt(u32, out[1..5], .big));

        // And the type bits have to come from the same version's table, or a
        // parser on the other end reads the packet as the wrong type.
        const parsed = try packetMod.parseLongHeader(out);
        try std.testing.expectEqual(packetMod.LongType.initial, parsed.header.type);
        try std.testing.expectEqual(version, parsed.header.version);

        // The 0-RTT branch of the same header is a separate call site with its
        // own version field, and it was wrong in the same way. Reverting the
        // Initial one alone is caught here; reverting this one was not, until
        // this case existed.
        payload.clearRetainingCapacity();
        frames.encode(&payload, a, .{ .ping = {} }) catch return;
        cli.installZeroRttKeys(@splat(0x5C), true);
        const sp0 = &cli.spaces[2];
        sp0.keysTx = null; // 0-RTT is chosen exactly when 1-RTT keys are absent
        try cli.packetize(.application, &payload, 100);
        const zrtt = try cli.takeOutput(a);
        defer a.free(zrtt);
        try std.testing.expectEqual(version, std.mem.readInt(u32, zrtt[1..5], .big));
        const zrttParsed = try packetMod.parseLongHeader(zrtt);
        try std.testing.expectEqual(packetMod.LongType.zeroRtt, zrttParsed.header.type);
        try std.testing.expectEqual(version, zrttParsed.header.version);

        // Restore 1-RTT keys so the next iteration starts clean.
        try cli.installKeys(.application, @splat(0xA1), @splat(0xA1));
    }
}

test "installed keys follow the negotiated version's labels" {
    // Handshake and 1-RTT keys were derived with the version 1 labels on every
    // connection, because the wrapper they called defaults to version 1. On a
    // version 2 connection that is a correct secret and keys no peer can read.
    // The version 1 and version 2 derivations must differ, and the version we
    // install must be the one in use.
    const a = std.testing.allocator;
    var cli = try Connection.init(a, std.Io.Threaded.global_single_threaded.io(), .client, .{});
    defer cli.deinit();

    const secret: [32]u8 = @splat(0xA1);
    const v1 = crypto.deriveProtectionKeysForVersion(secret, 0x00000001);
    const v2 = crypto.deriveProtectionKeysForVersion(secret, 0x6B3343CF);

    cli.version = 0x00000001;
    try cli.installKeys(.application, secret, secret);
    try std.testing.expectEqualSlices(u8, v1.key[0..16], cli.spaces[2].keysTx.?.key[0..16]);

    cli.version = 0x6B3343CF;
    try cli.installKeys(.application, secret, secret);
    const installed = cli.spaces[2].keysTx.?;
    try std.testing.expectEqualSlices(u8, v2.key[0..16], installed.key[0..16]);
    try std.testing.expect(!std.mem.eql(u8, v1.key[0..16], installed.key[0..16]));
}
