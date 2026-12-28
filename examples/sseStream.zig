//! Incremental SSE and NDJSON streaming with the 0.1.9-style API.
//!
//! `Context.startSSEStreaming()` and `Context.startRawStreaming()` send the
//! response head immediately and return a `httpx.StreamWriter`. Every
//! `writeAll` goes straight to the connection (chunk-framed on HTTP/1.1), so
//! events reach the client as they are produced instead of being buffered
//! until the handler returns.

const std = @import("std");
const httpx = @import("httpx");

fn events(ctx: *httpx.Context) anyerror!httpx.Response {
    const w = try ctx.startSSEStreaming();
    for (0..5) |i| {
        var buf: [64]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "event: tick\ndata: {d}\n\n", .{i});
        try w.writeAll(line);
        try w.flush();
        // Stand-in for the work between tokens.
        httpx.clock.sleepMillis(20);
    }
    // Once streaming starts the transport ignores the returned Response.
    return .{ .status = 200 };
}

fn ndjson(ctx: *httpx.Context) anyerror!httpx.Response {
    const headers = [_]httpx.router.Header{
        .{ .name = "Content-Type", .value = "application/x-ndjson" },
        .{ .name = "Cache-Control", .value = "no-cache" },
    };
    const w = try ctx.startRawStreaming(200, headers[0..]);
    for (0..5) |i| {
        var buf: [64]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "{{\"token\":{d}}}\n", .{i});
        try w.writeAll(line);
        try w.flush();
        httpx.clock.sleepMillis(20);
    }
    return .{ .status = 200 };
}

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
        .maxConnections = 2,
        .enableDocs = false,
    });
    defer server.deinit();
    try server.get("/events", events);
    try server.get("/ndjson", ndjson);

    const port = server.localPort();
    std.debug.print("Streaming server on http://127.0.0.1:{d}/events and /ndjson\n", .{port});

    const Runner = struct {
        fn run(s: *httpx.Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&server});
    defer {
        server.requestShutdown();
        t.join();
    }

    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    for ([_][]const u8{ "/events", "/ndjson" }) |path| {
        var urlBuf: [128]u8 = undefined;
        const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}{s}", .{ port, path });
        var res = try client.get(url, .{});
        defer res.deinit();
        std.debug.print("GET {s} -> {d}\n{s}\n", .{ path, res.status, res.body });
    }
}
