//! Minimal SSE server that streams each event as it is produced.
//!
//! Unlike the buffered `sse-server` example, the handler returns a
//! `Response.stream` callback: the server sends the head immediately and the
//! callback writes (and flushes) each event straight to the connection, so a
//! client with a short read timeout never waits for the whole generation.

const std = @import("std");
const httpx = @import("httpx");

fn producer(w: *std.Io.Writer) anyerror!void {
    for (0..5) |i| {
        try w.print("event: tick\ndata: {d}\n\n", .{i});
        // Flush per event: without it the writer buffers and events arrive
        // in batches.
        try w.flush();
        // Stand-in for the work between tokens.
        httpx.clock.sleepMillis(20);
    }
}

fn events(_: *httpx.Context) anyerror!httpx.Response {
    return .{
        .status = 200,
        .contentType = "text/event-stream",
        .headers = &.{.{ .name = "Cache-Control", .value = "no-cache" }},
        .stream = producer,
    };
}

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
        .maxConnections = 1,
        .enableDocs = false,
    });
    defer server.deinit();
    try server.get("/events", events);

    const port = server.localPort();
    std.debug.print("SSE streaming server on http://127.0.0.1:{d}/events\n", .{port});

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

    var urlBuf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/events", .{port});
    var res = try client.get(url, .{});
    defer res.deinit();
    std.debug.print("Received {d} bytes of SSE\n{s}\n", .{ res.body.len, res.body });
}
