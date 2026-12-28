//! httpx 0.1.9 multipart compatibility layer.
//!
//! Exposes `httpx.extractMultipartBoundary` and `httpx.parseMultipart`
//! with the legacy return shape (`parts[i].name`, `.data`, `.filename`,
//! `.content_type`, `.headers`, and `result.deinit()`) on top of the
//! 0.2.x parser.

const std = @import("std");
const Allocator = std.mem.Allocator;
const parser = @import("parser.zig");

/// Legacy parsed multipart part.
pub const Part = struct {
    /// Form field name from `Content-Disposition: form-data; name="..."`.
    name: []const u8,
    /// Original filename for file upload fields (`filename="..."`), or null.
    filename: ?[]const u8 = null,
    /// Content-Type of this part (defaults to `"text/plain"`).
    content_type: []const u8 = "text/plain",
    /// Raw bytes of the part body.
    data: []const u8,
    /// Header name/value pairs for this part.
    headers: []const [2][]const u8 = &.{},
};

/// Legacy parsed multipart result. Call `.deinit()` to release all memory.
pub const ParsedParts = struct {
    parts: []Part,
    _raw: []u8,
    _fields: []parser.Field,
    _allocator: Allocator,

    pub fn deinit(self: *ParsedParts) void {
        for (self.parts) |part| {
            if (part.headers.len > 0) self._allocator.free(part.headers);
        }
        self._allocator.free(self.parts);
        parser.freeFieldsAlloc(self._allocator, self._fields);
        self._allocator.free(self._raw);
        self.* = undefined;
    }
};

/// Extracts the boundary value from a `Content-Type` header.
pub fn extractMultipartBoundary(content_type: []const u8) ?[]const u8 {
    return parser.extractBoundary(content_type);
}

/// Parses a complete multipart body into legacy `Part` values.
/// Caller must call `result.deinit()` when done.
pub fn parseMultipart(allocator: Allocator, body: []const u8, boundary: []const u8) !ParsedParts {
    const raw = try allocator.dupe(u8, body);
    errdefer allocator.free(raw);

    const fields = try parser.parseMultipart(allocator, raw, boundary, .{});
    errdefer parser.freeFieldsAlloc(allocator, fields);

    const parts = try allocator.alloc(Part, fields.len);
    var built: usize = 0;
    errdefer {
        for (parts[0..built]) |part| {
            if (part.headers.len > 0) allocator.free(part.headers);
        }
        allocator.free(parts);
    }

    for (fields, 0..) |field, i| {
        var hdrs: []const [2][]const u8 = &.{};
        if (field.headers.len > 0) {
            const converted = try allocator.alloc([2][]const u8, field.headers.len);
            for (field.headers, 0..) |h, j| {
                converted[j] = .{ h.name, h.value };
            }
            hdrs = converted;
        }
        parts[i] = .{
            .name = field.name,
            .filename = field.filename,
            .content_type = if (field.contentType.len > 0) field.contentType else "text/plain",
            .data = field.data,
            .headers = hdrs,
        };
        built += 1;
    }

    return .{
        .parts = parts,
        ._raw = raw,
        ._fields = fields,
        ._allocator = allocator,
    };
}

test "legacy multipart boundary and parse" {
    const a = std.testing.allocator;
    const ct = "multipart/form-data; boundary=abc123";
    const boundary = extractMultipartBoundary(ct).?;
    try std.testing.expectEqualStrings("abc123", boundary);

    const body =
        "--abc123\r\n" ++
        "Content-Disposition: form-data; name=\"field1\"\r\n\r\n" ++
        "value1\r\n" ++
        "--abc123\r\n" ++
        "Content-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\r\n" ++
        "Content-Type: text/plain\r\n\r\n" ++
        "file contents\r\n" ++
        "--abc123--\r\n";

    var parsed = try parseMultipart(a, body, boundary);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 2), parsed.parts.len);
    try std.testing.expectEqualStrings("field1", parsed.parts[0].name);
    try std.testing.expectEqualStrings("value1", parsed.parts[0].data);
    try std.testing.expectEqualStrings("text/plain", parsed.parts[0].content_type);
    try std.testing.expectEqualStrings("file", parsed.parts[1].name);
    try std.testing.expectEqualStrings("test.txt", parsed.parts[1].filename.?);
    try std.testing.expectEqualStrings("file contents", parsed.parts[1].data);
    try std.testing.expectEqualStrings("text/plain", parsed.parts[1].content_type);
}
