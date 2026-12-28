//! Version-agnostic views over `@typeInfo`, shared by the 0.16 and 0.17
//! compilers.
//!
//! Zig 0.17 replaced the per-kind `fields` array with parallel
//! `field_names` / `field_types` / `field_values` slices, and moved pointer
//! constness into `attrs`. Keeping the differences in one place lets the
//! rest of the tree keep iterating fields uniformly.

const std = @import("std");
const builtin = @import("builtin");

pub const StructField = struct { name: [:0]const u8, type: type, default_value_ptr: ?*const anyopaque = null };
pub const EnumField = struct { name: [:0]const u8, value: comptime_int };

pub fn structFieldCount(comptime S: type) usize {
    const info = @typeInfo(S).@"struct";
    return if (@hasField(@TypeOf(info), "fields")) info.fields.len else info.field_names.len;
}

pub fn structFields(comptime S: type) [structFieldCount(S)]StructField {
    const info = @typeInfo(S).@"struct";
    var out: [structFieldCount(S)]StructField = undefined;
    for (&out, 0..) |*o, i| {
        o.* = if (@hasField(@TypeOf(info), "fields"))
            .{ .name = info.fields[i].name, .type = info.fields[i].type, .default_value_ptr = info.fields[i].default_value_ptr }
        else
            .{ .name = info.field_names[i], .type = info.field_types[i], .default_value_ptr = info.field_attrs[i].default_value_ptr };
    }
    return out;
}

pub fn enumFieldCount(comptime E: type) usize {
    const info = @typeInfo(E).@"enum";
    return if (@hasField(@TypeOf(info), "fields")) info.fields.len else info.field_names.len;
}

pub fn enumFields(comptime E: type) [enumFieldCount(E)]EnumField {
    const info = @typeInfo(E).@"enum";
    var out: [enumFieldCount(E)]EnumField = undefined;
    for (&out, 0..) |*o, i| {
        o.* = if (@hasField(@TypeOf(info), "fields"))
            .{ .name = info.fields[i].name, .value = info.fields[i].value }
        else
            .{ .name = info.field_names[i], .value = info.field_values[i] };
    }
    return out;
}

/// ASCII case-insensitive substring search (`std.ascii.indexOfIgnoreCase`
/// was removed in Zig 0.17).
pub fn indexOfIgnoreCase(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len == 0) return 0;
    if (haystack.len < needle.len) return null;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i..][0..needle.len], needle)) return i;
    }
    return null;
}

pub fn pointerIsConst(comptime T: type) bool {
    const info = @typeInfo(T).pointer;
    return if (@hasField(@TypeOf(info), "is_const")) info.is_const else info.attrs.@"const";
}

/// ASCII uppercase copy into `out`, independent of the `std.ascii.upperString`
/// signature change in Zig 0.18 (returned slice -> void).
pub fn upperString(out: []u8, input: []const u8) []const u8 {
    const n = @min(out.len, input.len);
    for (input[0..n], 0..) |c, i| out[i] = std.ascii.toUpper(c);
    return out[0..n];
}

/// `std.json.Array` was a managed list up to Zig 0.17 and became an
/// unmanaged `ArrayList` in 0.18. These helpers hide the append/init split.
pub fn jsonArray(allocator: std.mem.Allocator) std.json.Array {
    return if (comptime @hasDecl(std.json.Array, "empty")) .empty else std.json.Array.init(allocator);
}

pub fn jsonArrayAppend(arr: *std.json.Array, allocator: std.mem.Allocator, value: std.json.Value) !void {
    if (comptime @hasDecl(std.json.Array, "empty")) {
        try arr.append(allocator, value);
    } else {
        try arr.append(value);
    }
}

/// `std.Io.Dir.Walker.deinit` takes the `Io` explicitly in Zig 0.18+.
pub fn walkerDeinit(walker: anytype, io: std.Io) void {
    if (comptime builtin.zig_version.major == 0 and builtin.zig_version.minor >= 18) {
        walker.deinit(io);
    } else {
        walker.deinit();
    }
}

test "compat: field views agree with the compiler" {
    const S = struct { a: u8, b: []const u8 };
    const fs = structFields(S);
    try std.testing.expectEqual(@as(usize, 2), fs.len);
    try std.testing.expectEqualStrings("a", fs[0].name);
    try std.testing.expectEqual(u8, fs[0].type);
    try std.testing.expectEqualStrings("b", fs[1].name);

    const E = enum(u8) { one, two = 5 };
    const es = enumFields(E);
    try std.testing.expectEqual(@as(usize, 2), es.len);
    try std.testing.expectEqualStrings("one", es[0].name);
    try std.testing.expectEqual(@as(comptime_int, 5), es[1].value);

    try std.testing.expect(pointerIsConst(*const u8));
    try std.testing.expect(!pointerIsConst(*u8));
}
