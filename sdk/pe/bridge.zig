// SPDX-License-Identifier: Apache-2.0
// Instantiate ordinary SDK calls from compiler-translated C declarations.
const std = @import("std");
const c = @import("pe-types");
const Entry = struct {
    id: u32,
    name: []const u8,
    mode32: u8,
    plans: []const u8,
    result: []const u8,
    return_status: u8,
};
const data = @embedFile("manifest");
const entry_count = blk: {
    @setEvalBranchQuota(2_000_000);
    break :blk std.mem.count(u8, data, "\n") - 1;
};
const Manifest = struct { abi: u64, exports: [entry_count]Entry };
const manifest = blk: {
    @setEvalBranchQuota(10_000_000);
    var lines = std.mem.tokenizeScalar(u8, data, '\n');
    var parsed: Manifest = undefined;
    parsed.abi = std.fmt.parseInt(u64, lines.next().?, 10) catch unreachable;
    for (&parsed.exports) |*entry| {
        var fields = std.mem.tokenizeScalar(u8, lines.next().?, '\t');
        entry.id = std.fmt.parseInt(u32, fields.next().?, 10) catch unreachable;
        entry.name = fields.next().?;
        entry.result = fields.next().?;
        entry.plans = fields.next().?;
        entry.mode32 = fields.next().?[0];
        entry.return_status = fields.next().?[0];
        std.debug.assert(fields.next() == null);
    }
    std.debug.assert(lines.next() == null);
    break :blk parsed;
};
const names_data = @embedFile("names");
const names = blk: {
    @setEvalBranchQuota(10_000_000);
    const Name = struct { id: u32, library: []const u8, name: []const u8, mask: u8, domain: u32, implementation: u32 };
    var parsed: [std.mem.count(u8, names_data, "\n")]Name = undefined;
    var lines = std.mem.tokenizeScalar(u8, names_data, '\n');
    for (&parsed) |*entry| {
        var fields = std.mem.tokenizeScalar(u8, lines.next().?, '\t');
        entry.id = std.fmt.parseInt(u32, fields.next().?, 10) catch unreachable;
        entry.library = fields.next().?;
        entry.name = fields.next().?;
        entry.mask = std.fmt.parseInt(u8, fields.next().?, 10) catch unreachable;
        entry.domain = std.fmt.parseInt(u32, fields.next().?, 10) catch unreachable;
        entry.implementation = std.fmt.parseInt(u32, fields.next().?, 10) catch unreachable;
        std.debug.assert(fields.next() == null);
    }
    break :blk parsed;
};

fn scalar(comptime T: type, value: u64, handle: bool, bits: u32) T {
    const widened = if (handle) c.wani_pe_decode_handle(bits, value) else value;
    return switch (@typeInfo(T)) {
        .pointer => @ptrFromInt(@as(usize, @truncate(widened))),
        .optional => if (widened == 0) null else scalar(@typeInfo(T).optional.child, widened, false, bits),
        .int => @bitCast(@as(std.meta.Int(.unsigned, @bitSizeOf(T)), @truncate(widened))),
        .@"enum" => @enumFromInt(@as(std.meta.Tag(T), @truncate(widened))),
        .@"union", .@"struct" => @bitCast(widened),
        else => @compileError("Unsupported ordinary SDK parameter: " ++ @typeName(T)),
    };
}

fn result(value: anytype) u64 {
    const T = @TypeOf(value);
    return switch (@typeInfo(T)) {
        .void => 0,
        .pointer => @intFromPtr(value),
        .optional => if (value) |pointer| @intFromPtr(pointer) else 0,
        .int => @as(std.meta.Int(.unsigned, @bitSizeOf(T)), @bitCast(value)),
        .@"enum" => result(@intFromEnum(value)),
        .@"union", .@"struct" => @bitCast(value),
        .noreturn => unreachable,
        else => @compileError("Unsupported ordinary SDK result: " ++ @typeName(T)),
    };
}

fn read32(address: u64, offset: usize) u32 {
    const pointer: [*]const u8 = @ptrFromInt(@as(usize, @intCast(address)) + offset);
    return std.mem.readInt(u32, pointer[0..4], .little);
}

fn write32(address: u64, offset: usize, value: u64) void {
    const pointer: [*]u8 = @ptrFromInt(@as(usize, @intCast(address)) + offset);
    std.mem.writeInt(u32, pointer[0..4], @truncate(value), .little);
}

const Scratch = struct {
    security: c.SECURITY_ATTRIBUTES = undefined,
    registry_attributes: c.OBJECT_ATTRIBUTES = undefined,
    registry_unicode: c.UNICODE_STRING = undefined,
    client_id: c.CLIENT_ID = undefined,
    registry_handle: usize = 0,
    overlapped: c.OVERLAPPED = undefined,
    words: ?[*]usize = null,
    length: usize = 0,

    fn prepare(self: *Scratch, comptime entry: Entry, comptime index: usize, arguments: [*]const u64) !u64 {
        const address = arguments[index];
        if (address == 0) return 0;
        switch (entry.plans[index]) {
            's' => {
                if (read32(address, 0) != 12) return error.InvalidSecurityAttributes;
                self.security = .{ .nLength = @sizeOf(c.SECURITY_ATTRIBUTES), .lpSecurityDescriptor = @ptrFromInt(read32(address, 4)), .bInheritHandle = @bitCast(read32(address, 8)) };
                return @intFromPtr(&self.security);
            },
            'o' => {
                if (@sizeOf(usize) == 4) return address;
                if (comptime std.mem.eql(u8, entry.name, "PostQueuedCompletionStatus")) return address;
                self.overlapped = std.mem.zeroes(c.OVERLAPPED);
                self.overlapped.Internal = read32(address, 0);
                self.overlapped.InternalHigh = read32(address, 4);
                const bytes = std.mem.asBytes(&self.overlapped);
                const offset = 2 * @sizeOf(usize);
                std.mem.writeInt(u32, bytes[offset..][0..4], read32(address, 8), .little);
                std.mem.writeInt(u32, bytes[offset + 4 ..][0..4], read32(address, 12), .little);
                self.overlapped.hEvent = scalar(c.HANDLE, read32(address, 16), true, 32);
                return @intFromPtr(&self.overlapped);
            },
            'k' => return @intFromPtr(&self.registry_handle),
            'O' => {
                // PE32 encodes RootDirectory even on a 32-bit SDK.
                if (read32(address, 0) != 24) return error.InvalidRegistryAttributes;
                const name = read32(address, 8);
                if (name != 0) self.registry_unicode = read_unicode(name);
                self.registry_attributes = .{
                    .Length = @sizeOf(c.OBJECT_ATTRIBUTES),
                    .RootDirectory = scalar(c.HANDLE, read32(address, 4), true, 32),
                    .ObjectName = if (name != 0) &self.registry_unicode else null,
                    .Attributes = read32(address, 12),
                    .SecurityDescriptor = @ptrFromInt(read32(address, 16)),
                    .SecurityQualityOfService = @ptrFromInt(read32(address, 20)),
                };
                return @intFromPtr(&self.registry_attributes);
            },
            'C' => {
                if (@sizeOf(usize) == 4) return address;
                self.client_id = .{
                    .UniqueProcess = scalar(c.HANDLE, read32(address, 0), false, 32),
                    .UniqueThread = scalar(c.HANDLE, read32(address, 4), false, 32),
                };
                return @intFromPtr(&self.client_id);
            },
            'U' => {
                if (@sizeOf(usize) == 4) return address;
                self.registry_unicode = read_unicode(address);
                return @intFromPtr(&self.registry_unicode);
            },
            'w', 'v', 'a', 'A' => {
                const array = comptime std.mem.eql(u8, entry.name, "WaitForMultipleObjects") or
                    std.mem.eql(u8, entry.name, "WaitForMultipleObjectsEx") or
                    std.mem.eql(u8, entry.name, "NtWaitForMultipleObjects") or
                    std.mem.eql(u8, entry.name, "GetProcessHeaps") or
                    std.mem.eql(u8, entry.name, "RtlGetProcessHeaps");
                self.length = if (array) @intCast(arguments[0]) else 1;
                if (self.length > 1024 * 1024) return error.InvalidLayout;
                const memory = c.RtlAllocateHeap(c.GetProcessHeap(), 0, @max(self.length, 1) * @sizeOf(usize)) orelse return error.OutOfMemory;
                self.words = @ptrCast(@alignCast(memory));
                for (self.words.?[0..self.length], 0..) |*word, offset| {
                    const value = read32(address, offset * 4);
                    word.* = @truncate(if (entry.plans[index] == 'a' or entry.plans[index] == 'A') c.wani_pe_decode_handle(32, value) else @as(u64, value));
                }
                return @intFromPtr(self.words.?);
            },
            else => return address,
        }
    }

    fn read_unicode(address: u64) c.UNICODE_STRING {
        const lengths = read32(address, 0);
        return .{ .Length = @truncate(lengths), .MaximumLength = @truncate(lengths >> 16),
            .Buffer = @ptrFromInt(read32(address, 4)) };
    }

    fn commit(self: *Scratch, comptime plan: u8, address: u64) void {
        if (address == 0) return;
        if (plan == 'o' and @sizeOf(usize) == 8) {
            write32(address, 0, self.overlapped.Internal);
            write32(address, 4, self.overlapped.InternalHigh);
        }
        if (plan == 'k') write32(address, 0, self.registry_handle);
        if (plan == 'w' or plan == 'a') {
            for (self.words.?[0..self.length], 0..) |word, offset| write32(address, offset * 4, word);
        }
    }

    fn finish(self: *Scratch, comptime plan: u8) u32 {
        if (plan == 'k') {
            var encoded: u64 = 0;
            const status = c.wani_pe_encode_handle(32, self.registry_handle, &encoded);
            if (status != 0) {
                _ = c.RegCloseKey(@ptrFromInt(self.registry_handle));
                return status;
            }
            self.registry_handle = @intCast(encoded);
            return 0;
        }
        if (plan != 'w' and plan != 'a') return 0;
        if (self.words) |words| for (words[0..self.length]) |word| {
            if (plan == 'w' and word > std.math.maxInt(u32)) return 2;
        };
        if (plan == 'a') if (self.words) |words| for (words[0..self.length]) |*word| {
            var encoded: u64 = 0;
            const status = c.wani_pe_encode_handle(32, word.*, &encoded);
            if (status != 0) return status;
            word.* = @intCast(encoded);
        };
        return 0;
    }

    fn deinit(self: *Scratch) void {
        if (self.words) |words| _ = c.RtlFreeHeap(c.GetProcessHeap(), 0, words);
    }
};

fn invoke(comptime entry: Entry, bits: u32, arguments: [*]const u64, count: u32, output: *u64) u32 {
    const function = @field(c, entry.name);
    const Function = @TypeOf(function);
    const info = @typeInfo(Function).@"fn";
    comptime {
        std.debug.assert(!info.is_var_args);
        const Return = info.return_type.?;
        if (std.mem.eql(u8, entry.result, "void")) std.debug.assert(Return == void or Return == noreturn);
        if (@typeInfo(Return) == .optional) {
            const Child = @typeInfo(Return).optional.child;
            if (@typeInfo(Child) == .pointer) std.debug.assert(@typeInfo(@typeInfo(Child).pointer.child) != .@"fn");
        }
    }
    const convert = bits == 32;
    if (count != info.params.len) return 1;
    if (convert and @sizeOf(usize) == 8 and entry.mode32 == '0') return 2;
    var tuple: std.meta.ArgsTuple(Function) = undefined;
    var scratch: [info.params.len]Scratch = @splat(.{});
    defer for (&scratch) |*item| item.deinit();
    inline for (info.params, 0..) |parameter, index| {
        if (convert and @sizeOf(usize) == 8 and entry.plans[index] == 'l' and arguments[index] != 0) return 2;
        const T = parameter.type.?;
        const argument = if (convert) scratch[index].prepare(entry, index, arguments) catch |failure| {
            if (failure == error.InvalidSecurityAttributes) {
                c.SetLastError(87);
                output.* = if (entry.return_status == 'e') 87 else 0;
                return 0;
            }
            if (failure == error.InvalidRegistryAttributes) {
                output.* = 0xc000000d;
                return 0;
            }
            return if (failure == error.OutOfMemory) 8 else 3;
        } else arguments[index];
        const widened: u64 = if (bits == 32 and entry.plans[index] == 'i') @bitCast(@as(i64, @as(i32, @bitCast(@as(u32, @truncate(argument)))))) else argument;
        tuple[index] = scalar(T, widened, entry.plans[index] == 'h', bits);
    }
    output.* = result(@call(.auto, function, tuple));
    const succeeded = switch (entry.return_status) {
        'b' => output.* != 0,
        'e' => output.* == 0,
        'n' => @as(i32, @bitCast(@as(u32, @truncate(output.*)))) >= 0,
        else => true,
    };
    if (comptime std.mem.eql(u8, entry.result, "handle")) {
        const status = c.wani_pe_encode_handle(bits, output.*, output);
        if (status != 0) return status;
    }
    if (convert) inline for (info.params, 0..) |_, index| {
        if (succeeded or (entry.plans[index] != 'a' and entry.plans[index] != 'k')) {
            if (comptime std.mem.eql(u8, entry.name, "GetProcessHeaps") or std.mem.eql(u8, entry.name, "RtlGetProcessHeaps")) {
                scratch[index].length = @intCast(@min(scratch[index].length, output.*));
            }
            const status = scratch[index].finish(entry.plans[index]);
            if (status != 0) return status;
        }
    };
    if (convert) inline for (info.params, 0..) |_, index| {
        if (comptime std.mem.eql(u8, entry.name, "PostQueuedCompletionStatus")) continue;
        if (succeeded or (entry.plans[index] != 'a' and entry.plans[index] != 'k')) scratch[index].commit(entry.plans[index], arguments[index]);
    };
    if (bits == 32 and comptime std.mem.eql(u8, entry.result, "pointer")) {
        if (output.* > std.math.maxInt(u32)) return 2;
    }
    return 0;
}

export fn wani_pe_auto_invoke(bits: u32, id: u32, arguments: [*]const u64, count: u32, output: *u64) u32 {
    @setEvalBranchQuota(2_000_000);
    inline for (manifest.exports) |entry| {
        if (id == entry.id) return invoke(entry, bits, arguments, count, output);
    }
    return 1;
}

export fn wani_pe_auto_abi() u64 {
    return manifest.abi;
}

export fn wani_pe_export_domain(id: u32) u32 {
    for (names) |entry| if (entry.id == id) return entry.domain;
    return c.WANI_CRT_DOMAIN_COUNT;
}

export fn wani_pe_export_target(id: u32) u32 {
    for (names) |entry| if (entry.id == id) return entry.implementation;
    return std.math.maxInt(u32);
}

export fn wani_pe_find_export(library: [*:0]const u8, name: [*:0]const u8, bits: u32) u32 {
    const mask: u8 = switch (bits) {
        32 => 1,
        64 => 2,
        else => return std.math.maxInt(u32),
    };
    for (names) |entry| {
        if (entry.mask & mask != 0 and std.ascii.eqlIgnoreCase(entry.library, std.mem.span(library)) and std.mem.eql(u8, entry.name, std.mem.span(name))) return entry.id;
    }
    return std.math.maxInt(u32);
}

const sdk_names = blk: {
    @setEvalBranchQuota(10_000_000);
    const bytes = @embedFile("sdk_names");
    const Name = struct { function: *const anyopaque, library: []const u8, name: []const u8, mask: u8 };
    var parsed: [std.mem.count(u8, bytes, "\n")]Name = undefined;
    var lines = std.mem.tokenizeScalar(u8, bytes, '\n');
    for (&parsed) |*entry| {
        var fields = std.mem.tokenizeScalar(u8, lines.next().?, '\t');
        entry.function = @ptrCast(&@field(c, fields.next().?));
        entry.library = fields.next().?;
        entry.name = fields.next().?;
        entry.mask = std.fmt.parseInt(u8, fields.next().?, 10) catch unreachable;
        std.debug.assert(fields.next() == null);
    }
    break :blk parsed;
};

export fn wani_sdk_address(library: [*:0]const u8, name: [*:0]const u8) usize {
    const mask: u8 = if (@bitSizeOf(usize) == 32) 1 else 2;
    for (sdk_names) |entry| {
        if (entry.mask & mask != 0 and std.ascii.eqlIgnoreCase(entry.library, std.mem.span(library)) and std.mem.eql(u8, entry.name, std.mem.span(name))) return @intFromPtr(entry.function);
    }
    return 0;
}
