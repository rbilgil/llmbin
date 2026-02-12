#!/usr/bin/env python3
"""
Hand-crafted Mach-O ARM64 executable — "Hello World!" via raw syscalls.
Python is used purely as a byte-writing tool (a hex editor).

Uses LC_MAIN + dyld, matching the structure macOS expects:
  __PAGEZERO, __TEXT, __LINKEDIT, LC_LOAD_DYLINKER, LC_LOAD_DYLIB,
  LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_SYMTAB, LC_DYSYMTAB,
  LC_MAIN, LC_BUILD_VERSION
"""
import struct

PAGE = 0x4000
MH_MAGIC_64      = 0xFEEDFACF
CPU_TYPE_ARM64   = 0x0100000C
MH_EXECUTE       = 2
MH_FLAGS         = 0x00200085  # NOUNDEFS|DYLDLINK|TWOLEVEL|PIE

LC_SEGMENT_64    = 0x19
LC_SYMTAB        = 0x02
LC_DYSYMTAB      = 0x0B
LC_LOAD_DYLIB    = 0x0C
LC_LOAD_DYLINKER = 0x0E
LC_MAIN          = 0x80000028
LC_BUILD_VERSION = 0x32
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_DYLD_EXPORTS_TRIE   = 0x80000033

def seg(name):
    return name.encode().ljust(16, b'\0')

# ────────────────────────────────────────────────────────
# ARM64 machine code  (8 instructions = 32 bytes + string)
#
#   mov  x0, #1           ; fd = stdout
#   adr  x1, msg          ; pointer to string (PC + 28)
#   mov  x2, #13          ; byte count
#   mov  x16, #4          ; SYS_write
#   svc  #0x80            ; BSD syscall
#   mov  x0, #0           ; exit status
#   mov  x16, #1          ; SYS_exit
#   svc  #0x80            ; BSD syscall
# msg:
#   "Hello World!\n"      ; 13 bytes
# ────────────────────────────────────────────────────────
def arm64_code():
    P = '<I'
    c  = struct.pack(P, 0xD2800020)  # mov  x0, #1
    c += struct.pack(P, 0x100000E1)  # adr  x1, #+28
    c += struct.pack(P, 0xD28001A2)  # mov  x2, #13
    c += struct.pack(P, 0xD2800090)  # mov  x16, #4
    c += struct.pack(P, 0xD4001001)  # svc  #0x80
    c += struct.pack(P, 0xD2800000)  # mov  x0, #0
    c += struct.pack(P, 0xD2800030)  # mov  x16, #1
    c += struct.pack(P, 0xD4001001)  # svc  #0x80
    c += b'Hello World!\n'           # 13 bytes
    return c

# ────────────────────────────────────────────────────────
# __LINKEDIT payload
# ────────────────────────────────────────────────────────
def build_linkedit():
    d = bytearray()
    # dyld_chained_fixups_header (28 bytes)
    d += struct.pack('<IIIIIII', 0, 28, 44, 44, 0, 1, 0)
    # dyld_chained_starts_in_image: 3 segments, no fixups
    d += struct.pack('<IIII', 3, 0, 0, 0)
    fixups_sz = len(d)  # 44
    # export trie (empty)
    exp_off = len(d)
    d += b'\x00' * 8
    exp_sz = 8
    # string table
    str_off = len(d)
    d += b'\x00' * 4
    str_sz = 4
    return bytes(d), fixups_sz, exp_off, exp_sz, str_off, str_sz

# ────────────────────────────────────────────────────────
# Mach-O construction
# ────────────────────────────────────────────────────────
# Load command sizes (each multiple of 8):
#   __PAGEZERO          72
#   __TEXT + 1 sect      152
#   __LINKEDIT           72
#   LC_MAIN              24
#   LC_LOAD_DYLINKER     32
#   LC_LOAD_DYLIB        56
#   LC_SYMTAB            24
#   LC_DYSYMTAB          80
#   LC_BUILD_VERSION     24
#   LC_DYLD_CHAINED_FIXUPS  16
#   LC_DYLD_EXPORTS_TRIE    16

LC_SIZES = [72, 152, 72, 24, 32, 56, 24, 80, 24, 16, 16]
N_CMDS   = len(LC_SIZES)  # 11
CMDS_SZ  = sum(LC_SIZES)  # 568
HDR_SZ   = 32
PAD      = 32             # room for codesign's LC_CODE_SIGNATURE
CODE_OFF = HDR_SZ + CMDS_SZ + PAD

code_bytes = arm64_code()
TEXT_VM  = 0x100000000
LINKEDIT_OFF = PAGE

le_data, fix_sz, exp_off, exp_sz, str_off, str_sz = build_linkedit()

# ── Assemble ──
b = bytearray()

# Header
b += struct.pack('<IIIIIIII',
    MH_MAGIC_64, CPU_TYPE_ARM64, 0, MH_EXECUTE,
    N_CMDS, CMDS_SZ, MH_FLAGS, 0)

# __PAGEZERO
b += struct.pack('<II', LC_SEGMENT_64, 72)
b += seg('__PAGEZERO')
b += struct.pack('<QQQQ', 0, 0x100000000, 0, 0)
b += struct.pack('<IIII', 0, 0, 0, 0)

# __TEXT
b += struct.pack('<II', LC_SEGMENT_64, 152)
b += seg('__TEXT')
b += struct.pack('<QQQQ', TEXT_VM, PAGE, 0, PAGE)
b += struct.pack('<IIII', 5, 5, 1, 0)
b += seg('__text'); b += seg('__TEXT')
b += struct.pack('<QQ', TEXT_VM + CODE_OFF, len(code_bytes))
b += struct.pack('<II', CODE_OFF, 2)
b += struct.pack('<II', 0, 0)
b += struct.pack('<I', 0x80000400)
b += struct.pack('<III', 0, 0, 0)

# __LINKEDIT
b += struct.pack('<II', LC_SEGMENT_64, 72)
b += seg('__LINKEDIT')
b += struct.pack('<QQQQ', TEXT_VM + PAGE, PAGE, LINKEDIT_OFF, len(le_data))
b += struct.pack('<IIII', 1, 1, 0, 0)

# LC_MAIN
b += struct.pack('<II', LC_MAIN, 24)
b += struct.pack('<QQ', CODE_OFF, 0)

# LC_LOAD_DYLINKER
dl = b'/usr/lib/dyld\x00'
dlsz = (12 + len(dl) + 7) & ~7
b += struct.pack('<III', LC_LOAD_DYLINKER, dlsz, 12)
b += dl.ljust(dlsz - 12, b'\0')

# LC_LOAD_DYLIB
dy = b'/usr/lib/libSystem.B.dylib\x00'
dysz = (24 + len(dy) + 7) & ~7
b += struct.pack('<II', LC_LOAD_DYLIB, dysz)
b += struct.pack('<I', 24)
b += struct.pack('<III', 2, 0x05510000, 0x10000)
b += dy.ljust(dysz - 24, b'\0')

# LC_SYMTAB
soff = LINKEDIT_OFF + str_off
b += struct.pack('<II', LC_SYMTAB, 24)
b += struct.pack('<IIII', soff, 0, soff, str_sz)

# LC_DYSYMTAB
b += struct.pack('<II', LC_DYSYMTAB, 80)
b += b'\0' * 72

# LC_BUILD_VERSION
b += struct.pack('<II', LC_BUILD_VERSION, 24)
b += struct.pack('<IIII', 1, 0x000F0000, 0x000F0400, 0)

# LC_DYLD_CHAINED_FIXUPS
b += struct.pack('<IIII', LC_DYLD_CHAINED_FIXUPS, 16, LINKEDIT_OFF, fix_sz)

# LC_DYLD_EXPORTS_TRIE
b += struct.pack('<IIII', LC_DYLD_EXPORTS_TRIE, 16, LINKEDIT_OFF + exp_off, exp_sz)

assert len(b) == HDR_SZ + CMDS_SZ
b += b'\0' * PAD
assert len(b) == CODE_OFF

b += code_bytes
b += b'\0' * (PAGE - len(b))
b += le_data

with open('hello', 'wb') as f:
    f.write(b)

print(f"Wrote {len(b)} bytes to 'hello'")
print(f"  {len(code_bytes)} bytes of code+data at offset 0x{CODE_OFF:X}")
print("Run: chmod +x hello && codesign --sign - --force hello")
