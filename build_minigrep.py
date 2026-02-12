#!/usr/bin/env python3
"""
Hand-crafted Mach-O ARM64 'minigrep' binary.
Python is used only as a hex editor — every instruction is manually encoded.
"""
import struct

# ════════════════════════════════════════════════════════
# ARM64 instruction encoders (the "assembler" I built)
# ════════════════════════════════════════════════════════
def movz(rd, imm16, shift=0):
    return 0xD2800000 | ((shift // 16) << 21) | (imm16 << 5) | rd

def adr(rd, off):
    return 0x10000000 | ((off & 3) << 29) | (((off >> 2) & 0x7FFFF) << 5) | rd

def svc80():
    return 0xD4001001

def cmp_xi(rn, imm12, shift=0):
    sh = 1 if shift == 12 else 0
    return 0xF1000000 | (sh << 22) | (imm12 << 10) | (rn << 5) | 31

def cmp_wi(rn, imm12):
    return 0x71000000 | (imm12 << 10) | (rn << 5) | 31

def cmp_xr(rn, rm):
    return 0xEB000000 | (rm << 16) | (rn << 5) | 31

def cmp_wr(rn, rm):
    return 0x6B000000 | (rm << 16) | (rn << 5) | 31

EQ, NE, CS, LT, GE = 0, 1, 2, 0xB, 0xA

def bcond(cond, off):
    return 0x54000000 | (((off >> 2) & 0x7FFFF) << 5) | cond

def b(off):
    return 0x14000000 | ((off >> 2) & 0x3FFFFFF)

def cbz_w(rt, off):
    return 0x34000000 | (((off >> 2) & 0x7FFFF) << 5) | rt

def ldr_x(rt, rn, off):
    return 0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt

def ldrb(rt, rn, rm):
    return 0x38606800 | (rm << 16) | (rn << 5) | rt

def add_i(rd, rn, imm12, shift=0):
    sh = 1 if shift == 12 else 0
    return 0x91000000 | (sh << 22) | (imm12 << 10) | (rn << 5) | rd

def sub_i(rd, rn, imm12, shift=0):
    sh = 1 if shift == 12 else 0
    return 0xD1000000 | (sh << 22) | (imm12 << 10) | (rn << 5) | rd

def mov_r(rd, rm):
    return 0xAA0003E0 | (rm << 16) | rd

def add_r(rd, rn, rm):
    return 0x8B000000 | (rm << 16) | (rn << 5) | rd

def sub_r(rd, rn, rm):
    return 0xCB000000 | (rm << 16) | (rn << 5) | rd

SP = 31

def boff(src, dst):
    return (dst - src) * 4

# ════════════════════════════════════════════════════════
# The program: 100 ARM64 instructions + string literals
# ════════════════════════════════════════════════════════
def build_code():
    usage = b"Usage: minigrep <keyword> <file>\n"  # 33 bytes
    oerr  = b"error: cannot open file\n"            # 24 bytes
    rerr  = b"error: cannot read file\n"            # 24 bytes

    N = 100  # total instructions
    STR = N * 4  # byte offset where strings start (400)

    ins = [
        # ── Arg check ──
        cmp_xi(0, 3),                  #  0: cmp x0, #3
        bcond(LT, boff(1, 75)),        #  1: b.lt usage
        ldr_x(19, 1, 8),              #  2: ldr x19, [x1, #8]    ; keyword
        ldr_x(20, 1, 16),             #  3: ldr x20, [x1, #16]   ; filename

        # ── strlen(keyword) → x21 ──
        movz(21, 0),                   #  4: x21 = 0
        ldrb(9, 19, 21),              #  5: w9 = keyword[x21]   (strlen_loop)
        cbz_w(9, boff(6, 9)),         #  6: if w9==0 goto 9
        add_i(21, 21, 1),             #  7: x21++
        b(boff(8, 5)),                #  8: goto 5

        # ── open(filename, O_RDONLY) ──
        mov_r(0, 20),                  #  9: x0 = filename       (strlen_done)
        movz(1, 0),                    # 10: x1 = O_RDONLY
        movz(16, 5),                   # 11: x16 = SYS_open
        svc80(),                       # 12: syscall
        bcond(CS, boff(13, 83)),       # 13: b.cs open_error

        mov_r(22, 0),                  # 14: x22 = fd

        # ── Allocate 8KB buffer on stack ──
        sub_i(SP, SP, 2, shift=12),    # 15: sp -= 8192
        add_i(23, SP, 0),             # 16: x23 = sp (buf ptr)

        # ── read(fd, buf, 8192) ──
        mov_r(0, 22),                  # 17: x0 = fd
        add_i(1, SP, 0),              # 18: x1 = sp (buf)
        movz(2, 0x2000),              # 19: x2 = 8192
        movz(16, 3),                   # 20: x16 = SYS_read
        svc80(),                       # 21: syscall
        bcond(CS, boff(22, 91)),       # 22: b.cs read_error

        mov_r(24, 0),                  # 23: x24 = bytes_read

        # ── close(fd) ──
        mov_r(0, 22),                  # 24: x0 = fd
        movz(16, 6),                   # 25: x16 = SYS_close
        svc80(),                       # 26: syscall

        # ── Scan buffer line by line ──
        movz(25, 0),                   # 27: x25 = pos = 0

        # line_loop:
        cmp_xr(25, 24),               # 28: cmp pos, bytes_read
        bcond(GE, boff(29, 71)),       # 29: b.ge done

        mov_r(26, 25),                 # 30: x26 = line_start

        # find_eol:
        cmp_xr(25, 24),               # 31: cmp pos, bytes_read
        bcond(GE, boff(32, 38)),       # 32: b.ge found_eol
        ldrb(9, 23, 25),              # 33: w9 = buf[pos]
        cmp_wi(9, 10),                 # 34: cmp w9, '\n'
        bcond(EQ, boff(35, 38)),       # 35: b.eq found_eol
        add_i(25, 25, 1),             # 36: pos++
        b(boff(37, 31)),              # 37: goto find_eol

        # found_eol:
        sub_r(27, 25, 26),            # 38: x27 = line_len

        # ── Search for keyword in line ──
        cmp_xr(27, 21),               # 39: cmp line_len, kw_len
        bcond(LT, boff(40, 67)),       # 40: b.lt next_line (too short)
        sub_r(28, 27, 21),            # 41: x28 = line_len - kw_len
        add_i(28, 28, 1),             # 42: x28 = num_positions
        movz(9, 0),                    # 43: x9 = search_pos

        # search_loop:
        cmp_xr(9, 28),                # 44: cmp search_pos, limit
        bcond(GE, boff(45, 67)),       # 45: b.ge next_line
        movz(10, 0),                   # 46: x10 = cmp_idx

        # compare_loop:
        cmp_xr(10, 21),               # 47: cmp cmp_idx, kw_len
        bcond(GE, boff(48, 59)),       # 48: b.ge match_found
        add_r(11, 26, 9),             # 49: x11 = line_start + search_pos
        add_r(11, 11, 10),            # 50: x11 += cmp_idx
        ldrb(12, 23, 11),             # 51: w12 = buf[x11]
        ldrb(13, 19, 10),             # 52: w13 = keyword[cmp_idx]
        cmp_wr(12, 13),                # 53: cmp w12, w13
        bcond(NE, boff(54, 57)),       # 54: b.ne compare_done
        add_i(10, 10, 1),             # 55: cmp_idx++
        b(boff(56, 47)),              # 56: goto compare_loop

        # compare_done:
        add_i(9, 9, 1),               # 57: search_pos++
        b(boff(58, 44)),              # 58: goto search_loop

        # match_found: write line to stdout
        add_r(1, 23, 26),             # 59: x1 = buf + line_start
        mov_r(2, 27),                  # 60: x2 = line_len
        cmp_xr(25, 24),               # 61: cmp pos, bytes_read
        bcond(GE, boff(62, 64)),       # 62: b.ge write_line (no \n)
        add_i(2, 2, 1),               # 63: x2++ (include \n)

        # write_line:
        movz(0, 1),                    # 64: x0 = stdout
        movz(16, 4),                   # 65: x16 = SYS_write
        svc80(),                       # 66: syscall

        # next_line:
        cmp_xr(25, 24),               # 67: cmp pos, bytes_read
        bcond(GE, boff(68, 71)),       # 68: b.ge done
        add_i(25, 25, 1),             # 69: pos++ (skip \n)
        b(boff(70, 28)),              # 70: goto line_loop

        # done:
        add_i(SP, SP, 2, shift=12),   # 71: sp += 8192 (restore)
        movz(0, 0),                    # 72: x0 = 0
        movz(16, 1),                   # 73: x16 = SYS_exit
        svc80(),                       # 74: syscall

        # usage:
        movz(0, 2),                    # 75: x0 = stderr
        adr(1, boff(76, N) + 0),       # 76: x1 -> usage_msg
        movz(2, len(usage)),           # 77: x2 = len
        movz(16, 4),                   # 78: x16 = SYS_write
        svc80(),                       # 79: syscall
        movz(0, 1),                    # 80: exit(1)
        movz(16, 1),                   # 81
        svc80(),                       # 82

        # open_error:
        movz(0, 2),                    # 83: x0 = stderr
        adr(1, boff(84, N) + len(usage)),  # 84: x1 -> open_err
        movz(2, len(oerr)),           # 85: x2 = len
        movz(16, 4),                   # 86
        svc80(),                       # 87
        movz(0, 1),                    # 88: exit(1)
        movz(16, 1),                   # 89
        svc80(),                       # 90

        # read_error:
        add_i(SP, SP, 2, shift=12),   # 91: sp += 8192 (restore)
        movz(0, 2),                    # 92: x0 = stderr
        adr(1, boff(93, N) + len(usage) + len(oerr)),  # 93: x1 -> read_err
        movz(2, len(rerr)),           # 94
        movz(16, 4),                   # 95
        svc80(),                       # 96
        movz(0, 1),                    # 97: exit(1)
        movz(16, 1),                   # 98
        svc80(),                       # 99
    ]

    assert len(ins) == N, f"Expected {N} instructions, got {len(ins)}"

    code = b''.join(struct.pack('<I', i) for i in ins)
    code += usage + oerr + rerr
    return code

# ════════════════════════════════════════════════════════
# __LINKEDIT payload (chained fixups + export trie)
# ════════════════════════════════════════════════════════
def build_linkedit():
    d = bytearray()
    # dyld_chained_fixups_header (28 bytes)
    d += struct.pack('<IIIIIII', 0, 28, 44, 44, 0, 1, 0)
    # dyld_chained_starts_in_image: 3 segments, no fixups
    d += struct.pack('<IIII', 3, 0, 0, 0)
    fixups_sz = len(d)  # 44
    # export trie (empty: 2 bytes + padding)
    exp_off = len(d)
    d += b'\x00' * 8
    exp_sz = 8
    # string table
    str_off = len(d)
    d += b'\x00' * 4
    str_sz = 4
    return bytes(d), fixups_sz, exp_off, exp_sz, str_off, str_sz

# ════════════════════════════════════════════════════════
# Mach-O construction
# ════════════════════════════════════════════════════════
PAGE = 0x4000
LC_SIZES = [72, 152, 72, 24, 32, 56, 24, 80, 24, 16, 16]
N_CMDS = len(LC_SIZES)
CMDS_SZ = sum(LC_SIZES)
HDR = 32
PAD = 32
CODE_OFF = HDR + CMDS_SZ + PAD
TEXT_VM = 0x100000000
LINKEDIT_OFF = PAGE

code = build_code()
le_data, fix_sz, exp_off, exp_sz, str_off, str_sz = build_linkedit()

def seg(name):
    return name.encode().ljust(16, b'\0')

out = bytearray()

# Header
out += struct.pack('<IIIIIIII',
    0xFEEDFACF, 0x0100000C, 0, 2, N_CMDS, CMDS_SZ, 0x00200085, 0)

# __PAGEZERO
out += struct.pack('<II', 0x19, 72)
out += seg('__PAGEZERO')
out += struct.pack('<QQQQ', 0, 0x100000000, 0, 0)
out += struct.pack('<IIII', 0, 0, 0, 0)

# __TEXT
out += struct.pack('<II', 0x19, 152)
out += seg('__TEXT')
out += struct.pack('<QQQQ', TEXT_VM, PAGE, 0, PAGE)
out += struct.pack('<IIII', 5, 5, 1, 0)
out += seg('__text'); out += seg('__TEXT')
out += struct.pack('<QQ', TEXT_VM + CODE_OFF, len(code))
out += struct.pack('<II', CODE_OFF, 2)
out += struct.pack('<II', 0, 0)
out += struct.pack('<I', 0x80000400)
out += struct.pack('<III', 0, 0, 0)

# __LINKEDIT
out += struct.pack('<II', 0x19, 72)
out += seg('__LINKEDIT')
out += struct.pack('<QQQQ', TEXT_VM + PAGE, PAGE, LINKEDIT_OFF, len(le_data))
out += struct.pack('<IIII', 1, 1, 0, 0)

# LC_MAIN
out += struct.pack('<II', 0x80000028, 24)
out += struct.pack('<QQ', CODE_OFF, 0)

# LC_LOAD_DYLINKER
dl = b'/usr/lib/dyld\x00'
dlsz = (12 + len(dl) + 7) & ~7
out += struct.pack('<III', 0x0E, dlsz, 12)
out += dl.ljust(dlsz - 12, b'\0')

# LC_LOAD_DYLIB
dy = b'/usr/lib/libSystem.B.dylib\x00'
dysz = (24 + len(dy) + 7) & ~7
out += struct.pack('<II', 0x0C, dysz)
out += struct.pack('<I', 24)
out += struct.pack('<III', 2, 0x05510000, 0x10000)
out += dy.ljust(dysz - 24, b'\0')

# LC_SYMTAB
soff = LINKEDIT_OFF + str_off
out += struct.pack('<II', 0x02, 24)
out += struct.pack('<IIII', soff, 0, soff, str_sz)

# LC_DYSYMTAB
out += struct.pack('<II', 0x0B, 80)
out += b'\0' * 72

# LC_BUILD_VERSION
out += struct.pack('<II', 0x32, 24)
out += struct.pack('<IIII', 1, 0x000F0000, 0x000F0400, 0)

# LC_DYLD_CHAINED_FIXUPS
out += struct.pack('<IIII', 0x80000034, 16, LINKEDIT_OFF, fix_sz)

# LC_DYLD_EXPORTS_TRIE
out += struct.pack('<IIII', 0x80000033, 16, LINKEDIT_OFF + exp_off, exp_sz)

assert len(out) == HDR + CMDS_SZ
out += b'\0' * PAD
assert len(out) == CODE_OFF

out += code
out += b'\0' * (PAGE - len(out))
out += le_data

with open('minigrep', 'wb') as f:
    f.write(out)

print(f"Wrote {len(out)} bytes to 'minigrep'")
print(f"  {len(code)} bytes of code+data at offset 0x{CODE_OFF:X}")
print("Run: chmod +x minigrep && codesign --sign - --force minigrep")
