#!/usr/bin/env python3
"""
build_blob_arm.py -- rebuild the round-4 libiAP2 blob with the ARM EABI
UDP syscall fix, then redo the ELF surgery on the PRISTINE library.

Why (2026-11-07):
  iap2_rg_blob.c used socketcall (syscall 102) with an x86-style args[]
  vector. That is x86 / ARM-OABI. The head unit is ARM EABI (its own
  libc-2.15.so was disassembled: socket=281, bind=282, sendto=290; EABI
  slot 102 is sys_ni_syscall -> ENOSYS). The old blob could not emit a
  single UDP datagram. The source is now fixed to direct ARM syscalls.

This driver replaces build.sh + elf_surgery.py, both of which need
readelf/objcopy (not installed here). Everything is done with zig's cc/lld
plus a small pure-Python ELF reader.

Steps:
  1. Fixed-point iteration: the C blob must know, at COMPILE time, the
     final link addresses of rg_dispatch / S / rg_maneuver_icon, because
     it runs at an arbitrary DSO load base and file-scope statics are
     addressed absolutely. Recompile until the -D values equal the linked
     symbol addresses.
  2. Emit the flat blob image from all SHF_ALLOC sections except NOBITS
     (this is exactly what objcopy -O binary does).
  3. ELF surgery on the pristine libiAP2.so.1.0.0: append the blob at
     file/vaddr 0x68000, write the three branch words, repurpose the
     PT_NOTE phdr as a PT_LOAD for the blob.
  4. Verify: branch targets, PT_LOAD coverage, icon map contents.

Outputs: blob_arm.elf, blob_arm.bin, libiAP2.func.so, blob_arm.meta.json
"""
import json
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)                            # work/
TREE = os.path.join(BASE, 'hidden', 'firmware', 'work', 'svp')
PRISTINE = os.path.join(TREE, 'lib', 'libiAP2.so.1.0.0')
PY = sys.executable

BLOB_VADDR = 0x68000
SITES = {
    0x3fb80: 'rg_entry_startid',      # P1 Device_StartIdentificationMessage
    0x3ec30: 'rg_entry_accepted',     # P3 Device_IdentificationAcceptedMessage
    0x3f888: 'rg_entry_append',       # P2 IdentificationInformation tail
    0x18c34: 'rg_entry_tick',         # v3diag S2: iAP2TimerRunTick entry
    0x3f8a4: 'rg_entry_ident_done',   # v3diag2b: after PutPacketInSequence
    0x3f6ac: 'rg_entry_fillptr',      # v3diag2c: connect the declaration lists
    0x19d40: 'rg_entry_dispatch',    # v3diag2h: personality-table dispatcher tap
    0x19d64: 'rg_entry_cbk',         # v3diag2i: lazy callback-slot repair
    0x3ecf0: 'rg_entry_idac',        # v3diag2k: IdentificationAccepted mode-1 mapping probe
    # v3diag2: 0x1aea8 (MsgTab_PutIdentifers) REMOVED -- dead code, the
    # S1 snapshot now runs inside P2 (rg_append_component) instead.
}
WHITELIST_BYTES = 4 * len(SITES) + 32   # branch words + the repurposed phdr
MAP_SIZE = 54


def run(cmd, **kw):
    r = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        print('CMD:', ' '.join(cmd))
        print(r.stdout[-3000:])
        print(r.stderr[-3000:])
        raise RuntimeError(f'command failed rc={r.returncode}')
    return r


def zig(*a):
    return [PY, '-m', 'ziglang'] + list(a)


def sections(d):
    shoff, = struct.unpack_from('<I', d, 32)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 46)
    out = []
    for i in range(shnum):
        v = struct.unpack_from('<IIIIIIIIII', d, shoff + i * shentsize)
        out.append(dict(nm=v[0], type=v[1], flags=v[2], addr=v[3],
                        off=v[4], size=v[5], link=v[6], info=v[7],
                        align=v[8], ent=v[9]))
    st = out[shstrndx]['off']
    for s in out:
        e = d.find(b'\0', st + s['nm'])
        s['name'] = d[st + s['nm']:e].decode('ascii', 'replace')
    return out


def symbols(d):
    secs = sections(d)
    out = {}
    for s in secs:
        if s['type'] != 2:            # SHT_SYMTAB
            continue
        strs = secs[s['link']]
        for i in range(s['size'] // 16):
            o = s['off'] + i * 16
            nm, val, sz, info, oth, shn = struct.unpack_from('<IIIBBH', d, o)
            e = d.find(b'\0', strs['off'] + nm)
            name = d[strs['off'] + nm:e].decode('ascii', 'replace')
            if name:
                out[name] = val
    return out


def flat_image(d):
    """objcopy -O binary equivalent for a flat, single-base image."""
    secs = sections(d)
    end_file = 0
    end_mem = 0
    chunks = []
    for s in secs:
        if not (s['flags'] & 0x2) or s['addr'] < BLOB_VADDR:   # SHF_ALLOC
            continue
        end_mem = max(end_mem, s['addr'] + s['size'])
        if s['type'] == 8:                                       # SHT_NOBITS
            continue
        chunks.append((s['addr'] - BLOB_VADDR,
                       d[s['off']:s['off'] + s['size']]))
        end_file = max(end_file, s['addr'] + s['size'] - BLOB_VADDR)
    buf = bytearray(end_file)
    for off, b in chunks:
        buf[off:off + len(b)] = b
    return bytes(buf), end_mem - BLOB_VADDR


def branch_word(site, target):
    off = (target - (site + 8)) >> 2
    assert -0x800000 <= off < 0x800000, 'branch out of range'
    return 0xEA000000 | (off & 0xFFFFFF)


def check_eabi_syscalls(blob, base=BLOB_VADDR):
    """Guard the whole point of this rebuild: no socketcall on ARM EABI.

    Looks at the actual emitted machine words, not the C source, so a
    future recompile that silently falls back to syscall 102 fails here.
    Encodings (little endian, ARM state, cond=AL):
      0xEF000000  svc #0          (EABI syscall dispatch, nr in r7)
      0xEF000066  svc #102        (socketcall -- x86 / ARM-OABI only)
      movw r7,#imm16  ==  0xE3007000 | (imm & 0xfff) | ((imm >> 12) << 16)
                      =>  (w & 0xFFF0F000) == 0xE3007000
      mov  r7,#imm12  ==  0xE3A07000 | imm12 (small nr like time=13 uses
                          this, not movw)

    The r7 setup can be hoisted well ahead of the svc by -O2 (observed
    13 instructions for time=13), so the back-scan window is generous.
    In this blob r7 is used ONLY as the syscall number, so an unrelated
    r7 write cannot masquerade as a valid one.

    blob v2 relaxed the old "exactly 2 svc sites" rule: rg_diag_emit is
    static and gets inlined at every call site (register/subscribe/
    append/emit/recv), so the count is no longer 2 and pinning it would
    just be a tripwire on unrelated edits. The real invariant is the
    semantics, so each svc #0 is required to be preceded by an r7 load
    whose n is one of the three numbers the blob is allowed to use.
    Anything else -- including 102 -- fails.
    """
    ALLOWED = {
    13:  'time',            # ENOSYS on this kernel, kept for history
    78:  'gettimeofday',    # diag timestamp + resubscribe timer (wall clock)
    263: 'clock_gettime',   # CLOCK_MONOTONIC, v3func2 state0_gap_ms ONLY.
                            #   The wall clock jumps a full day when CarPlay
                            #   connects (2026-11-15 12:34, mid-drive), which
                            #   would turn a real 30 s gap into 86,400,000 ms.
                            #   Read-only syscall.
    281: 'socket',
    290: 'sendto',
}
    words = [int.from_bytes(blob[i:i + 4], 'little')
             for i in range(0, len(blob) - 3, 4)]
    def find(w):
        return [i for i, x in enumerate(words) if x == w]
    svc102 = find(0xEF000066)
    assert not svc102, ('socketcall(102) is back: '
                        f'{[hex(base + 4 * i) for i in svc102]}')

    def r7_imm(i):
        """imm of `mov r7,#imm` or `movw r7,#imm` at word index i, else None."""
        w = words[i]
        if (w & 0xFFF0F000) == 0xE3007000:           # movw r7,#imm16
            return (w & 0xFFF) | (((w >> 16) & 0xF) << 12)
        if (w & 0xFFFFF000) == 0xE3A07000:           # mov r7,#imm12
            imm12 = w & 0xFFF
            rot = (imm12 >> 8) & 0xF
            imm8 = imm12 & 0xFF
            ror = (32 - 2 * rot) & 31
            return ror == 0 and imm8                 # small non-rotated only
        return None

    svc0 = find(0xEF000000)
    assert svc0, 'no svc #0 at all -- blob cannot make syscalls'
    seen = {}
    for si in svc0:
        nr = None
        for back in range(1, 33):           # -O2 may hoist r7 setup far up
            if si - back < 0:
                break
            v = r7_imm(si - back)
            if v:
                nr = v
                break
        where = hex(base + 4 * si)
        assert nr, f'svc #0 at {where} has no mov r7,#n before it'
        assert nr in ALLOWED, (f'svc #0 at {where} uses syscall {nr}, '
                               f'not one of {sorted(ALLOWED)}')
        seen.setdefault(nr, []).append(where)

    assert 281 in seen and 290 in seen, \
        f'EABI syscall numbers missing: socket=281 {seen.get(281)}, ' \
        f'sendto=290 {seen.get(290)}'
    print('EABI syscalls: ' + ', '.join(
        f'{ALLOWED[k]}={k}@' + '/'.join(v) for k, v in sorted(seen.items()))
        + f'; {len(svc0)} svc #0 sites, no svc #102')


def check_abs_movw_movt(blob, base, whitelist):
    """Guard the -fno-pic absolute-addressing trap (v3func4g-fix1).

    A file-scope static in a -fno-pic build is NOT reached through
    base + VADDR: the compiler emits movw/movt with its LINK-TIME ABSOLUTE
    address. That is what happened to `g_probe_inited` in func4g -- it was
    linked at 0x6bc58, and the running blob read that byte out of
    ipodservice's address space. It happened to be 0x14 (non-zero), so the
    one-time init silently never ran, and the matching `strb` at blob
    offset 0x686a0 would have written into a read-only segment the moment
    the byte read 0 -> SIGSEGV -> CarPlay grey.

    The only addresses a correct blob may form absolutely are the three it
    reaches through rg_opaque_u32(): the handler, the state struct and the
    icon map. Everything else in [BLOB_VADDR, BLOB_VADDR+0x8000) is a bug.

    Encoding (ARM state, cond=AL):
      movw Rd,#imm16 : 0xE3000000 | imm4<<16 | Rd<<12 | imm12
      movt Rd,#imm16 : 0xE3400000 | imm4<<16 | Rd<<12 | imm12
    The pair is matched on Rd within a 4-instruction window (the compiler
    sometimes puts one instruction in between).
    """
    words = [int.from_bytes(blob[i:i + 4], 'little')
             for i in range(0, len(blob) - 3, 4)]

    def is_movw(w):
        return (w >> 28) == 0xE and (w & 0x0FF00000) == 0x03000000

    def is_movt(w):
        return (w >> 28) == 0xE and (w & 0x0FF00000) == 0x03400000

    def imm16(w):
        return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)

    def rd(w):
        return (w >> 12) & 0xF

    bad = []
    for i, w in enumerate(words):
        if not is_movw(w):
            continue
        r, lo = rd(w), imm16(w)
        for j in range(i + 1, min(i + 17, len(words))):
            if is_movt(words[j]) and rd(words[j]) == r:
                tgt = (imm16(words[j]) << 16) | lo
                if base <= tgt < base + 0x8000 and tgt not in whitelist:
                    bad.append((base + 4 * i, r, tgt))
                break
    if bad:
        for off, r, tgt in bad:
            print(f'  ABS-ADDR at {off:#x} (r{r}) -> {tgt:#x}')
        raise RuntimeError(
            f'{len(bad)} absolute address(es) inside the blob: a '
            f'file-scope static is being addressed absolutely. Move it '
            f'into rg_state (see the g_probe_inited post-mortem).')
    print('abs-addr guard: every movw/movt target in '
          f'[{base:#x}, {base + 0x8000:#x}) is one of '
          f'{{{", ".join(hex(x) for x in sorted(whitelist))}}}')


def main():
    for f in (PRISTINE, os.path.join(HERE, 'iap2_rg_blob.c'),
              os.path.join(HERE, 'iap2_rg_stubs.S'),
              os.path.join(HERE, 'blob.ld'),
              os.path.join(HERE, 'rg_map.h'),
              os.path.join(HERE, 'rg_udp.h')):
        if not os.path.isfile(f):
            raise RuntimeError('missing ' + f)

    CFLAGS = ['-O2', '-mcpu=cortex_a15', '-fno-pic', '-Wall', '-Wextra',
              '-fno-builtin', '-I.']
    hv, sv, mv = 0x60000, 0x69000, 0x69000
    elf = 'blob_arm.elf'
    syms = None
    for it in range(10):
        run(zig('cc', '-target', 'arm-freestanding-eabi', *CFLAGS,
                f'-DRG_HANDLER_VADDR={hv}', f'-DRG_STATE_VADDR={sv}',
                f'-DRG_MAP_VADDR={mv}',
                '-c', 'iap2_rg_blob.c', '-o', 'iap2_rg_blob.o'))
        run(zig('cc', '-target', 'arm-freestanding-eabi', *CFLAGS,
                '-c', 'iap2_rg_stubs.S', '-o', 'iap2_rg_stubs.o'))
        run(zig('cc', '-target', 'arm-freestanding-eabi', '-nostdlib',
                '-fuse-ld=lld', '-Wl,-T,blob.ld', '-o', elf,
                'iap2_rg_blob.o', 'iap2_rg_stubs.o'))
        d = open(os.path.join(HERE, elf), 'rb').read()
        syms = symbols(d)
        nh, ns, nm = (syms['rg_dispatch'], syms['S'],
                      syms['rg_maneuver_icon'])
        print(f'  iter {it}: handler={nh:#x} state={ns:#x} map={nm:#x}')
        if (nh, ns, nm) == (hv, sv, mv):
            break
        hv, sv, mv = nh, ns, nm
    else:
        raise RuntimeError('fixed-point iteration did not converge')
    print(f'converged: handler={hv:#x} state={sv:#x} map={mv:#x}')

    d = open(os.path.join(HERE, elf), 'rb').read()
    blob, memsz = flat_image(d)
    open(os.path.join(HERE, 'blob_arm.bin'), 'wb').write(blob)
    print(f'blob image: filesz=0x{len(blob):x} memsz=0x{memsz:x} '
          f'(bss=0x{memsz - len(blob):x})')
    check_eabi_syscalls(blob)
    # v3func4g-fix1: refuse to ship a blob that addresses anything inside
    # itself absolutely. Whitelist = the three vaddrs the C side reaches
    # through rg_opaque_u32(). The converged values are the only legal ones.
    check_abs_movw_movt(blob, BLOB_VADDR, {hv, sv, mv})

    for s in SITES.values():
        assert BLOB_VADDR <= syms[s] < BLOB_VADDR + len(blob), s
    # The icon map must be inside the flat image and contain only the
    # confirmed codes (rg_map.h was rewritten after the calibration).
    mapoff = mv - BLOB_VADDR
    table = blob[mapoff:mapoff + MAP_SIZE]
    # v3func1 (2026-11-14): value domain is now {0,1,2,3}. Code 8 draws
    # NOTHING on this MCU (probe1 f_008: sent 8/800m, screen blank), so
    # the 31 rows that used to emit 8 now emit 1 (straight-up arrow,
    # confirmed on car in probe1 f_006 and the baseline round).
    # v3func3u: the domain is now the set of codes proven by the three
    # on-car sweeps (glyph-table-final-2026-11-15.md), not just {0,1,2,3}.
    # Keep a domain check -- it catches a row regressing to a code that
    # was never measured, which the exact-bytes pin below cannot name.
    # v3func4c (2026-11-17): 7 added. Code 7 is "main road straight + right
    # exit fork", measured in the 2026-11-15 sweep (007.png) and re-read
    # 2026-11-17 for the B-group ruling. The factory navi itself draws 7 at
    # that junction, which is the whole evidence for OFF_RAMP -> 7.
    # This is a NECESSARY companion to the B-group table change: the domain
    # check exists to catch a row regressing to a never-measured code, and 7
    # is now measured, so it belongs in the set.
    # v3func6f (2026-12-21): 49 (0x31) added. Calibrated from 049.png and
    # verified on-car in v3func6e (2026-12-20 Donghai roundabout exit 4, -179 deg);
    # index 19 (MT_U_TURN_AT_ROUNDABOUT) updated 0d (13) -> 31 (49).
    ALLOWED = {0, 1, 2, 3, 4, 5, 7, 9, 11, 12, 13, 20, 21, 49, 97, 98}
    assert len(table) == MAP_SIZE and set(table) <= ALLOWED, \
        f'icon map at {mv:#x} is wrong: {table.hex()} (unmeasured code: ' \
        f'{sorted(set(table) - ALLOWED)})'
    # Pin the exact 54 bytes, not just the domain: a domain check would
    # still pass if one row regressed to another legal code.
    # v3func6c Item 1: indices 52..53 updated 15 14 (21/20) -> 04 05 (4/5);
    # indices 22..23 stay 15 14 (21/20).
    # v3func6f: index 19 updated 0d (13) -> 31 (49).
    EXPECTED_MAP = bytes.fromhex(
        '010203010d01010107010c010c04050101010d310203151461620d0c010101010101010101010101010101010101010b090405010405')
    assert table == EXPECTED_MAP, (
        f'icon map mismatch at {mv:#x}\n  got  {table.hex()}\n  want {EXPECTED_MAP.hex()}')
    assert table[1] == 2 and table[2] == 3, 'LEFT/RIGHT not 2/3'
    print(f'icon map @ {mv:#x}: {table.hex()}')

    # ---- ELF surgery on the PRISTINE library ---------------------------
    orig = bytearray(open(PRISTINE, 'rb').read())
    (ei, e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
     e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
     e_shstrndx) = struct.unpack_from('<16sHHIIIIIHHHHHH', orig, 0)
    assert e_phoff == 52 and e_phentsize == 32
    phdrs = [list(struct.unpack_from('<IIIIIIII', orig, e_phoff + 32 * i))
             for i in range(e_phnum)]
    notes = [i for i, p in enumerate(phdrs) if p[0] == 4]
    assert len(notes) == 1, f'expected one PT_NOTE, got {len(notes)}'
    ni = notes[0]
    print(f'pristine lib {len(orig)} B, {e_phnum} phdrs, '
          f'PT_NOTE at index {ni}')

    data = bytearray(orig)
    if len(data) < BLOB_VADDR:
        data.extend(b'\0' * (BLOB_VADDR - len(data)))
    data[BLOB_VADDR:BLOB_VADDR + len(blob)] = blob
    words = {}
    for site, name in SITES.items():
        w = branch_word(site, syms[name])
        struct.pack_into('<I', data, site, w)
        words[site] = w
        print(f'  site {site:#x} -> {name} @ {syms[name]:#x}: {w:#010x}')
    # p_flags MUST include PF_W (2).
    #
    # 2026-11-10 POST-MORTEM (v2 bricked CarPlay): the old value was 5
    # (PF_R|PF_X) -- READ-ONLY code. But rg_state S is linked into this
    # very segment's .bss (S @ RG_STATE_VADDR, size 208, exactly filling
    # the tail of p_memsz). Every write to S faults with SIGSEGV.
    #   * v1 never hit it: P1 only wrote the STOCK library's merged
    #     tables (a different, RW PT_LOAD), and S was only touched by
    #     rg_handle_* / rg_emit_if_changed -- a path that never ran on
    #     the car (0 guidance frames). A latent landmine.
    #   * v2 put `st->c_p1++` on the FIRST LINE of rg_register, i.e. in
    #     the very first identification hook. ipodservice segfaulted
    #     before rg_diag_emit (at the END of the function) could send
    #     anything -> CarPlay grey, zero rgdiag: lines.
    # 7 = PF_R|PF_W|PF_X. W^X is weakened, but this is a read-only
    # rootfs on a closed embedded head unit; the alternative (splitting
    # into two PT_LOADs) needs a second phdr and an overlapping-mapping
    # experiment we cannot validate offline. Fix the fault first, with
    # ONE variable, per the project's "一包一变量" rule.
    struct.pack_into('<IIIIIIII', data, e_phoff + 32 * ni,
                     1, BLOB_VADDR, BLOB_VADDR, BLOB_VADDR,
                     len(blob), memsz, 7, 0x8000)

    out = os.path.join(HERE, 'libiAP2.func.so')
    open(out, 'wb').write(bytes(data))

    # ---- verify the shipped file ---------------------------------------
    got = open(out, 'rb').read()
    assert len(got) == BLOB_VADDR + len(blob)
    assert got[BLOB_VADDR:BLOB_VADDR + len(blob)] == blob
    assert got[mv:mv + MAP_SIZE] == table
    for site, w in words.items():
        assert struct.unpack_from('<I', got, site)[0] == w
    ph = struct.unpack_from('<IIIIIIII', got, e_phoff + 32 * ni)
    assert ph == (1, BLOB_VADDR, BLOB_VADDR, BLOB_VADDR,
                  len(blob), memsz, 7, 0x8000)
    # HARD REGRESSION GUARD: rg_state S lives in this segment's .bss.
    # If the segment is not writable, the first hook to touch a counter
    # kills ipodservice (v2, 2026-11-10). Never let a read-only segment
    # out of this builder again.
    assert ph[6] & 0x2, 'appended PT_LOAD is read-only but S lives in it'
    state_vaddr = int(syms['S'])
    assert BLOB_VADDR <= state_vaddr < BLOB_VADDR + memsz, \
        f'S @ {state_vaddr:#x} outside appended PT_LOAD'
    # rg_state size comes from the linked .bss, not a hard-coded 208:
    # v3diag added the S1 snapshot + S2 retry fields, so this must track
    # the real layout or the guard silently stops protecting anything.
    # 2026-11-15 (v3func2): this used to be state_vaddr + bss_size, which is
    # only correct while S happens to be the FIRST object in .bss. v3func2
    # added a 4-byte `g_probe_inited` ahead of it, and the guard then reported
    # a 4-byte overrun that did not exist. Judge by the section, not by S.
    bss = next(s for s in sections(d) if s['name'] == '.bss')
    bss_size = bss['size']
    assert bss['addr'] + bss['size'] <= BLOB_VADDR + memsz, \
        f'.bss ends at {bss["addr"] + bss["size"]:#x}, past memsz end ' \
        f'{BLOB_VADDR + memsz:#x}'
    print(f'perm guard: appended PT_LOAD flags={ph[6]} (RWX), '
          f'S @ {state_vaddr:#x}, .bss {bss_size} B ends '
          f'{bss["addr"] + bss["size"]:#x} <= memsz end '
          f'{BLOB_VADDR + memsz:#x}')
    # Every pristine byte must survive EXCEPT two deliberately edited
    # regions: the three 4-byte ARM branch words, and the 32-byte PT_NOTE
    # phdr we repurpose as PT_LOAD. The phdr table lives at offset 180 --
    # far before min(SITES)=0x3ec30 -- so the old "got[:first] == orig[:first]"
    # assertion could never pass. Compare a whitelist instead.
    allowed = {}
    for site, w in words.items():
        for i in range(4):
            allowed[site + i] = struct.unpack_from('<B', got, site + i)[0]
    phoff = e_phoff + 32 * ni
    for i in range(32):
        allowed[phoff + i] = got[phoff + i]
    unexpected = [i for i in range(len(orig))
                  if got[i] != orig[i] and allowed.get(i) != got[i]]
    assert not unexpected, \
        f'unexpected byte changes: {[hex(i) for i in unexpected[:16]]}'
    actual = [i for i in range(len(orig)) if got[i] != orig[i]]
    assert len(allowed) == WHITELIST_BYTES and 0 < len(actual) <= WHITELIST_BYTES, \
        f'changed byte count out of range: {len(actual)}'
    print(f'pristine preserved: {len(orig) - len(actual)} B untouched, '
          f'{len(actual)} edits, all inside the {WHITELIST_BYTES}-byte whitelist '
          f'(3 branch words + 1 phdr)')

    meta = dict(handler_vaddr=hv, state_vaddr=sv, map_vaddr=mv,
                blob_filesz=len(blob), blob_memsz=memsz,
                branch_words={f'{k:#x}': f'{v:#010x}' for k, v in words.items()},
                entries={v: f'{syms[v]:#x}' for v in SITES.values()},
                icon_map=table.hex())
    with open(os.path.join(HERE, 'blob_arm.meta.json'), 'w') as f:
        json.dump(meta, f, indent=2)
    print(f'wrote {os.path.basename(out)}: {len(got)} B')
    print('SELF-CHECK: ALL PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
