#!/usr/bin/env python3
"""abs_gate.py -- standalone check for absolute movw/movt references.

WHY (v3func4g-fix1, 2026-11-22)
  A file-scope static in a -fno-pic build is addressed ABSOLUTELY, not via
  base + VADDR. `g_probe_inited` was linked at 0x6bc58 in func4g: the blob
  read that byte out of ipodservice's address space, it happened to be 0x14
  (non-zero), so the one-time init never ran -- and the matching strb at
  blob offset 0x686a0 would have written into a read-only segment the moment
  that byte read 0, i.e. SIGSEGV and a grey CarPlay.

  Only three addresses may legitimately be formed absolutely: the handler,
  the state struct and the icon map (the C side reaches those through
  rg_opaque_u32()). Anything else inside [BLOB_VADDR, BLOB_VADDR+0x8000) is
  a bug.

USAGE
  python abs_gate.py <blob.bin> [meta.json]

  With meta.json (blob_arm.meta.json) the whitelist is read from
  handler_vaddr / state_vaddr / map_vaddr. Without it the whitelist is
  empty, so ANY absolute reference inside the blob fails -- useful as a
  blunt check.

SELF-VERIFICATION RECORD (func4g, expected FAIL)
  blob_arm.func4g.bin + blob_arm.meta.json (0x6b978 / 0x6bc5c / 0x6bb90)
    -> ABS-ADDR at 0x68668 (r12) -> 0x6bc58   <-- g_probe_inited
  fix1 blob -> PASS
"""
import json
import os
import sys

BLOB_VADDR = 0x68000
SPAN = 0x8000


def check(blob, base, whitelist):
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
                if base <= tgt < base + SPAN and tgt not in whitelist:
                    bad.append((base + 4 * i, r, tgt))
                break
    return bad


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    meta = sys.argv[2] if len(sys.argv) > 2 else None
    wl = set()
    if meta and os.path.isfile(meta):
        m = json.load(open(meta))
        wl = {m['handler_vaddr'], m['state_vaddr'], m['map_vaddr']}
    blob = open(path, 'rb').read()
    print('blob %s: %d B' % (os.path.basename(path), len(blob)))
    print('whitelist: %s' % (sorted(hex(x) for x in wl) or '(empty)'))
    bad = check(blob, BLOB_VADDR, wl)
    if bad:
        for off, r, tgt in bad:
            print('  ABS-ADDR at %#x (r%d) -> %#x' % (off, r, tgt))
        print('RESULT: FAIL (%d absolute reference%s outside the whitelist)'
              % (len(bad), '' if len(bad) == 1 else 's'))
        return 1
    print('RESULT: PASS (no absolute reference outside the whitelist)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
