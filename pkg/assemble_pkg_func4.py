#!/usr/bin/env python3
"""assemble_pkg_func4.py -- build the v3func4 flash package.

Base: the v3func3u package's svp.bin, pinned by MD5. The pin is the whole
point of this script: this workspace holds TWO lineages (the hud/ handover
line and the older work/ v3diag2l line) and ~/Downloads already contains a
v3diag2l package that is NEWER by mtime. Assembling on top of the wrong one
produces a package that boots, reports a plausible tag, and silently throws
away every fix since 11-13 -- the most expensive kind of mistake here.

Three members are replaced, everything else is copied member-for-member
with its original TarInfo (mode / uid / gid / mtime / uname / gname / type).

  ./bin/cphudd              <- build/cphudd.new       (+52 B: stage-8 log branch)
  ./lib/libiAP2.so.1.0.0    <- build/04-脚本/libiAP2.func.so (3 map rows + probe)
  ./etc/init.sh             <- 03-源码/init.sh        (boot tag -> pkg-v3func4)

./lib/libiAP2.so is a SYMLINK to .1.0.0 and is left untouched.

gzip container keeps the factory header: MTIME 0x6af96794, XFL 2, OS 0xff,
raw deflate stream (no zlib wrapper), so the member list stays readable by
the head unit's own updater.

Usage:
  python assemble_pkg_func4.py [--base PATH] [--out PATH]

Self-check at the end: reopen the produced svp.bin, verify member count,
the three replaced members' bytes, and that every other member's payload
is byte-identical to the source.
"""
import argparse
import gzip
import hashlib
import io
import os
import sys
import tarfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
HUD = os.path.dirname(HERE)
BLD = HERE   # v3func4e: this build dir holds the three members

# v3func3u -- the package on the car as of 2026-11-16 morning.
BASE_MD5 = '7171fc2a9a4478c25147a601a961ffa5'
BASE_SIZE = 171722422
BASE_CANDIDATES = [
    os.path.expanduser('~/Downloads/fun3u包/svp.bin'),
    os.path.expanduser('~/Downloads/阿特兹HUD-v3func3u-刷机包/svp.bin'),
    os.path.expanduser('~/Downloads/阿特兹HUD-v3func3-刷机包/svp.bin'),
    os.path.expanduser('~/Downloads/v3func3u/svp.bin'),
]

OUT_DEFAULT = os.path.join(BLD, 'svp_v3func6c.bin')

REPLACE = {
    './bin/cphudd':           os.path.join(BLD, 'cphudd.new'),
    './lib/libiAP2.so.1.0.0': os.path.join(BLD, 'libiAP2.func.so'),
    './etc/init.sh':          os.path.join(BLD, 'init.sh'),
}

GZ_MTIME = 0x6af96794
GZ_XFL   = 2
GZ_OS    = 0xff
LEVEL    = 6


def find_base(explicit):
    if explicit:
        return explicit
    for p in BASE_CANDIDATES:
        if os.path.isfile(p):
            return p
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', help='v3func3u svp.bin (default: search ~/Downloads)')
    ap.add_argument('--out', default=OUT_DEFAULT)
    a = ap.parse_args()

    src_path = find_base(a.base)
    if not src_path or not os.path.isfile(src_path):
        print('BASE svp.bin NOT FOUND.', file=sys.stderr)
        print('Searched:', file=sys.stderr)
        for p in BASE_CANDIDATES:
            print('   ', p, file=sys.stderr)
        print('\nThe v3func3u base package is not on this machine. Copy it over and'
              '\nre-run, or pass --base <path>. Do NOT assemble on top of another'
              '\nlineage (v3diag2l / fix3 / factory): the three replaced members'
              '\nwould be correct but every other member would roll back.', file=sys.stderr)
        return 2

    src = open(src_path, 'rb').read()
    md5 = hashlib.md5(src).hexdigest()
    print('base %s' % src_path)
    print('     %d B  md5 %s' % (len(src), md5))
    if md5 != BASE_MD5:
        print('\nBASE MD5 MISMATCH', file=sys.stderr)
        print('  want %s  (%d B)' % (BASE_MD5, BASE_SIZE), file=sys.stderr)
        print('  got  %s  (%d B)' % (md5, len(src)), file=sys.stderr)
        print('Refusing to assemble on an unpinned base.', file=sys.stderr)
        return 3

    assert src[:2] == b'\x1f\x8b', 'svp.bin is not gzip'
    raw = gzip.decompress(src)
    print('tar %d B' % len(raw))

    tf = tarfile.open(fileobj=io.BytesIO(raw))
    members = tf.getmembers()
    print('members %d' % len(members))

    newbytes = {}
    for k, v in REPLACE.items():
        if not os.path.isfile(v):
            print('missing input %s -> %s' % (k, v), file=sys.stderr)
            return 4
        newbytes[k] = open(v, 'rb').read()
        print('  replace %-24s %8d B' % (k, len(newbytes[k])))

    buf = io.BytesIO()
    out = tarfile.open(fileobj=buf, mode='w', format=tarfile.GNU_FORMAT)
    n_rep = 0
    for m in members:
        if m.name in newbytes:
            data = newbytes[m.name]
            m.size = len(data)          # TarInfo uses __slots__; mutate in place
            out.addfile(m, io.BytesIO(data))
            n_rep += 1
        else:
            f = tf.extractfile(m) if m.isreg() else None
            out.addfile(m, f)
    out.close()
    assert n_rep == len(REPLACE), 'replaced %d of %d' % (n_rep, len(REPLACE))
    newraw = buf.getvalue()
    print('new tar %d B' % len(newraw))

    # gzip with the factory header, raw deflate
    co = zlib.compressobj(LEVEL, zlib.DEFLATED, -15)
    body = co.compress(newraw) + co.flush()
    crc = zlib.crc32(newraw) & 0xffffffff
    # FLG=0x08 -> FNAME present ("svp.bin\0"), exactly like the factory file
    hdr = bytes([0x1f, 0x8b, 0x08, 0x08]) + \
          GZ_MTIME.to_bytes(4, 'little') + bytes([GZ_XFL, GZ_OS]) + b'svp.bin\x00'
    trailer = crc.to_bytes(4, 'little') + (len(newraw) & 0xffffffff).to_bytes(4, 'little')
    packed = hdr + body + trailer
    open(a.out, 'wb').write(packed)
    pmd5 = hashlib.md5(packed).hexdigest()
    print('wrote %s  %d B  md5 %s' % (os.path.basename(a.out), len(packed), pmd5))

    # ---- self-check ----
    chk = gzip.decompress(open(a.out, 'rb').read())
    assert chk == newraw, 'gzip round-trip mismatch'
    tf2 = tarfile.open(fileobj=io.BytesIO(chk))
    ms2 = tf2.getmembers()
    assert len(ms2) == len(members), 'member count changed'
    diffs = []
    for x, y in zip(members, ms2):
        assert x.name == y.name, 'order changed at %s' % x.name
        for f in ('mode', 'uid', 'gid', 'uname', 'gname', 'type'):
            assert getattr(x, f) == getattr(y, f), 'meta %s differs on %s' % (f, x.name)
        if x.name in newbytes:
            got = tf2.extractfile(y).read()
            assert got == newbytes[x.name], 'payload wrong on %s' % x.name
            diffs.append(x.name)
        else:
            if x.isreg():
                da = tf.extractfile(x).read()
                db = tf2.extractfile(y).read()
                assert da == db, 'payload changed on %s' % x.name
    print('SELF-CHECK ALL PASS: %d members, replaced %s, all others byte-identical'
          % (len(ms2), diffs))
    open(a.out + '.md5', 'w', newline='\n').write('%s  svp.bin\n' % pmd5)
    # Read the tag out of the init.sh that actually went into the package.
    # This used to be a literal 'pkg-v3func4', which meant the line printed
    # a tag it had never checked -- the same "量具恒零" shape as the rest of
    # this project's scars. It now reports what is really in the member.
    import re as _re
    body = newbytes['./etc/init.sh'].decode('utf-8', 'replace')
    hit = _re.search(r'boot \$\(date\) ([A-Za-z0-9._+-]+)', body)
    print('BOOT TAG: %s  (read back from ./etc/init.sh)' % (hit.group(1) if hit else '?'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
