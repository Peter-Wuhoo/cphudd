# cphudd — Mazda Atenza CarPlay Navigation to HUD Patch

Mazda Atenza (2017 GW3J-31-025.1-M, TI DRA7xx, Desay SV G5 J71R) CarPlay navigation-to-HUD daemon (`cphudd`) and `libiAP2.so.1.0.0` ARM EABI patch blob.

## Repository Layout

- `pkg/` — C sources (`cphudd.c`, `iap2_rg_blob.c`, `iap2_rg_stubs.S`, `rg_map.h`, `rg_udp.h`, `md5.h`), linker script (`blob.ld`), init script (`init.sh`), build/gate/packaging scripts (`build_blob_arm.py`, `abs_gate.py`, `assemble_pkg_func4.py`), desktop unit tests (`rg_dump_test.c`, `cphudd_host_test.c`), and `func4g` gate negative fixture.
- `docs/` — Release notes, audit notes, and change briefs.

## External Binaries (Stored in Google Drive `cphudd/base/`, NOT in Git)

Before building `libiAP2.func.so` or assembling `svp.bin` on a fresh cloud sandbox, download these two files from Google Drive:

1. `libiAP2.so.1.0.0` (416,250 B, pristine factory library) → place at:
   ```
   hidden/firmware/work/svp/lib/libiAP2.so.1.0.0
   ```
2. `svp.bin` (171,722,422 B, `v3func3u` pinned base, MD5 `7171fc2a9a4478c25147a601a961ffa5`) → place at:
   ```
   base/svp.bin
   ```

## Cloud / Linux Build & Verification

```bash
# 1. Install ziglang (one-time per fresh sandbox)
python3 -m venv .venv && .venv/bin/pip install ziglang

# 2. Build ARM libiAP2 blob & run 16-word movw/movt gate
.venv/bin/python pkg/build_blob_arm.py
.venv/bin/python pkg/abs_gate.py --bin pkg/blob_arm.func4g.bin --meta pkg/blob_arm.func4g.meta.json  # expect FAIL
.venv/bin/python pkg/abs_gate.py --bin pkg/blob_arm.bin --meta pkg/blob_arm.meta.json                # expect PASS

# 3. Cross-compile cphudd (ARM EABI, GLIBC 2.4)
.venv/bin/python -m ziglang cc -target arm-linux-gnueabihf.2.4 -O2 -Wall -Wextra -Werror \
  -o pkg/cphudd.new pkg/cphudd.c -ldl

# 4. Run desktop unit tests
.venv/bin/python -m ziglang cc -O2 -Wall -Wextra -Werror -o pkg/rg_dump_test pkg/rg_dump_test.c && ./pkg/rg_dump_test
.venv/bin/python -m ziglang cc -O2 -Wall -Wextra -Werror -o pkg/cphudd_host_test pkg/cphudd_host_test.c && ./pkg/cphudd_host_test

# 5. Assemble svp.bin
mkdir -p output-flash
.venv/bin/python pkg/assemble_pkg_func4.py --base base/svp.bin --out output-flash/svp.bin
```
