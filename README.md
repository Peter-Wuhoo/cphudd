# cphudd — Mazda Atenza CarPlay Navigation to HUD Bridge

Open-source CarPlay turn-by-turn navigation & lane-guidance bridge for the **2017 FAW Mazda Atenza** (`GW3J-31-025.1-M`, TI DRA7xx / Desay SV G5 J71R infotainment unit, stock MXNavi).

The stock head unit supports Apple CarPlay but only renders navigation prompts on the Active Driving Display (HUD) from the built-in factory navigator. `cphudd` intercepts CarPlay iAP2 Route Guidance messages (`0x5200`–`0x5204`) inside `libiAP2.so` via a position-independent ARM EABI C blob and forwards normalized turn arrows, distances, and multi-lane guidance frames over loopback UDP to a lightweight user-space daemon (`cphudd`) that drives the HUD IPC channel (`0x725c` / `0x725d` / `0x725e`).

> **Disclaimer**: This repository contains **only original open-source code, build/verification tooling, unit tests, and documentation**. No proprietary OEM firmware, stock shared libraries, or copyrighted assets are included or redistributed.

---

## Key Features

- **In-Process iAP2 Route Guidance Hook (`pkg/iap2_rg_blob.c`, `pkg/iap2_rg_stubs.S`)**
  - Freestanding (`-nostdlib`, zero external library calls) ARM EABI patch appended as a new `PT_LOAD` segment to `libiAP2.so.1.0.0`, verified by an automated 16-word `movw`/`movt` absolute-address gate (`pkg/abs_gate.py`).
  - Subscribes to iAP2 Route Guidance (`0x5200`) and parses `0x5201` (state/distance/lane index), `0x5202` (unbounded TLV maneuver stream), and `0x5204` (multi-lane guidance cards).
  - **Calibrated Roundabout Compass Needles (`38–49`)**: Extracts `TLV 0x0B` exit angles (`int16 BE`, degrees, `0° = straight`, `-` left / `+` right) and quantizes to the HUD's 12-sector CCW compass-needle glyph family via $\theta = (180^\circ - \alpha) \bmod 360^\circ$.
  - **Roundabout Entry Preview (`t=6`)**: Looks ahead within the current route's maneuver ring (`+1..+8`) to preview the upcoming exit needle before entering the roundabout, stopping at any non-roundabout maneuver.
  - **Multi-App Compatibility**: Verified on-car with both **Apple Maps** (exit-angle compass needles + entry preview) and **Baidu Maps** (`t=19` roundabout U-turn aligned to glyph `49`, highway ramp/exit keyword split on `t=53`, 32-slot maneuver ring).
  - **Lane Guidance Cache & Deferred Flush**: 32-slot indexed lane cache (`LC10`/`LC16`), `PREFERRED`-only solid-arrow status remapping, lone-hollow suppression, and 10 s deferred clear across route transitions.
- **HUD Daemon (`pkg/cphudd.c`)**
  - Cross-compiled for `arm-linux-gnueabihf` targeting **GLIBC 2.4** (verified zero newer symbol versions).
  - Drives HUD turn/distance/lane IPC, implements the `725e` knock rule for long-distance lane windows, Stage-19 `JUNC` diagnostic reassembly, and incremental SD/USB log rotation (`sdcopy`).

---

## Repository Layout

```text
pkg/
  iap2_rg_blob.c            # Freestanding ARM iAP2 Route Guidance parser & UDP emitter
  iap2_rg_stubs.S           # ARM entry trampolines for libiAP2.so hook sites
  rg_map.h                  # 54-entry iAP2 ManeuverType -> HUD glyph code table
  rg_udp.h                  # Loopback UDP wire protocol (36 B pkt / 160 B diag)
  cphudd.c                  # User-space HUD bridge daemon
  init.sh                   # Boot integration script
  md5.h                     # Compact MD5 helper
  blob.ld                   # Linker script for freestanding ARM blob
  build_blob_arm.py         # Iterative ARM blob compiler, ELF patcher & self-checker
  abs_gate.py               # Automated movw/movt absolute-address whitelist gate
  assemble_pkg_func4.py     # Update package assembler (requires user-supplied base image)
  rg_dump_test.c            # 132-case host unit test suite for iap2_rg_blob.c
  cphudd_host_test.c        # 34-case host unit test suite for cphudd.c
  blob_arm.func4g.bin       # Negative-control fixture for abs_gate.py
  blob_arm.func4g.meta.json # Metadata for negative-control fixture
docs/                       # Release notes, calibration records, and audit summaries
```

---

## Building & Running Tests

### Prerequisites

- Python 3.10+ and `ziglang` (provides the `arm-linux-gnueabihf.2.4` cross-compiler and host C compiler without external sysroots):

```bash
python3 -m venv .venv
.venv/bin/pip install ziglang
```

### 1. Run Desktop Unit Tests (No OEM Files Required)

```bash
# Blob protocol, roundabout geometry, lane cache & diagnostic tests (132 checks)
.venv/bin/python -m ziglang cc -O2 -Ipkg -o pkg/rg_dump_test pkg/rg_dump_test.c
./pkg/rg_dump_test

# Daemon lane resend, knock rule, sdcopy & JUNC reassembly tests (34 checks)
.venv/bin/python -m ziglang cc -O2 -Wall -Wextra -Werror -Wno-unused-function \
  -Ipkg -o pkg/cphudd_host_test pkg/cphudd_host_test.c
./pkg/cphudd_host_test
```

### 2. Cross-Compile `cphudd` (ARM EABI, GLIBC 2.4)

```bash
.venv/bin/python -m ziglang cc -target arm-linux-gnueabihf.2.4 \
  -O2 -Wall -Wextra -Werror -Ipkg -o pkg/cphudd.new pkg/cphudd.c -ldl
```

### 3. Build `libiAP2.func.so` & Assemble Firmware Update (Requires User-Supplied OEM Files)

Place your own legally obtained stock files (not distributed here) at:
- `hidden/firmware/work/svp/lib/libiAP2.so.1.0.0` (pristine stock `libiAP2.so.1.0.0`)
- `base/svp.bin` (stock/base `svp.bin` archive)

Then build, verify with `abs_gate.py`, and assemble:

```bash
# Compile freestanding ARM blob and patch libiAP2.so.1.0.0
.venv/bin/python pkg/build_blob_arm.py

# Verify 16-word movw/movt absolute-address gate (negative control FAIL, target PASS)
.venv/bin/python pkg/abs_gate.py pkg/blob_arm.func4g.bin pkg/blob_arm.func4g.meta.json
.venv/bin/python pkg/abs_gate.py pkg/blob_arm.bin pkg/blob_arm.meta.json

# Assemble svp.bin update archive
mkdir -p output-flash
.venv/bin/python pkg/assemble_pkg_func4.py --base base/svp.bin --out output-flash/svp.bin
```

---

## Release History

- **`v3func6f` (2026-12-21)** — Map `t=19` (`U_TURN_AT_ROUNDABOUT`) from `13` to calibrated CCW roundabout 6 o'clock glyph `49`, aligning Baidu Maps with Apple Maps at roundabouts. Verified on-car.
- **`v3func6e` (2026-12-18)** — Calibrated `38–49` 12-sector roundabout compass needles from `0x5202` TLV `0x0B`, `t=6` roundabout entry preview, and `6d` diagnostic fixes (`state=0` src filter & `blen = total - 6`). Verified on-car.
- **`v3func6d` (2026-12-18)** — Unbounded `0x5202` TLV iteration and Stage-19 `JUNC` streaming angle diagnostics.
- **`v3func6c` (2026-11-27)** — Highway merge/exit split (`t=52/53` + `"匝道"`/`"去往"` keyword routing), incremental `rgframes.bin` SD copy.
- **`v3func6a` (2026-11-24)** — Lane status remapping (`PREFERRED`-only solid) and real-source `cphudd_host_test`.
- **`v3func6` (2026-11-24)** — 32-slot maneuver ring, `LC10` cache diagnostics, `zero8` hide clear, settle probe, and `725e` lane knock rule.

---

## License

Licensed under the [MIT License](LICENSE).
