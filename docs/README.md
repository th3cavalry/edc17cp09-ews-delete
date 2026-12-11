# EDC17CP09 XDF for X5 35d Swap

**Bosch MED17 (EDC17CP09) · BMW M57N2 3.0d · E70 X5 35d (US) · Engine swap ECU**

TunerPro XDF for HW `0281017487`, App SW `1037550612`, Tuning Protection SW `1037513589`. 2,066 tables across 4 tiers, validated against `int_flash.bin`.

---

## Safety

This XDF is ECU-specific. Do not load it on an ECU whose HW/SW numbers differ. Incorrect addresses can corrupt calibrations and brick the unit.

Keep a known-good flash tool and a backup of the stock dump before flashing any modified binary. Run `python3 tools/validate_xdf.py` after any edit.

---

## Quick Start

```bash
# 1. Verify the XDF against your binary
python3 tools/validate_xdf.py xdf/EDC17CP09_HW0281017487_SW1037550612_X5swap_v0.3.xdf bench_dumps/2012_x5_35d_bench_20261024/int_flash.bin

# 2. Open in TunerPro
#    File → Open Definition → xdf/EDC17CP09_HW0281017487_SW1037550612_X5swap_v0.3.xdf
#    File → Open Binary → bench_dumps/2012_x5_35d_bench_20261024/int_flash.bin

# 3. Tune, save, flash with checksum-verified tool
```

---

## Standalone swap: modules the DDE expects

Each donor module gets its own file in `modules/` (DSC, cluster, JBE, climate, cruise stalk, fuel pump, crash, park brake, ComBox, battery sensor, gear selector, transfer case): who needs it, the DDE faults it causes when missing, and whether to disable or replace it. Start with [DISABLING_MODULES.md](DISABLING_MODULES.md). `tools/dfc_table.py` looks up fault codes and their class bytes in a dump.

---

## Repository Structure

```
edc17cp09-ews-delete/
├── xdf/
│   └── EDC17CP09_HW0281017487_SW1037550612_X5swap_v0.3.xdf    # Main XDF (2,066 tables)
├── modules/                                                     # one file per donor module (standalone)
├── data/dfc_known.yaml                                          # fault codes with a published name
├── tools/
│   ├── validate_xdf.py                                          # Reusable validator
│   └── dfc_table.py                                             # Fault-code / class lookup in a dump
├── ghidra/
│   ├── SweepCalibPointers_UserBin.java                          # Ghidra headless sweep script
│   └── ghidra_sweep_user_bin.json                               # 675 Ghidra-discovered maps
├── bench_dumps/
│   └── 2012_x5_35d_bench_20261024/
│       ├── int_flash.bin        # 2 MB — internal PFlash (App SW #0)
│       ├── ext_flash.bin        # 2 MB — external Spansion (App SW #1)
│       ├── int_eeprom.bin       # 128 KB — VIN, injector data, adaptations
│       └── history.txt          # KessV2 bench read log
├── docs/
│   └── README.md                # This documentation
└── .gitignore
```

---

## XDF v0.3 — 2,066 Tables, 4 Tiers

| Tier | Source | Tables | Validation |
| :--- | :--- | ---: | :--- |
| 1/2 | myankele (re-addressed) | 230 | 200 pass, 29 suspect, 1 fail |
| 3 | X5-donor carryover (address-sanitized) | 1,161 | 1,151 pass, 6 suspect, 4 fail |
| 4 | Ghidra headless (this binary) | 675 | 675 pass (100%) |

Ghidra tier: 476 1D curves (`CURVE`), 199 2D maps (`2D_MAP_WITH_AXIS`). All in app region (file offsets `0x20000-0x17FF03`), validated by code references. Categories: `1D Maps [Ghidra]`, `2D Maps [Ghidra]`.

Run the validator:
```bash
python3 tools/validate_xdf.py xdf/EDC17CP09_HW0281017487_SW1037550612_X5swap_v0.3.xdf bench_dumps/2012_x5_35d_bench_20261024/int_flash.bin
```

---

## Bench Backup

```
bench_dumps/2012_x5_35d_bench_20261024/
├── int_flash.bin        # 2 MB — internal PFlash (App SW #0)
├── ext_flash.bin        # 2 MB — external Spansion (App SW #1)
├── int_eeprom.bin       # 128 KB — VIN, injector data, adaptations
└── history.txt          # KessV2 bench read log (TC1796, CRC32 verified)
```

Verified: `medc17_checksum_tool.py --json` → int_flash 9/9 valid, ext_flash 1/1 valid.

---

## Ghidra Sweep Script

`ghidra/SweepCalibPointers_UserBin.java` runs in Ghidra headless:

- Imports `int_flash.bin` as Raw Binary → TriCore LE 32-bit default
- Sweeps app region (`0x20000-0x180000`) for `ld`/`st`/`lea` operands referencing calibration addresses
- Classifies structures (CURVE, 2D_MAP_WITH_AXIS, SCALAR, DTC_MASK, EMPTY)
- Outputs `ghidra/ghidra_sweep_user_bin.json` with 675 validated maps

```bash
# Requires JDK 21 + Ghidra 12.2
/opt/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless \
  ~/ghidra_proj TestBin.gpr \
  -process "bmw_bosch_edc17cp09_exx_tc1796_bench_fullbackup_4184868305c08a238216001027f8e700_20261024144302_int_flash.bin" \
  -scriptPath ghidra -postScript SweepCalibPointers_UserBin.java
```

---

## Validator Rules

- Reads `DEFAULTS` (`datasizeinbits`, `lsbfirst`) before any check
- Per-axis `mmedelementsizebits` overrides `DEFAULTS`
- `lsbfirst=1` = little-endian; `0` = big-endian
- Constant Z (n>1): suspect by default, fail only if `0x0000`/`0xFFFF`
- Monotonicity: strict/non-strict, ascending/descending
- Fail = OOB or structurally impossible; suspect = verify before trusting
- Exit code 1 if any fail; 0 otherwise

---

## EWS delete (optional, lower priority)

Not needed when the CAS stays with the DDE and EGS (this swap). Kept for builds that drop the CAS.

### EWS gate sites (reference)

Found at original 335d donor offsets in `int_flash.bin`:

- `0x00A4B6` — `8B022022` — Customer Block
- `0x0968D0` — `8B022022` — App SW #0
- `0x0E5F4E` — `8B022022` — App SW #0

Patch: `8B022022` → `00008212` (instruction-gate method).

---

## Limitations

- Labels are best-effort. Table titles derive from Bosch taxonomy and Ghidra structure inference. Verify against vehicle behavior before tuning.
- Axis values: only curves with axes physically stored in flash carry real axis values. Others use linear index axes (`0...N-1`).
- 2D orientation: dimensions are rows x columns. Vehicle-axis orientation of X/Y is not encoded in the ECU layout.
- Ghidra tier maps have inferred dimensions from binary pattern. Treat as starting points, not ground truth.

---

## Credits

- Th3cavalry — project owner, flash acquisition, swap build
- myankele — base XDF for SW 1037550612 (MIT)
- Hermes (Nous Research) — automation, disassembly, XDF generation, validation
- Ghidra / Capstone — TriCore disassembly

---

*Calibration data is provided for research and personal use. Verify every value before use on a moving vehicle.*
