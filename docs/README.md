# EDC17CP09 Swap Library

**Bosch EDC17CP09 (DDE7.3) · BMW M57N2 3.0d · running the DDE standalone in an engine swap**

Notes, data and tools for running an E70 X5 35d DDE outside its donor car: which donor modules the DDE expects, what it logs when they're gone, and how each can be disabled or replaced. One file per module, so you keep the modules you still use and ignore the rest.

Reference build: 2011 X5 35d engine, DDE, 6HP28 + EGS, transfer case and CAS (all married, CAS kept) in a 3rd-gen Tacoma, with a CAN gateway between the BMW and Toyota buses. Other swaps can use the same files.

Nothing in here has been bench-verified yet.

---

## Related repos

| Repo | What's there |
|---|---|
| [EDC17CP09-Master-XDF-Library](https://github.com/th3cavalry/EDC17CP09-Master-XDF-Library) | TunerPro XDFs for EDC17CP09 (the X5 swap XDF moved there) |
| [ESP32-S3-CANBUS-Gateway](https://github.com/th3cavalry/ESP32-S3-CANBUS-Gateway) | CAN gateway: translates and emulates frames between donor and chassis |

No flash dumps or XDFs are kept in this repo. Use your own dump; the tools read it from wherever it is.

---

## Start here

1. Read [DISABLING_MODULES.md](DISABLING_MODULES.md): what's known, the module table, the order to work in, and PT-CAN termination.
2. Open the module files you're removing in [`modules/`](../modules).
3. Look up the DDE fault codes in your own dump:

```bash
python3 tools/dfc_table.py /path/to/int_flash.bin --known          # codes with a published name
python3 tools/dfc_table.py /path/to/int_flash.bin --codes 4992 CD87
python3 tools/dfc_table.py /path/to/int_flash.bin --csv > dfc.csv  # all 1,240
```

Default offsets are for SW `1037550612` (HW `0281017487`). For other software pass `--num-offset` / `--cls-offset`; the sanity line at the top tells you if they look wrong.

---

## Modules

| Module | Plan in the reference build | File |
|---|---|---|
| DSC (ABS/traction) | replaced by gateway from Toyota ABS/VSC | [dsc](../modules/dsc.yaml) |
| KOMBI (cluster) | disable | [kombi](../modules/kombi.yaml) |
| JBE (body gateway) | disable | [jbe](../modules/jbe.yaml) |
| IHKA (climate) | disable | [ihka](../modules/ihka.yaml) |
| SZL (cruise stalk) | disable | [szl](../modules/szl.yaml) |
| EKP (fuel pump) | decide | [ekp](../modules/ekp.yaml) |
| ACSM (crash) | disable, see safety note | [acsm](../modules/acsm.yaml) |
| EMF (park brake) | unknown | [emf](../modules/emf.yaml) |
| ComBox | disable | [combox](../modules/combox.yaml) |
| IBS + generator (BSD) | keep | [ibs-generator](../modules/ibs-generator.yaml) |
| GWS (gear selector) | replaced by ESP32 | [gws-shifter](../modules/gws-shifter.yaml) |
| VTG / ATC700 | replaced by ESP32 | [vtg-xdrive](../modules/vtg-xdrive.yaml) |
| EWS bypass (CAS immobilizer check, in-DDE) | optional — skip while CAS stays married | [ews](../modules/ews.yaml) |

---

## Repository structure

```
EDC17CP09-Swap-Library/
├── modules/                 # one file per donor module
├── data/dfc_known.yaml      # fault codes with a published name and source
├── tools/
│   ├── dfc_table.py         # fault-code / class-byte lookup in a dump (read-only)
│   └── validate_xdf.py      # check an XDF's tables against a dump
├── ghidra/
│   ├── SweepCalibPointers_UserBin.java   # Ghidra headless sweep script
│   └── ghidra_sweep_user_bin.json        # 675 maps found in SW 1037550612
├── bench_dumps/             # bench read logs only (no .bin files)
└── docs/
    ├── README.md
    └── DISABLING_MODULES.md
```

---

## Tools

**dfc_table.py** reads the DDE's fault table (DFES_numDFC, 1,240 codes) and the class byte for each (DFES_Cls) from a dump. It never writes to the dump. Names come from `data/dfc_known.yaml`; only add a code there when a source names it.

**validate_xdf.py** checks an XDF against a dump: axis monotonicity, constant filler, out-of-bounds reads. It reads the XDF's own `DEFAULTS` (size, byte order) before checking.

```bash
python3 tools/validate_xdf.py YOUR.xdf /path/to/int_flash.bin [--json]
```

Fail = out of bounds or structurally impossible; suspect = verify before trusting. Exit code 1 if anything fails.

**Ghidra sweep** (`ghidra/SweepCalibPointers_UserBin.java`) imports `int_flash.bin` as raw TriCore LE, sweeps the app region (`0x20000-0x180000`) for `ld`/`st`/`lea` operands that point at calibration data, and classifies what it finds (CURVE, 2D_MAP_WITH_AXIS, SCALAR, DTC_MASK, EMPTY).

```bash
# Requires JDK 21 + Ghidra 12.2
analyzeHeadless ~/ghidra_proj Proj.gpr -import /path/to/int_flash.bin \
  -scriptPath ghidra -postScript SweepCalibPointers_UserBin.java
```

---

## EWS bypass (optional, lower priority)

Patches the immobilizer check out of the DDE's own calibration, so it stops waiting on the CAS at startup. Not a donor module to disable — it lives in the DDE's flash, not in another ECU. Most swaps need it, since most don't keep the CAS; skip it only while the CAS stays married to the DDE and EGS (the reference build keeps the CAS for now, for the 6HP28 — this moves up in priority once that transmission is replaced and the CAS comes out). Gate offsets, the patch value, and the pull/dump/patch/checksum/flash/reinstall procedure are in [ews.yaml](../modules/ews.yaml).

---

## Safety

- Offsets are specific to HW `0281017487` / SW `1037550612`. Check yours before using any offset from here.
- Keep a stock backup and a checksum-correcting flash tool before writing anything to a DDE.
- Fault class values are not decoded yet. Changing them blind can hide a fault that should cause limp mode.

---

## Contributing

Don't commit dumps, XDFs, or logs that contain a VIN, a chip/unit serial number, or other personal data. New module files: copy a similar one in `modules/` and give a source for every claim.

---

## Credits

- Project owner — flash acquisition, swap build
- myankele — base XDF for SW 1037550612 (MIT)
- Hermes (Nous Research) — automation, disassembly, validation
- Ghidra / Capstone — TriCore disassembly

---

*Provided for research and personal use. Verify everything before use on a moving vehicle.*
