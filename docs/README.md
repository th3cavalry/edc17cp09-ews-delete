# EDC17CP09 Swap Library

**Bosch EDC17CP09 (DDE7.3) · BMW M57N2 3.0d · running the DDE standalone**

A reference for running an E70 X5 35d DDE outside its donor car. It lists the modules the DDE listens
to, what it logs when each is missing, where to find that in a dump, and how to disable it. One file
per module, so you pick the ones that apply to your build.

**Rough draft, untested.** Addresses come from a real dump; the disable methods are best guesses from
published EDC17 practice. Read [RESEARCH.md](RESEARCH.md) for what is known versus guessed, and the bench test plan.

---

## Related repos

| Repo | What's there |
|---|---|
| [EDC17CP09-Master-XDF-Library](https://github.com/th3cavalry/EDC17CP09-Master-XDF-Library) | TunerPro XDFs for EDC17CP09 |

No flash dumps or XDFs are kept in this repo. Use your own dump.

---

## Start here

1. Read [DISABLING_MODULES.md](DISABLING_MODULES.md) for the module table and method, and [RESEARCH.md](RESEARCH.md) for the evidence.
2. Open the module files that apply to you in [`modules/`](../modules).
3. Look up fault codes in your own dump:

```bash
python3 tools/dfc_table.py /path/to/int_flash.bin --known
python3 tools/dfc_table.py /path/to/int_flash.bin --codes 4992 CD87
python3 tools/dfc_table.py /path/to/int_flash.bin --mask 018F      # the CAN-message fault block
python3 tools/dfc_table.py /path/to/int_flash.bin --csv > dfc.csv
```

Default offsets are for SW `1037550612` (HW `0281017487`). For other software pass `--num-offset` /
`--cls-offset` / `--mask-offset`; the sanity line at the top tells you if they look wrong.

---

## Modules

| Module | DDE fault | File |
|---|---|---|
| KOMBI (cluster) | 4992 | [kombi](../modules/kombi.yaml) |
| JBE (body gateway) | 4C03, 4BF3 | [jbe](../modules/jbe.yaml) |
| IHKA (climate) | 4BF3 | [ihka](../modules/ihka.yaml) |
| SZL (cruise stalk) | 4C03 | [szl](../modules/szl.yaml) |
| DSC (ABS / traction) | 3F62 | [dsc](../modules/dsc.yaml) |
| EKP (fuel pump control) | 49B8 | [ekp](../modules/ekp.yaml) |
| EWS / CAS check (patch in the DDE) | n/a | [ews](../modules/ews.yaml) |
| ACSM (crash) | none matched | [acsm](../modules/acsm.yaml) |
| EMF (park brake) | none matched | [emf](../modules/emf.yaml) |
| ComBox | none | [combox](../modules/combox.yaml) |
| IBS + generator | none matched | [ibs-generator](../modules/ibs-generator.yaml) |

---

## Repository structure

```
EDC17CP09-Swap-Library/
├── modules/                 # one file per module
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
    ├── RESEARCH.md
    └── DISABLING_MODULES.md
```

---

## Tools

**dfc_table.py** reads the DDE's fault table (DFES_numDFC, 1,240 codes) with the class byte (DFES_Cls) and mask word for each from a dump. It never writes to the dump. Names come from `data/dfc_known.yaml`; only add a code there when a source names it.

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

## EWS bypass

Patches the immobilizer check out of the DDE's own calibration so it stops waiting on the CAS. It is a
patch in the DDE flash, not a donor module to unplug. Needed if the CAS is not kept with the DDE. Gate
offsets, the patch value and the procedure are in [ews.yaml](../modules/ews.yaml).

---

## Safety

- Offsets are specific to HW `0281017487` / SW `1037550612`. Check yours before using any offset from here.
- Keep a stock backup and a checksum-correcting flash tool before writing anything to a DDE.
- Fault class and mask values are not decoded yet. Changing them blind can hide a fault that should cause limp mode.

---

## Contributing

Don't commit dumps, XDFs, or logs that contain a VIN, a chip/unit serial number, or other personal data. New module files: copy a similar one in `modules/` and give a source for every claim.

---

## Credits

- Project owner — flash acquisition
- myankele — base XDF for SW 1037550612 (MIT)
- Hermes (Nous Research) — automation, disassembly, validation
- Ghidra / Capstone — TriCore disassembly

---

*Provided for research and personal use. Verify everything before use on a moving vehicle.*
