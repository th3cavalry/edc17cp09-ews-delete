# Modules to disable for a standalone DDE

> **Rough draft, untested.** Addresses come from a real dump (SW 1037550612); the disable method is a
> best guess from published EDC17 practice. See [RESEARCH.md](RESEARCH.md) for what is known, what is
> guessed, and the bench test plan.

A standalone DDE runs without the rest of the donor car. Each module the DDE listens to leaves
a message-timeout fault when it is missing. For every module this repo answers three things:

1. **What** the DDE expects from it (CAN IDs, fault codes).
2. **Where** to find it (how to spot it on the bench, and where its fault class byte sits in the dump).
3. **How** to disable it.

One file per module in [`modules/`](../modules). Use the ones you need and ignore the rest.

Confidence: **listed** = a published fault list names the code and it exists in this DDE's table.
**dbc** = ID/layout from an E8x/E9x DBC (the E70 shares the core set, so verify). **untested** =
not tried on a real DDE. Nothing here is bench-verified yet.

## Modules

| Module | Bus | DDE fault (+ guessed family) | Guess | File |
|---|---|---|---|---|
| KOMBI (cluster) | PT-CAN | 4992 (4991, 4993) | mask word to 0xFFFF | [kombi](../modules/kombi.yaml) |
| JBE (body gateway) | K-CAN to PT-CAN | via 4C03, 4BF3, others | mask word to 0xFFFF for each active message fault | [jbe](../modules/jbe.yaml) |
| IHKA (climate) | K-CAN | 4BF3 (4BF2, 4BF7) | mask word to 0xFFFF | [ihka](../modules/ihka.yaml) |
| SZL (cruise stalk) | F-CAN / K-CAN | 4C03 (4C00-4C02) | mask word to 0xFFFF (loses cruise) | [szl](../modules/szl.yaml) |
| DSC (ABS / traction) | PT-CAN / F-CAN | 3F62 + timeouts found on bench | mask word to 0xFFFF (loses vehicle speed) | [dsc](../modules/dsc.yaml) |
| EKP (fuel pump control) | PT-CAN | 49B8 (49B7) | only if the BMW pump module is not used; high risk | [ekp](../modules/ekp.yaml) |
| EWS / CAS check | in DDE flash | n/a | patch three gate sites + checksums | [ews](../modules/ews.yaml) |
| ACSM (crash) | PT-CAN | none matched | undetermined, see safety note | [acsm](../modules/acsm.yaml) |
| EMF (park brake) | PT-CAN | none matched | undetermined | [emf](../modules/emf.yaml) |
| ComBox | K-CAN / MOST | none | remove | [combox](../modules/combox.yaml) |
| IBS + generator | BSD (not CAN) | none matched | not a disable item, keep | [ibs-generator](../modules/ibs-generator.yaml) |

## How the fault table works

The DDE keeps 1,240 fault codes (DFCs). Each has a **class** byte and a 16-bit **mask word** (most
likely the disable mask). `tools/dfc_table.py` reads all three from your dump:

```bash
python tools/dfc_table.py /path/to/int_flash.bin --known
python tools/dfc_table.py /path/to/int_flash.bin --codes 4992 CD87
python tools/dfc_table.py /path/to/int_flash.bin --codes 4992 --near 3     # neighbours
python tools/dfc_table.py /path/to/int_flash.bin --mask 018F               # the CAN-message block
```

Six CAN-related codes are matched to a message so far (`data/dfc_known.yaml`): `CD87` (PT-CAN
communication), `3F62` (vehicle speed via CAN), `4992` (cluster 0x1B4), `4C03` (cruise stalk 0x194),
`4BF3` (A/C heat flow 0x1B5), `49B8` (fuel pump status 0x335). All have class 3, as do 622 other codes.

The four message faults above all have mask `0x018F`. 115 faults share it, in a block at index 32-156,
which is very likely the DDE's list of CAN-message faults. First guess for switching one off: write
`0xFFFF` to its mask word (224 faults already carry that value). **Not decoded yet:** the bit meanings
of the mask, the meaning of the class values, and the names of the other ~1,200 codes. Do not change
these blind: a hidden fault can still cause a reaction (see RESEARCH.md).

## Finding what else needs disabling

1. Bench-boot the DDE with only the modules you keep, and read the fault memory.
2. Match each message-timeout fault to a CAN ID and a module.
3. Add or update the module file, with a source for every claim.

The EGS and CAS are separate controllers and are not tuned this way. Whatever they expect from
missing modules (speed and DSC status, terminal status) has to be supplied or tolerated, so
bench-boot them too.

## PT-CAN termination

In the E70 only the **EMF and DSC** carry the PT-CAN terminating resistors. If both are removed the
bus has no termination: fit 120 Ω at each end of the trunk and expect about 60 Ω between CAN-H and
CAN-L with power off.

## Adding a module

Copy a similar file in `modules/`. For each message give the ID and where the claim came from. Add a
fault code to `data/dfc_known.yaml` only when a source names it. After a bench test, update `status`
and put the evidence in the file.
