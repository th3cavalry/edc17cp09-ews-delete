# Disabling modules the DDE expects (standalone swap)

One file per donor module in `modules/`, so you keep the ones you still use and
ignore the rest. Every file says who needs the module, what the DDE logs when it's
missing, how it's handled in this swap, and what is still unknown.

Status words: **listed** = a published fault list names the code AND it exists in
this DDE's table; **dbc** = ID/layout from an E8x/E9x DBC (the E70 shares the core
set but check it); **untested** = nothing has been tried on a real DDE yet.
Nothing in here has been bench-verified.

## What is known

The DDE keeps a table of 1,240 fault codes (DFCs) and one **class** byte for each.
`tools/dfc_table.py` reads both from your dump:

```bash
python tools/dfc_table.py /path/to/int_flash.bin --known     # codes with a published name
python tools/dfc_table.py /path/to/int_flash.bin --codes 4992 CD87
```

Six CAN-related codes could be matched to a message so far (see `data/dfc_known.yaml`):
`CD87` (PT-CAN communication fault), `3F62` (vehicle speed via CAN), `4992` (cluster
status 0x1B4), `4C03` (cruise stalk 0x194), `4BF3` (A/C heat flow 0x1B5), `49B8`
(fuel pump status 0x335). All currently have class 3, the same as 622 other codes.

**Not known yet:** what the class values mean (which means "don't store, no
reaction"), and the names of the other ~1,200 codes. Don't change class bytes
blind: a code can be a pure log entry or can trigger limp mode.

## Modules

| Module | Plan | Needed by | Known DDE fault | File |
|---|---|---|---|---|
| DSC (ABS/traction) | **replaced** by gateway from Toyota ABS/VSC | DDE, EGS, VTG, EMF | 3F62 | [dsc](../modules/dsc.yaml) |
| KOMBI (cluster) | disable | DDE | 4992 | [kombi](../modules/kombi.yaml) |
| JBE (gateway) | disable | DDE | via 4C03, 4BF3 | [jbe](../modules/jbe.yaml) |
| IHKA (climate) | disable | DDE | 4BF3 | [ihka](../modules/ihka.yaml) |
| SZL (cruise stalk) | disable | DDE | 4C03 | [szl](../modules/szl.yaml) |
| EKP (fuel pump) | **decide** | DDE | 49B8 | [ekp](../modules/ekp.yaml) |
| ACSM (crash) | disable (safety note) | DDE? | none matched | [acsm](../modules/acsm.yaml) |
| EMF (park brake) | unknown | EGS? | none matched | [emf](../modules/emf.yaml) |
| ComBox | disable | none found | none | [combox](../modules/combox.yaml) |
| IBS + generator (BSD, not CAN) | keep | DDE | none matched | [ibs-generator](../modules/ibs-generator.yaml) |
| GWS (gear selector) | **replaced** by ESP32 | EGS | n/a | [gws-shifter](../modules/gws-shifter.yaml) |
| VTG / ATC700 control | **replaced** by ESP32 | none | n/a | [vtg-xdrive](../modules/vtg-xdrive.yaml) |
| EWS bypass (CAS check, in-DDE) | **optional** — skip while CAS stays married | none (patches the DDE itself) | n/a | [ews](../modules/ews.yaml) |

Kept from the donor: DDE, engine, 6HP28 + its EGS, transfer case hardware, CAS
(`EWS` stays intact, no immobilizer delete).

## Which modules can only be disabled, which must be replaced

The DDE side can be tuned, so body modules (cluster, climate, stalk, JBE) are good
candidates to disable. The **EGS** and **CAS** are not being tuned: whatever they
expect from the missing modules (mainly DSC speed/status and the terminal status)
has to be supplied, or its absence tolerated. So the order of work is:

1. Bench-boot the **EGS** with CAS and DDE only and see what it complains about.
2. Bench-boot the **DDE** with only CAS and EGS and list every fault that appears.
3. Match each fault to a module (this folder), then disable or supply it.

## PT-CAN termination

In the E70 only the **EMF and DSC** carry the PT-CAN terminating resistors; the DDE
and EGS do not. Remove both and the trunk has no termination. The gateway's
CAN-A port has 120 Ω (leave it on at one end of the BMW trunk); put a 120 Ω
resistor at the far end. About 60 Ω between CAN-H and CAN-L with power off.

## Workflow for adding a module

1. Add `modules/<name>.yaml` (copy a similar one).
2. For each message it sends, write the ID and where the claim came from.
3. Add any DDE fault code to `data/dfc_known.yaml` only when a source names it.
4. Bench test; then change `status:` and move the evidence into the file.
