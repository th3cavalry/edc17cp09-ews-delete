# What is published, what is guessed (rough draft, untested)

Nothing below has been run on a DDE. This page separates what other people have written, what the
dump shows, and what is only a guess, so each can be tested on its own.

## 1. Has anyone published a standalone EDC17CP09 / DDE7.3 guide?

Not that turned up. What exists:

- General EDC17 "DTC off" practice for tuners (below). Not specific to swaps or to BMW CAN-message faults.
- BMW swap threads on the older bus modules: the junction box is the K-CAN/PT-CAN gateway and forwards
  frames unchanged; the E9x fuel pump is CAN-controlled by the EKP; the oil-level sensor reports through
  BSD. They solve missing modules by emulating them, not by disabling the faults.
- Commercial swap kits and engine files (BimmerWorld S54) that ship software with the EWS delete done and
  say a conversion needs software changes. The method is not published.
- A standalone wiring loom for the older M57N lists only brake-light switch, cruise interface, fuel pump
  relay and CAN as extra connections, so the older DDE runs with very few car inputs.

## 2. How EDC17 faults are switched off (published, general)

- Each fault (DFC) has a **disable mask** and a **control mask**; the disable mask says which conditions
  prevent an error-memory entry. A separate **error class** (DFES) says how the fault is treated.
- A tuning forum says the class does not need changing once the disable mask is removed.
- The same forum warns that on EDC17 the fault may only be masked from the tester, not truly switched off,
  and that mask tables are sometimes wrong. **So a hidden fault could still cause a reaction.**
- Which bit does what is not documented in anything found. Not decoded here either.

## 3. What this dump shows (SW 1037550612, HW 0281017487)

Three 1,240-entry tables share one index:

| Table | Address | Size |
|---|---|---|
| Class byte (DFES_Cls) | 0x182889 | 8-bit |
| Mask word (the XDF library calls it the "DFES 16-Bit Mask/Config Array") | 0x18836A | 16-bit LE |
| Fault code (DFES_numDFC) | 0x188D1A | 16-bit LE |

Observations:

- All four published message-timeout faults (4992, 4C03, 4BF3, 49B8) have **mask 0x018F, class 3**.
- 115 faults carry mask 0x018F. They form a block at index 32-156 (one more at 734), nearly all class 3.
  That is very likely the DDE's list of CAN-message faults. List them: `python tools/dfc_table.py DUMP --mask 018F`.
- Runs of adjacent codes (4C00-4C03, 4991-4993, 4BF2/4BF3) look like several checks on one message.
- 224 faults already carry mask **0xFFFF** and 236 carry class **0**; 130 faults have both. These look like
  checks the factory calibration has switched off for this variant, which is why 0xFFFF is the first thing to try.
- CD87 (mask 0x0007) and 3F62 (mask 0x0047) are a different family from the message block.

## 4. Guesses to test (in this order)

1. **Method A:** write 0xFFFF to a fault's mask word; leave the class byte alone.
2. **Method B:** if the fault still appears, also set its class byte to 0.
3. If a fault still causes a reaction, the mask is not the switch for it: stop and look at that fault alone.

## 5. Bench test plan

1. Read and keep the stock dump. Bench-boot the DDE with only the modules you keep; read the fault memory.
2. Note every active message fault and its code. Match to a module with `docs/DISABLING_MODULES.md`.
3. Change **one** fault (start with 4992, the cluster), fix the checksums, flash, boot again.
4. Did it disappear? Did anything else change (idle, rail pressure, limp, new faults)?
5. Repeat per module; record the result in that module's file and change its `status`.

Useful extra input: a second dump of a different SW (to diff mask values), and a fault-memory log from the first bench boot.

## 6. Sources

- https://forum.hptuners.com/showthread.php?p=615269 (EDC17 codes are disabled with disable masks)
- https://pdfcoffee.com/tuning-guide-opel-insignia-astra-edc17c19-v14pdf-pdf-free.html (DFC_DisblMsk / DFC_CtlMsk)
- http://nefariousmotorsports.com/forum/index.php?topic=19032.0 (class vs mask; masked from tester only)
- https://www.cartechnology.co.uk/showthread.php?tid=21128 (maps involved in EDC17 DTC off)
- https://autoexplain.com/manual-dtc-removal-on-bosch-med17-using-winols/ (mask vs class)
- https://forum.btcf.fi/filedata/fetch?id=4858215 (published fault list with message IDs)
- https://g42.bimmerpost.com/forums/showthread.php?p=29547823 (E70 fault list: message, ACSM, CAS faults)
- https://www.bimmerforums.com/forum/showthread.php?p=29303301 and ?p=29386828 (JBE gateway, swap CAN work)
- https://www.bimmerforums.com/forum/showthread.php?p=29800650 (EKP controls pump over CAN)
- https://www.bimmerforums.com/forum/showthread.php?p=29543204 (oil-level/BSD fault)
- https://www.bimmerworld.com/Chips-Software/S54-Stand-Alone-Conversion-Software-Wiring.html (EWS delete in swap files)
- https://cdn.shopify.com/s/files/1/0623/8417/7301/files/M57N_standalone.pdf (M57N standalone loom pins)
