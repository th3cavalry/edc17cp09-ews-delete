#!/usr/bin/env python3
"""
Look up fault codes (DFCs) in an EDC17CP09 flash dump.

The DDE keeps a table of every fault it can log (DFES_numDFC, 1240 x 16-bit),
a parallel table of one class byte per fault (DFES_Cls) and a parallel table of
one 16-bit mask word per fault (the "DFES 16-Bit Mask/Config Array" in the XDF
library, most likely the per-fault disable mask). This reads all three straight
from a dump, so you can see which fault codes exist, their class and mask, and
where each value lives in the file.

  python tools/dfc_table.py DUMP.bin --codes 4992 CD87        look up codes
  python tools/dfc_table.py DUMP.bin --known                  only codes we have a name for
  python tools/dfc_table.py DUMP.bin --csv > dfc.csv          everything
  python tools/dfc_table.py DUMP.bin --cls 3 --known          filter by class
  python tools/dfc_table.py DUMP.bin --mask 018F              filter by mask word (hex)
  python tools/dfc_table.py DUMP.bin --codes 4992 --near 4    also show 4 neighbours each side

Offsets default to SW 1037550612 (HW 0281017487). For another
software version pass --num-offset / --cls-offset; the sanity check at the
start tells you if they don't look right.

Read-only: this never writes to the dump.
"""
import argparse
import os
import sys
from collections import Counter

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
KNOWN = os.path.join(os.path.dirname(HERE), "data", "dfc_known.yaml")

NUM_OFFSET = 0x188D1A   # DFES_numDFC, 16-bit little-endian
CLS_OFFSET = 0x182889   # DFES_Cls, 8-bit
MASK_OFFSET = 0x18836A  # 1240 x 16-bit, little-endian, same index as the other tables
COUNT = 1240


def load_known(path=KNOWN):
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return {int(str(k), 16): v for k, v in (data.get("codes") or {}).items()}


def read_table(path, num_off, cls_off, count, mask_off=MASK_OFFSET):
    with open(path, "rb") as f:
        blob = f.read()
    need = max(num_off + 2 * count, cls_off + count, mask_off + 2 * count)
    if len(blob) < need:
        sys.exit(f"{path} is too small ({len(blob)} bytes) for offsets 0x{num_off:X}/0x{cls_off:X}")
    codes = [int.from_bytes(blob[num_off + 2 * i:num_off + 2 * i + 2], "little") for i in range(count)]
    classes = list(blob[cls_off:cls_off + count])
    masks = [int.from_bytes(blob[mask_off + 2 * i:mask_off + 2 * i + 2], "little") for i in range(count)]
    return codes, classes, masks


def sanity(codes, classes):
    problems = []
    if len(set(codes)) != len(codes):
        problems.append("fault codes are not unique")
    if max(classes) > 15:
        problems.append(f"class byte {max(classes)} > 15")
    if not problems:
        return "table looks sane: %d unique codes, classes %s" % (
            len(codes), ", ".join(f"{k}:{v}" for k, v in sorted(Counter(classes).items())))
    return "WARNING, offsets may be wrong for this dump: " + "; ".join(problems)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dump", help="int_flash.bin")
    ap.add_argument("--codes", nargs="*", help="hex fault codes to look up (e.g. 4992 CD87)")
    ap.add_argument("--known", action="store_true", help="only codes listed in data/dfc_known.yaml")
    ap.add_argument("--cls", type=int, help="only this class value")
    ap.add_argument("--mask", type=lambda x: int(x, 16), help="only this mask word (hex, e.g. 018F)")
    ap.add_argument("--near", type=int, default=0, help="with --codes: also show N neighbours either side")
    ap.add_argument("--mask-offset", type=lambda x: int(x, 0), default=MASK_OFFSET)
    ap.add_argument("--csv", action="store_true", help="CSV output")
    ap.add_argument("--num-offset", type=lambda x: int(x, 0), default=NUM_OFFSET)
    ap.add_argument("--cls-offset", type=lambda x: int(x, 0), default=CLS_OFFSET)
    ap.add_argument("--count", type=int, default=COUNT)
    a = ap.parse_args()

    codes, classes, masks = read_table(a.dump, a.num_offset, a.cls_offset, a.count, a.mask_offset)
    known = load_known()
    print("# " + sanity(codes, classes), file=sys.stderr)

    try:
        want = {int(c, 16) for c in a.codes} if a.codes else None
    except ValueError:
        ap.error("--codes takes hex fault codes such as 4992 or CD87")
    near_idx = set()
    if want is not None and a.near:
        for i, c in enumerate(codes):
            if c in want:
                near_idx.update(range(max(0, i - a.near), min(len(codes), i + a.near + 1)))
    rows = []
    for i, (c, k) in enumerate(zip(codes, classes)):
        if want is not None and c not in want and i not in near_idx:
            continue
        if a.mask is not None and masks[i] != a.mask:
            continue
        if a.known and c not in known:
            continue
        if a.cls is not None and k != a.cls:
            continue
        info = known.get(c, {})
        rows.append((i, c, k, a.cls_offset + i, a.num_offset + 2 * i, info.get("meaning", ""), info.get("module", ""), masks[i], a.mask_offset + 2 * i))

    if want:
        for c in sorted(want - {r[1] for r in rows}):
            print(f"# {c:04X}: not in this table", file=sys.stderr)

    if a.csv:
        print("index,code,class,class_byte_offset,mask,mask_offset,code_offset,meaning,module")
        for i, c, k, co, no, m, mod, mk, mo in rows:
            print(f'{i},{c:04X},{k},0x{co:X},{mk:04X},0x{mo:X},0x{no:X},"{m}",{mod}')
    else:
        print(f"{'idx':>4}  {'code':<5} {'cls':>3}  {'cls byte @':<10} {'mask':<5} {'mask @':<9} meaning")
        for i, c, k, co, no, m, mod, mk, mo in rows:
            print(f"{i:>4}  {c:04X}  {k:>3}  0x{co:<8X} {mk:04X}  0x{mo:<7X} {m}{' [' + mod + ']' if mod else ''}")
        print(f"# {len(rows)} of {len(codes)} codes shown", file=sys.stderr)


if __name__ == "__main__":
    main()
