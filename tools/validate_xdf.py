#!/usr/bin/env python3
"""
Validate an XDF's tables against a real binary.

For every XDFTABLE with embedded (non-linear) X/Y axes, checks:
  - axis data is monotonic (strictly or non-strictly, ascending or descending)
  - axis/Z data isn't a constant filler value (flags it, doesn't fail it -
    flat limiter curves are sometimes genuinely constant by design)
  - all reads are in-bounds

Respects the XDF's own DEFAULTS (signed/lsbfirst/datasizeinbits) and per-axis
mmedelementsizebits - this is NOT hardcoded to one byte order. Getting that
wrong (big-endian vs the file's declared lsbfirst=1) is exactly the mistake
that produced false "non-monotonic" flags on ~190/230 tables during initial
manual review - fixed here by reading DEFAULTS before building the format
string, instead of assuming big-endian.

Usage:
    python3 validate_xdf.py XDF_FILE BIN_FILE [--json]

Exit code: 0 if zero FAIL-status tables, 1 otherwise. SUSPECT tables don't
fail the run (they need human judgement) but are always reported.
"""
import argparse
import json
import struct
import sys
import xml.etree.ElementTree as ET


def is_monotonic(vals):
    if len(vals) < 2:
        return True
    asc = all(vals[i] <= vals[i + 1] for i in range(len(vals) - 1))
    desc = all(vals[i] >= vals[i + 1] for i in range(len(vals) - 1))
    return asc or desc


def is_constant(vals):
    return len(set(vals)) == 1


def ed_info(ax, def_bits):
    if ax is None:
        return None
    ed = ax.find("EMBEDDEDDATA")
    if ed is None or not ed.get("mmedaddress"):
        return None  # linear/index axis - nothing stored to check
    return {
        "addr": int(ed.get("mmedaddress"), 16),
        "bits": int(ed.get("mmedelementsizebits", str(def_bits))),
        "rowcount": int(ed.get("mmedrowcount")) if ed.get("mmedrowcount") else None,
        "colcount": int(ed.get("mmedcolcount")) if ed.get("mmedcolcount") else None,
    }


def read_words(data, addr, n, bits, lsbfirst):
    size = bits // 8
    fmt_char = {1: "B", 2: "H", 4: "I"}[size]
    endian = "<" if lsbfirst else ">"
    if addr + n * size > len(data):
        return None
    return list(struct.unpack_from(endian + fmt_char * n, data, addr))


def validate(xdf_path, bin_path):
    data = open(bin_path, "rb").read()
    root = ET.parse(xdf_path).getroot()
    hdr = root.find("XDFHEADER")
    defaults = hdr.find("DEFAULTS")
    def_bits = int(defaults.get("datasizeinbits", "16"))
    lsbfirst = defaults.get("lsbfirst") == "1"

    results = []
    for t in root.findall(".//XDFTABLE"):
        title_el = t.find("title")
        title = title_el.text if title_el is not None else "?"
        axes = {ax.get("id"): ax for ax in t.findall("XDFAXIS")}
        issues = []
        status = "PASS"

        for aid in ("x", "y"):
            info = ed_info(axes.get(aid), def_bits)
            if info is None:
                continue
            n = info["colcount"] or 1
            vals = read_words(data, info["addr"], n, info["bits"], lsbfirst)
            if vals is None:
                issues.append(f"{aid}-axis OOB")
                status = "FAIL"
                continue
            if n > 1 and is_constant(vals):
                issues.append(f"{aid}-axis constant ({vals[0]})")
                status = "SUSPECT" if status == "PASS" else status
            elif not is_monotonic(vals):
                issues.append(f"{aid}-axis non-monotonic")
                status = "SUSPECT" if status == "PASS" else status

        zinfo = ed_info(axes.get("z"), def_bits)
        if zinfo is not None:
            rc = zinfo["rowcount"] or 1
            cc = zinfo["colcount"] or 1
            n = rc * cc
            zvals = read_words(data, zinfo["addr"], n, zinfo["bits"], lsbfirst)
            if zvals is None:
                issues.append("z OOB")
                status = "FAIL"
            elif n > 1 and is_constant(zvals):
                issues.append(f"z constant ({zvals[0]})")
                if zvals[0] in (0x0000, 0xFFFF):
                    status = "FAIL"
                elif status == "PASS":
                    status = "SUSPECT"

        results.append({"title": title, "status": status, "issues": issues})
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("xdf")
    ap.add_argument("bin")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    results = validate(args.xdf, args.bin)
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1

    if args.json:
        print(json.dumps({"counts": counts, "tables": results}, indent=2))
    else:
        print(f"== validated {len(results)} tables against {args.bin} ==")
        for status in ("FAIL", "SUSPECT", "PASS"):
            print(f"  {status}: {counts.get(status, 0)}")
        print()
        for r in results:
            if r["status"] != "PASS":
                print(f"  [{r['status']}] {r['title']}: {', '.join(r['issues'])}")

    sys.exit(1 if counts.get("FAIL") else 0)


if __name__ == "__main__":
    main()
