"""Підрахунок попереджень/помилок у журналах аналізу -> <outdir>/<kind>.json + таблиця у stdout."""
import csv
import glob
import json
import os
import re
import sys

kind, out = sys.argv[1], sys.argv[2]


def read(name):
    p = os.path.join(out, name)
    return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""


def warnings(text):
    return [ln for ln in text.splitlines() if re.search(r":\d+:\d+: warning:", ln)]


if kind == "static":
    cpp = [ln for ln in read("cppcheck.txt").splitlines() if re.match(r"^\S+:\d+: \w+: \[", ln)]
    levels = {}
    try:
        with open(os.path.join(out, "flawfinder.csv"), encoding="utf-8") as f:
            for row in csv.DictReader(f):
                levels[row["Level"]] = levels.get(row["Level"], 0) + 1
    except FileNotFoundError:
        pass
    res = {
        "gcc -Wall -Wextra -Wformat=2": len(warnings(read("gcc_warnings.txt"))),
        "gcc -fanalyzer": len(warnings(read("gcc_analyzer.txt"))),
        "cppcheck": len(cpp),
        "clang scan-build": len(warnings(read("scan_build.txt"))),
        "flawfinder": sum(levels.values()),
    }
    res_detail = {"flawfinder_levels": dict(sorted(levels.items())),
                  "cppcheck_ids": sorted({re.search(r"\[(\w+)\]", ln).group(1) for ln in cpp})}
    data = {"totals": res, "detail": res_detail}
else:
    rows = {}
    for p in sorted(glob.glob(os.path.join(out, "valgrind_*.txt"))):
        n = os.path.basename(p)[len("valgrind_"):-4]
        vg = read(f"valgrind_{n}.txt")
        asan = read(f"asan_{n}.txt")
        m = re.search(r"ERROR SUMMARY: (\d+) errors", vg)
        lost = re.search(r"definitely lost: ([\d,]+) bytes", vg)
        kinds = sorted(set(re.findall(r"==\d+== (Invalid (?:read|write|free\(\))|Conditional jump[^\n]*?uninitialised|"
                                     r"Syscall param[^\n]*?uninitialised|Use of uninitialised[^\n]*?|Process terminating)", vg)))
        a = re.findall(r"ERROR: (?:AddressSanitizer|LeakSanitizer): ((?:attempting )?[\w-]+)", asan)
        ub = re.findall(r"runtime error: ([^\n]+)", asan)
        found = a + ["UB: " + u.split(" for type")[0][:40] for u in ub]
        rows[n] = {
            "valgrind_errors": int(m.group(1)) if m else -1,
            "valgrind_definitely_lost": lost.group(1) if lost else "0",
            "valgrind_kinds": kinds,
            "asan_count": len(found),
            "asan_kinds": sorted(set(found)),
            "asan": ", ".join(sorted(set(found))) if found else "—",
        }
    data = {"scenarios": rows,
            "totals": {"valgrind_errors": sum(max(r["valgrind_errors"], 0) for r in rows.values()),
                       "asan_reports": sum(r["asan_count"] for r in rows.values())}}

json.dump(data, open(os.path.join(out, f"{kind}.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print(f"== {kind} analysis: {out} ==")
if kind == "static":
    for k, v in data["totals"].items():
        print(f"  {k:<32} {v:>4}")
    print(f"  {'TOTAL':<32} {sum(data['totals'].values()):>4}")
else:
    print(f"  {'scenario':<24} {'valgrind':>8}  {'lost(B)':>8}  asan/ubsan")
    for n, r in data["scenarios"].items():
        print(f"  {n:<24} {r['valgrind_errors']:>8}  {r['valgrind_definitely_lost']:>8}  {r['asan_count']:>3}  {r['asan']}")
    print(f"  TOTAL valgrind errors = {data['totals']['valgrind_errors']}, sanitizer reports = {data['totals']['asan_reports']}")
