"""Quality gate для CI: у fixed-версії не повинно бути помилок компілятора, аналізаторів і санітайзерів."""
import json
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "reports/after"
s = json.load(open(f"{out}/static.json"))["totals"]
d = json.load(open(f"{out}/dynamic.json"))["totals"]
gate = {"gcc warnings": s["gcc -Wall -Wextra -Wformat=2"], "gcc -fanalyzer": s["gcc -fanalyzer"],
        "cppcheck": s["cppcheck"], "valgrind errors": d["valgrind_errors"], "sanitizer reports": d["asan_reports"]}
for k, v in gate.items():
    print(f"{'OK ' if v == 0 else 'BAD'} {k}: {v}")
sys.exit(1 if any(gate.values()) else 0)
