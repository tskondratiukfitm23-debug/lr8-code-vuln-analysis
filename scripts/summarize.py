"""Порівняльний огляд «до/після»: reports/summary.md + reports/comparison.png."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports")
ld = lambda v, k: json.load(open(os.path.join(R, v, f"{k}.json"), encoding="utf-8"))
sb, sa = ld("before", "static"), ld("after", "static")
db, da = ld("before", "dynamic"), ld("after", "dynamic")

rows = [(k, sb["totals"][k], sa["totals"][k]) for k in sb["totals"]]
rows.append(("Valgrind Memcheck (помилки, 9 сценаріїв)", db["totals"]["valgrind_errors"], da["totals"]["valgrind_errors"]))
rows.append(("ASan + UBSan (звіти, 9 сценаріїв)", db["totals"]["asan_reports"], da["totals"]["asan_reports"]))

md = ["# Порівняльний огляд результатів аналізу (до / після виправлень)", "",
      "| Інструмент | До (vulnerable) | Після (fixed) | Зміна |", "|---|---:|---:|---:|"]
for name, b, a in rows:
    ch = f"-{100 * (b - a) / b:.0f} %" if b else "0 %"
    md.append(f"| {name} | {b} | {a} | {ch} |")
tb, ta = sum(r[1] for r in rows), sum(r[2] for r in rows)
md.append(f"| **Разом** | **{tb}** | **{ta}** | **-{100 * (tb - ta) / tb:.0f} %** |")
md += ["", "## Динамічний аналіз за сценаріями", "",
       "| Сценарій | Valgrind до | Valgrind після | ASan/UBSan до | ASan/UBSan після |", "|---|---:|---:|---|---|"]
for n, r in db["scenarios"].items():
    a = da["scenarios"][n]
    md.append(f"| {n} | {r['valgrind_errors']} | {a['valgrind_errors']} | {r['asan']} | {a['asan']} |")
md += ["", "Залишкові попередження у fixed-версії (flawfinder, scan-build) проаналізовано вручну: "
       "це сигнатурні/хибнопозитивні спрацювання (див. README, розділ «Залишкові попередження»)."]
open(os.path.join(R, "summary.md"), "w", encoding="utf-8").write("\n".join(md) + "\n")

labels = ["gcc\nwarnings", "gcc\n-fanalyzer", "cppcheck", "scan-build", "flawfinder", "Valgrind", "ASan+\nUBSan"]
b = [r[1] for r in rows]; a = [r[2] for r in rows]
x = range(len(labels)); w = 0.38
fig, ax = plt.subplots(figsize=(10, 4.6), dpi=150)
bb = ax.bar([i - w / 2 for i in x], b, w, label="До виправлень (vulnerable)", color="#d9534f")
ba = ax.bar([i + w / 2 for i in x], a, w, label="Після виправлень (fixed)", color="#5cb85c")
for bars in (bb, ba):
    for r in bars:
        ax.text(r.get_x() + r.get_width() / 2, r.get_height() + 1.5, str(int(r.get_height())), ha="center", fontsize=9)
ax.set_xticks(list(x)); ax.set_xticklabels(labels, fontsize=9)
ax.set_ylabel("Кількість попереджень / помилок"); ax.set_yscale("symlog", linthresh=10)
ax.set_title("Результати статичного та динамічного аналізу до і після виправлень")
ax.legend(); ax.grid(axis="y", alpha=.3); fig.tight_layout()
fig.savefig(os.path.join(R, "comparison.png"))
print("\n".join(md[:len(rows) + 5]))
