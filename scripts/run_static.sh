#!/usr/bin/env bash
# Статичний аналіз: gcc (попередження), gcc -fanalyzer, cppcheck, clang scan-build, flawfinder.
# Використання: scripts/run_static.sh <vulnerable|fixed> <каталог_журналів>
set -u
V=${1:?variant}; OUT=${2:?outdir}; SRC="$V/vault.c"
mkdir -p "$OUT"; TMP=$(mktemp -d)

# 1) Компілятор GCC: профіль попереджень безпеки
gcc -std=c11 -D_GNU_SOURCE -O2 -D_FORTIFY_SOURCE=2 -Wall -Wextra -Wformat=2 -Wformat-security \
    -Wformat-overflow=2 -Wstringop-overflow=4 -Wshadow -Wvla -c "$SRC" -o "$TMP/a.o" > "$OUT/gcc_warnings.txt" 2>&1

# 2) Статичний аналізатор GCC (міжпроцедурний аналіз шляхів)
gcc -std=c11 -D_GNU_SOURCE -O0 -fanalyzer -c "$SRC" -o "$TMP/b.o" > "$OUT/gcc_analyzer.txt" 2>&1

# 3) Cppcheck: профіль warning+style+performance+portability, з CWE
cppcheck --std=c11 --enable=warning,style,performance,portability --inconclusive --force \
    --suppress=missingIncludeSystem --check-level=exhaustive \
    --template='{file}:{line}: {severity}: [{id}] CWE-{cwe}: {message}' "$SRC" > /dev/null 2> "$OUT/cppcheck.txt" \
  || cppcheck --std=c11 --enable=warning,style,performance,portability --inconclusive --force \
    --suppress=missingIncludeSystem \
    --template='{file}:{line}: {severity}: [{id}] CWE-{cwe}: {message}' "$SRC" > /dev/null 2> "$OUT/cppcheck.txt"

# 4) Clang Static Analyzer (scan-build) з увімкненими перевірками security.*
scan-build -o "$TMP/sb" \
    -enable-checker security.insecureAPI.strcpy -enable-checker security.insecureAPI.rand \
    -enable-checker security.insecureAPI.DeprecatedOrUnsafeBufferHandling \
    -enable-checker security.FloatLoopCounter -enable-checker unix.Malloc -enable-checker alpha.security.taint.TaintPropagation \
    clang -std=c11 -D_GNU_SOURCE -c "$SRC" -o "$TMP/c.o" > "$OUT/scan_build.txt" 2>&1

# 5) Flawfinder: сигнатурний пошук небезпечних функцій (рівні ризику 1–5)
flawfinder --minlevel=1 --columns --context "$SRC" > "$OUT/flawfinder.txt" 2>&1
flawfinder --minlevel=1 --csv "$SRC" > "$OUT/flawfinder.csv" 2>/dev/null

rm -rf "$TMP"
python3 "$(dirname "$0")/count.py" static "$OUT"
