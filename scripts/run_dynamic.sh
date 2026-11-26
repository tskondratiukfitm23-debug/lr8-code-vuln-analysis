#!/usr/bin/env bash
# Динамічний аналіз: Valgrind Memcheck та AddressSanitizer + UndefinedBehaviorSanitizer.
# Використання: scripts/run_dynamic.sh <vulnerable|fixed> <каталог_журналів>
set -u
ulimit -c 0   # без core-файлів після навмисних аварій
V=${1:?variant}; OUT=${2:?outdir}; SRC="$V/vault.c"
mkdir -p "$OUT" build
gcc -std=c11 -D_GNU_SOURCE -O0 -g -fno-omit-frame-pointer "$SRC" -o "build/vault_$V.dbg"
clang -std=c11 -D_GNU_SOURCE -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
      -fsanitize-recover=address,undefined "$SRC" -o "build/vault_$V.asan"
export VAULT_ADMIN_PASSWORD="S3cure-Lab8!"
# LeakSanitizer не працює під ptrace/у деяких контейнерах: DETECT_LEAKS=1 вмикає його (напр., у CI);
# витоки пам'яті в будь-якому разі фіксує Valgrind Memcheck.
DETECT_LEAKS=${DETECT_LEAKS:-0}
for s in scenarios/s*.txt; do
  n=$(basename "$s" .txt)
  timeout 60 valgrind --tool=memcheck --leak-check=full --show-leak-kinds=definite,indirect \
      --track-origins=yes --track-fds=no --error-exitcode=99 "build/vault_$V.dbg" < "$s" \
      > "$OUT/valgrind_$n.txt" 2>&1
  echo "[exit code: $?]" >> "$OUT/valgrind_$n.txt"
  # Санітайзери старших версій LLVM/GCC інколи падають ще ДО main() на ядрах із
  # vm.mmap_rnd_bits=32 (висока ентропія ASLR). Такий запуск (SIGSEGV і порожній вивід)
  # повторюємо; на звичайній системі можна виконати: sudo sysctl vm.mmap_rnd_bits=28
  for try in 1 2 3 4 5 6 7 8 9 10; do
    ASAN_OPTIONS=detect_leaks=$DETECT_LEAKS:halt_on_error=0:abort_on_error=0 UBSAN_OPTIONS=print_stacktrace=1 \
        timeout 60 "build/vault_$V.asan" < "$s" > "$OUT/asan_$n.txt" 2>&1
    rc=$?
    [ "$rc" -eq 139 ] && ! grep -qv "monitored command dumped core" "$OUT/asan_$n.txt" || break
  done
  echo "[exit code: $rc]" >> "$OUT/asan_$n.txt"
done
python3 "$(dirname "$0")/count.py" dynamic "$OUT"
