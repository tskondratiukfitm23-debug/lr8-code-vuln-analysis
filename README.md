# ЛР №8. Аналіз та виявлення вразливостей у коді

Виконав: **Кондратюк Т.С.**, група 22340, Київський столичний університет імені Бориса Грінченка.
Дисципліна: «Прикладні аспекти програмування в системах інформаційної та кібербезпеки».

Об'єкт аналізу — власний проєкт мовою **C**: консольний «сейф нотаток» `vault`
(команди `user`, `echo`, `note`, `list`, `del`, `load`, `ping`, `token`, `login`, `secret`).

| Каталог | Вміст |
|---|---|
| `vulnerable/vault.c` | початкова версія з 16 вразливостями (V1–V16), позначеними коментарями |
| `fixed/vault.c` | виправлена версія (кожне виправлення позначено `FIX-Vn`) |
| `scenarios/` | 9 сценаріїв вводу для динамічного аналізу + генератор бінарних файлів записів |
| `scripts/` | `run_static.sh`, `run_dynamic.sh`, підрахунок (`count.py`), порівняння (`summarize.py`), quality gate |
| `reports/before/` | **початкові журнали** аналізу (vulnerable) |
| `reports/after/` | **кінцеві журнали** аналізу (fixed) |
| `reports/summary.md`, `reports/comparison.png` | порівняльний огляд «до / після» |
| `tests/test_fixed.sh` | 12 регресійних тестів: атаки на fixed-версію мають блокуватися |
| `.github/workflows/ci.yml` | CI: збірка, тести, аналіз, quality gate (0 помилок у fixed) |

## Інструкція зі збирання та запуску (Debian/Ubuntu)

```bash
sudo apt install build-essential clang clang-tools cppcheck valgrind flawfinder python3-matplotlib
make build                      # build/vault_vulnerable і build/vault_fixed (з hardening-прапорцями)
./build/vault_fixed             # інтерактивний режим, команди по одній на рядок, quit — вихід
./build/vault_fixed < scenarios/s09_normal.txt
make test                       # регресійні тести fixed-версії
make analyze                    # статичний + динамічний аналіз обох версій і зведення
```

Для команди `login` у виправленій версії пароль адміністратора задається змінною середовища
`VAULT_ADMIN_PASSWORD` (у вихідному коді його немає).

## Інструменти та профілі перевірки

| Тип | Інструмент | Профіль |
|---|---|---|
| Статичний | GCC 12 | `-Wall -Wextra -Wformat=2 -Wformat-security -Wformat-overflow=2 -Wstringop-overflow=4 -O2 -D_FORTIFY_SOURCE=2` |
| Статичний | GCC `-fanalyzer` | міжпроцедурний аналіз шляхів (витоки, NULL, неініціалізовані значення, CWE) |
| Статичний | Cppcheck 2.10 | `--enable=warning,style,performance,portability --inconclusive` + CWE у шаблоні |
| Статичний | Clang Static Analyzer (scan-build 14) | core, unix + `security.insecureAPI.*`, `alpha.security.taint` |
| Статичний | Flawfinder 2.0 | `--minlevel=1` (усі рівні ризику 1–5), CSV-експорт |
| Динамічний | Valgrind Memcheck 3.19 | `--leak-check=full --track-origins=yes` |
| Динамічний | AddressSanitizer + UBSan (clang 14) | `-fsanitize=address,undefined -fsanitize-recover=...`, `halt_on_error=0` |

## Знайдені вразливості

| ID | CWE | Місце | Суть | Хто виявив |
|---|---|---|---|---|
| V1 | CWE-120 | `cmd_user` | `strcpy` у `name[16]` перезаписує `is_admin` → підвищення привілеїв | scan-build, flawfinder (динаміка — ні) |
| V2 | CWE-121 | `cmd_echo` | `sprintf` у `buf[32]` — переповнення стека | ASan, Valgrind (крах), scan-build, flawfinder |
| V3 | CWE-134 | `cmd_echo` | `printf(buf)` — форматний рядок від користувача | gcc, scan-build, flawfinder |
| V4 | CWE-131/122 | `cmd_note` | `malloc(strlen)` без місця під `\0` | gcc, ASan, Valgrind |
| V5 | CWE-416 | `cmd_list` | читання звільненої нотатки | Valgrind |
| V6 | CWE-415 | `cmd_del` | подвійне звільнення | scan-build, ASan, Valgrind |
| V7 | CWE-775 | `cmd_load` | витік `FILE*` на шляху помилки | gcc -fanalyzer, cppcheck |
| V8 | CWE-190 | `cmd_load` | переповнення `n * 12` → малий буфер | ASan, Valgrind |
| V9 | CWE-193 | `cmd_load` | цикл `i <= n` | ASan, Valgrind |
| V10 | CWE-798 | `ADMIN_PASSWORD` | пароль у коді | ручний огляд |
| V11 | CWE-457 | `cmd_load` | неініціалізована `total` | gcc, -fanalyzer, cppcheck, scan-build, Valgrind |
| V12 | CWE-401 | `cmd_load` | витік буфера записів | -fanalyzer, Valgrind |
| V13 | CWE-78 | `cmd_ping` | `system()` з даними користувача | flawfinder |
| V14 | CWE-338 | `cmd_token` | `srand(time)` + `rand()` | flawfinder |
| V15 | CWE-457/287 | `cmd_login` | неініціалізований `ok` → обхід автентифікації | -fanalyzer, cppcheck, scan-build, Valgrind |
| V16 | CWE-401 | `main` | нотатки не звільняються | Valgrind |

## Результати «до / після»

Див. `reports/summary.md`. Коротко: **237 → 13** попереджень/помилок (−95 %); у fixed-версії
0 попереджень gcc, gcc -fanalyzer, cppcheck, 0 помилок Valgrind і санітайзерів.

## Залишкові попередження (fixed)

* flawfinder (11): `execv` [4], `getenv` [3], `char[]`/`memcpy`/`fopen` [2], `strlen` [1] — сигнатурні спрацювання
  без аналізу контексту; виклики захищені (білий список символів хоста, без оболонки; перевірка довжини перед `memcpy`).
* scan-build (2): `memcpy` (рекомендація Annex K `memcpy_s`, недоступна в glibc) та хибнопозитивний
  «Potential memory leak» — нотатки зберігаються у `session_t` і звільняються в `main` (Valgrind: 0 байт втрат).

## Примітка щодо середовища

На ядрах із `vm.mmap_rnd_bits=32` санітайзери clang 14/gcc 12 інколи падають ще до `main()`;
`run_dynamic.sh` повторює такі запуски, а в CI встановлюється `vm.mmap_rnd_bits=28`.
LeakSanitizer не працює під ptrace, тому локально витоки фіксує Valgrind (`DETECT_LEAKS=1` вмикає LSan у CI).
