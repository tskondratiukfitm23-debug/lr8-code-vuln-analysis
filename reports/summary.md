# Порівняльний огляд результатів аналізу (до / після виправлень)

| Інструмент | До (vulnerable) | Після (fixed) | Зміна |
|---|---:|---:|---:|
| gcc -Wall -Wextra -Wformat=2 | 4 | 0 | -100 % |
| gcc -fanalyzer | 12 | 0 | -100 % |
| cppcheck | 4 | 0 | -100 % |
| clang scan-build | 10 | 2 | -80 % |
| flawfinder | 15 | 11 | -27 % |
| Valgrind Memcheck (помилки, 9 сценаріїв) | 181 | 0 | -100 % |
| ASan + UBSan (звіти, 9 сценаріїв) | 11 | 0 | -100 % |
| **Разом** | **237** | **13** | **-95 %** |

## Динамічний аналіз за сценаріями

| Сценарій | Valgrind до | Valgrind після | ASan/UBSan до | ASan/UBSan після |
|---|---:|---:|---|---|
| s01_user_overflow | 0 | 0 | — | — |
| s02_echo_format | 19 | 0 | stack-buffer-overflow | — |
| s03_notes_uaf | 18 | 0 | attempting double-free, heap-buffer-overflow | — |
| s04_load_offbyone | 40 | 0 | heap-buffer-overflow | — |
| s05_load_intoverflow | 57 | 0 | heap-buffer-overflow | — |
| s06_ping_injection | 0 | 0 | — | — |
| s07_login_uninit | 1 | 0 | — | — |
| s08_token | 0 | 0 | — | — |
| s09_normal | 46 | 0 | heap-buffer-overflow | — |

Залишкові попередження у fixed-версії (flawfinder, scan-build) проаналізовано вручну: це сигнатурні/хибнопозитивні спрацювання (див. README, розділ «Залишкові попередження»).
