# ЛР №8 — Аналіз та виявлення вразливостей у коді
CC      ?= gcc
CFLAGS  ?= -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra
HARDEN  := -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now

.PHONY: all build run records static dynamic analyze summary test clean

all: build

build: records
	mkdir -p build
	$(CC) $(CFLAGS) vulnerable/vault.c -o build/vault_vulnerable
	$(CC) $(CFLAGS) $(HARDEN) fixed/vault.c -o build/vault_fixed

records:
	python3 scenarios/gen_records.py

run: build
	./build/vault_fixed

static:
	bash scripts/run_static.sh vulnerable reports/before
	bash scripts/run_static.sh fixed      reports/after

dynamic: records
	bash scripts/run_dynamic.sh vulnerable reports/before
	bash scripts/run_dynamic.sh fixed      reports/after

summary:
	python3 scripts/summarize.py

analyze: static dynamic summary

test: build
	bash tests/test_fixed.sh

clean:
	rm -rf build
