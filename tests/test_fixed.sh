#!/usr/bin/env bash
# Регресійні перевірки виправленої версії: кожна атака з scenarios/ має бути заблокована.
set -u
B=build/vault_fixed; fail=0
chk(){ local name=$1 input=$2 expect=$3
  out=$(printf "$input" | VAULT_ADMIN_PASSWORD="S3cure-Lab8!" $B 2>&1)
  if grep -qF -- "$expect" <<<"$out"; then echo "[PASS] $name"; else echo "[FAIL] $name"; echo "$out"; fail=1; fi; }
nochk(){ local name=$1 input=$2 bad=$3
  out=$(printf "$input" | VAULT_ADMIN_PASSWORD="S3cure-Lab8!" $B 2>&1)
  if grep -qF -- "$bad" <<<"$out"; then echo "[FAIL] $name"; echo "$out"; fail=1; else echo "[PASS] $name"; fi; }
chk   "V1  довге ім'я відхилено"            'user AAAAAAAAAAAAAAAAB\nsecret\n'   "name too long"
nochk "V1  немає підвищення привілеїв"       'user AAAAAAAAAAAAAAAAB\nsecret\n'   "FLAG{"
chk   "V3  форматний рядок не виконується"   'echo %%x.%%p\n'                       "echo: %x.%p"
chk   "V5  після del немає висячого запису"  'note a\nnote b\ndel 0\nlist\n'       "[0] b"
chk   "V6  повторний del безпечний"          'note a\ndel 0\ndel 0\n'              "del: no such note"
chk   "V8  переповнення лічильника відхилено" 'load scenarios/records_intovf.bin\n' "invalid record count"
chk   "V9  зайвий запис не читається"        'load scenarios/records_offbyone.bin\n' "loaded 3 of 3"
chk   "V13 ін'єкцію команд заблоковано"       'ping localhost;id\n'                 "invalid host name"
nochk "V13 команда id не виконана"           'ping localhost;id\n'                 "uid="
chk   "V15 невірний пароль -> відмова"       'login qwerty\nsecret\n'              "access denied"
chk   "V10 пароль із середовища працює"      'login S3cure-Lab8!\nsecret\n'        "FLAG{"
chk   "V14 токен 128 біт"                    'token\n'                              "token: "
exit $fail
