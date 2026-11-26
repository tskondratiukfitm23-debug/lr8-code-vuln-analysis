"""Генерує бінарні файли записів для сценаріїв load (формат: uint32 n, далі n записів по 12 байт)."""
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))


def rec(i):
    return struct.pack("<ii4s", i, 10 * i, b"tag")


def write(name, n, count):
    with open(os.path.join(HERE, name), "wb") as f:
        f.write(struct.pack("<I", n) + b"".join(rec(i) for i in range(1, count + 1)))


write("records_ok.bin", 3, 3)                # коректний файл
write("records_offbyone.bin", 3, 4)          # заголовок 3, а записів 4 -> запис за межі (V9)
write("records_intovf.bin", 0x15555556, 3)   # n*12 = 2^32 + 8 -> malloc(8) (V8)
print("records generated")
