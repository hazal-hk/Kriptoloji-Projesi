# kx_olcumler.csv dosyasindaki olcumlerin algoritma bazinda ortalamasini yazdirir.
# Calistirma (guvenli_Haberlesme klasorunden):  python -m server.olcum_ozet
import csv
from collections import defaultdict

rows = defaultdict(list)
with open("kx_olcumler.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        rows[r["algoritma"]].append(r)

print(f"{'Algoritma':<12} | {'N':>3} | {'Uretme (ms)':>12} | {'Degisim (ms)':>13} | {'Paket (B)':>9}")
print("-" * 62)
for alg, rs in rows.items():
    n = len(rs)
    avg = lambda k: sum(float(r[k]) for r in rs) / n
    print(f"{alg:<12} | {n:>3} | {avg('anahtar_uretme_ms'):>12.3f} | {avg('anahtar_degisimi_ms'):>13.3f} | {avg('paket_byte'):>9.0f}")
