import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rsa import generate_keypair

RUNS = 5

print("=== A1: tiempo de generate_keypair ===")
for bits in (1024, 2048):
    tiempos = []
    for _ in range(RUNS):
        t0 = time.time()
        generate_keypair(bits)
        tiempos.append(time.time() - t0)
    media = sum(tiempos) / RUNS
    print(f"{bits} bits: {RUNS} ejecuciones, media = {media:.2f} s")
    print(f"  tiempos individuales: {[round(t, 2) for t in tiempos]}")