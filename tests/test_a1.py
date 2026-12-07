# tests/test_a1.py
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rsa import is_probable_prime


def primes_below(n):
    sieve = [True] * n
    sieve[0] = sieve[1] = False
    for i in range(2, int(n ** 0.5) + 1):
        if sieve[i]:
            for j in range(i * i, n, i):
                sieve[j] = False
    return [i for i in range(n) if sieve[i]]


# 1) Valores de comprobación del enunciado
print("=== Valores de comprobación ===")
casos = [
    ("561", 561, False),
    ("2**67 - 1", 2**67 - 1, False),
    ("2**89 - 1", 2**89 - 1, True),
    ("2**127 - 1", 2**127 - 1, True),
]
for nombre, n, esperado in casos:
    obtenido = is_probable_prime(n)
    estado = "OK" if obtenido == esperado else "FALLO"
    print(f"is_probable_prime({nombre}) -> {obtenido} (esperado {esperado})  [{estado}]")

# 2) Primos menores de 10 000
print("\n=== Primos menores de 10 000 ===")
primos = set(primes_below(10000))
errores = [n for n in range(10000) if is_probable_prime(n) != (n in primos)]
print(f"Primos reales (criba): {len(primos)}")
print(f"Primos según is_probable_prime: {sum(is_probable_prime(n) for n in range(10000))}")
print(f"Discrepancias: {len(errores)}  [{'OK' if not errores else 'FALLO: ' + str(errores[:10])}]")

# 3) Números de Carmichael
print("\n=== Números de Carmichael ===")
for n in (561, 1105, 1729, 2465, 2821):
    obtenido = is_probable_prime(n)
    estado = "OK" if obtenido is False else "FALLO"
    print(f"is_probable_prime({n}) -> {obtenido} (esperado False)  [{estado}]")