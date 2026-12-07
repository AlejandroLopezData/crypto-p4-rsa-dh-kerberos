# tests/test_a2.py
import os
import sys
import secrets

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from basics import modinv
from rsa import encrypt, decrypt, generate_keypair


def corto(x):
    """Los números de 2048 bits tienen 617 cifras: enseñamos solo el principio y el final."""
    s = str(x)
    if len(s) <= 30:
        return s
    return f"{s[:12]}...{s[-12:]} ({len(s)} cifras)"


# 1) Clave de juguete p = 61, q = 53
print("=== Clave de juguete p = 61, q = 53 ===")
p, q = 61, 53
print(f"n, phi(n)                      = {p * q}, {(p - 1) * (q - 1)}      (esperado 3233, 3120)")
print(f"modinv(17, 3120)               = {modinv(17, 3120)}          (esperado 2753)")
print(f"encrypt((3233, 17), 65)        = {encrypt((3233, 17), 65)}          (esperado 2790)")
print(f"decrypt((3233, 2753), 2790)    = {decrypt((3233, 2753), 2790)}            (esperado 65)")

# 2) encrypt rechaza m fuera de rango (lo exige la sección de tests del enunciado)
print("\n=== encrypt con m >= n o m < 0 ===")
for m in (3233, 4000, -1):
    try:
        print(f"encrypt((3233, 17), {m}) = {encrypt((3233, 17), m)}")
    except ValueError as err:
        print(f"encrypt((3233, 17), {m}) -> ValueError: {err}")

# 3) 50 mensajes aleatorios con una clave de 2048 bits nueva
print("\n=== 50 mensajes aleatorios, clave nueva de 2048 bits ===")
pub, priv = generate_keypair(2048)
n = pub[0]
print(f"n tiene {n.bit_length()} bits")

coinciden = 0
for _ in range(50):
    m = secrets.randbelow(n)
    if decrypt(priv, encrypt(pub, m)) == m:
        coinciden += 1

print(f"Mensajes recuperados igual que el original: {coinciden} de 50")