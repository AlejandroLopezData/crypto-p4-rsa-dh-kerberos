import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dh import safe_prime, dh_keypair, dh_shared
from rsa import is_probable_prime

print("=== p = 23, g = 5, privada de Alice 6, de Bob 15 ===")
p, g = 23, 5
a_priv, b_priv = 6, 15
a_pub = pow(g, a_priv, p)
b_pub = pow(g, b_priv, p)
print(f"Alice publica                  = {a_pub}      (esperado 8)")
print(f"Bob publica                    = {b_pub}     (esperado 19)")
print(f"Secreto de Alice               = {dh_shared(p, b_pub, a_priv)}       (esperado 2)")
print(f"Secreto de Bob                 = {dh_shared(p, a_pub, b_priv)}       (esperado 2)")

print("\n=== dh_shared con valores públicos fuera de rango (p = 23) ===")
for v in (0, 1, 22, 23, 100):
    try:
        print(f"dh_shared(23, {v}, 6) = {dh_shared(23, v, 6)}")
    except ValueError as err:
        print(f"dh_shared(23, {v}, 6) -> ValueError: {err}")

print("\n=== Primo seguro de 256 bits, g = 2 ===")
t0 = time.time()
p = safe_prime(256)
t = time.time() - t0
print(f"p = {p}")
print(f"p tiene {p.bit_length()} bits")
print(f"p primo: {is_probable_prime(p)}, (p-1)/2 primo: {is_probable_prime((p - 1) // 2)}")
print(f"Tiempo de safe_prime(256)      = {t:.2f} s")

g = 2
a_priv, a_pub = dh_keypair(p, g)
b_priv, b_pub = dh_keypair(p, g)
sa = dh_shared(p, b_pub, a_priv)
sb = dh_shared(p, a_pub, b_priv)
print(f"\nPública de Alice               = {a_pub}")
print(f"Pública de Bob                 = {b_pub}")
print(f"Secreto de Alice               = {sa}")
print(f"Secreto de Bob                 = {sb}")
print(f"Coinciden: {sa == sb}")