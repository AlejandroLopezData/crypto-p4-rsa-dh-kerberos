# tests/test_a3.py
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rsa import sign, verify, forge_product

pub = (3233, 17)
priv = (3233, 2753)

print("=== Clave de juguete p = 61, q = 53 ===")
s1 = sign(priv, 2)
s2 = sign(priv, 3)
print(f"sign(priv, 2)                  = {s1}      (esperado 1027)")
print(f"sign(priv, 3)                  = {s2}      (esperado 1857)")

print("\n=== Falsificación sin clave privada ===")
m, s = forge_product(pub, 2, s1, 3, s2)
print(f"forge_product -> m             = {m}         (esperado 6)")
print(f"forge_product -> s             = {s}      (esperado 2902)")
print(f"sign(priv, 6) con clave privada = {sign(priv, 6)}      (debe coincidir con s)")
print(f"verify(pub, {m}, {s})            = {verify(pub, m, s)}")