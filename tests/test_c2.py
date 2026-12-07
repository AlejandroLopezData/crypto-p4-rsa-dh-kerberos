# tests/test_c2.py
import os
import sys
import time
import secrets

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from p4_kdc import build_realm, SERVICE, SERVICE_PASSWORD
from client import as_exchange, tgs_exchange, make_authenticator, verify_ap_rep
from service import Service

kdc = build_realm()
service = Service(SERVICE, SERVICE_PASSWORD)

tgt, skey = as_exchange(kdc, 'alice', 'Primavera-2026!')
ticket, svc_key = tgs_exchange(kdc, tgt, skey, 'alice', SERVICE)


def intento(descripcion, authenticator, esperado):
    try:
        nombre, ap_rep = service.accept(ticket, authenticator)
        print(f"{descripcion:55s} -> aceptado como {nombre}  (esperado: {esperado})")
        return ap_rep
    except PermissionError as err:
        print(f"{descripcion:55s} -> rechazado: {err}  (esperado: {esperado})")


print("=== Tabla de C2 ===")

auth, t = make_authenticator(svc_key, 'alice')
ap_rep = intento("Ticket de alice + autenticador fresco", auth, "aceptado como alice")
print(f"{'verify_ap_rep':55s} -> {verify_ap_rep(svc_key, ap_rep, t)}  (esperado: True)")

auth, _ = make_authenticator(svc_key, 'bob')
intento("Autenticador que dice ser bob", auth, "rechazado")

auth, _ = make_authenticator(svc_key, 'alice', time.time() + 301)
intento("Autenticador fechado 301 s en el futuro", auth, "rechazado")

auth, _ = make_authenticator(svc_key, 'alice', time.time() + 120)
intento("Autenticador fechado 120 s en el futuro", auth, "aceptado")

auth, _ = make_authenticator(secrets.token_bytes(16), 'alice')
intento("Autenticador hecho con una clave aleatoria", auth, "rechazado")