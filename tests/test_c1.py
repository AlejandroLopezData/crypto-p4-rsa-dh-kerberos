import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from p4_kdc import build_realm, enc, pack, SERVICE
from client import as_exchange, make_authenticator, tgs_exchange, verify_ap_rep

kdc = build_realm()

print("=== AS: login de Alice ===")
tgt, skey = as_exchange(kdc, 'alice', 'Primavera-2026!')
print(f"Contraseña correcta  -> TGT de {len(tgt)} bytes, clave de sesión {skey.hex()}")

print("\n=== AS: contraseña incorrecta ===")
try:
    as_exchange(kdc, 'alice', 'contraseña-mala')
    print("Contraseña incorrecta -> aceptada (MAL)")
except Exception as err:
    print(f"Contraseña incorrecta -> {type(err).__name__}")

print("\n=== TGS: ticket para el servicio ===")
ticket, svc_key = tgs_exchange(kdc, tgt, skey, 'alice', SERVICE)
print(f"Ticket de {len(ticket)} bytes, clave de sesión del servicio {svc_key.hex()}")

print("\n=== Autenticador ===")
auth, t = make_authenticator(svc_key, 'alice')
print(f"make_authenticator -> {len(auth)} bytes, t = {t}")

print("\n=== verify_ap_rep (el AP-REP lo fabrico a mano, el servicio llega en C2) ===")
t_sent = 1000.5
ap_rep = enc(svc_key, pack({'t': t_sent}))
print(f"AP-REP con la clave correcta y la misma t   -> {verify_ap_rep(svc_key, ap_rep, t_sent)}")
print(f"AP-REP con otra t                           -> {verify_ap_rep(svc_key, ap_rep, 2000.0)}")
print(f"AP-REP hecho con otra clave                 -> {verify_ap_rep(svc_key, enc(b'x' * 16, pack({'t': t_sent})), t_sent)}")