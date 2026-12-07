import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from p4_kdc import build_realm, SERVICE, SERVICE_PASSWORD, SKEW
from client import as_exchange, tgs_exchange, make_authenticator
from service import Service


def intento(service, ticket, auth, now=None):
    try:
        nombre, _ = service.accept(ticket, auth, now)
        return f"aceptado como {nombre}"
    except PermissionError as err:
        return f"rechazado ({err})"


kdc = build_realm()
tgt, skey = as_exchange(kdc, 'alice', 'Primavera-2026!')
ticket, svc_key = tgs_exchange(kdc, tgt, skey, 'alice', SERVICE)

# 1) El replay funciona sin caché
print("=== Sin caché (C2 tal cual) ===")
sin = Service(SERVICE, SERVICE_PASSWORD, use_cache=False)
auth, _ = make_authenticator(svc_key, 'alice')
print(f"Atacante captura (ticket, autenticador). Envío 1: {intento(sin, ticket, auth)}")
print(f"Atacante reenvía el mismo par.           Envío 2: {intento(sin, ticket, auth)}")

# 2) Con caché
print("\n=== Con caché ===")
con = Service(SERVICE, SERVICE_PASSWORD)
auth, _ = make_authenticator(svc_key, 'alice')
print(f"Mismo par, envío 1:                      {intento(con, ticket, auth)}")
print(f"Mismo par, envío 2:                      {intento(con, ticket, auth)}")
auth2, _ = make_authenticator(svc_key, 'alice')
print(f"Autenticador fresco, mismo ticket:       {intento(con, ticket, auth2)}")

# 3) Entradas viejas eliminadas
print("\n=== Limpieza de entradas viejas ===")
svc = Service(SERVICE, SERVICE_PASSWORD)
t0 = time.time()
a, _ = make_authenticator(svc_key, 'alice', t0)
intento(svc, ticket, a, t0)
print(f"Tras aceptar un autenticador (now = t0):            {len(svc.cache)} entrada(s)")
b, _ = make_authenticator(svc_key, 'alice', t0 + SKEW + 10)
intento(svc, ticket, b, t0 + SKEW + 10)
print(f"Tras otro, SKEW + 10 s después (el primero caduca): {len(svc.cache)} entrada(s)")

# 4) 20 minutos, una autenticación por segundo, sin dormir
print("\n=== Simulación: 1 autenticación/s durante 20 minutos ===")
sim = Service(SERVICE, SERVICE_PASSWORD)
t0 = time.time()
aceptadas = 0
for i in range(20 * 60):
    now = t0 + i
    a, _ = make_authenticator(svc_key, 'alice', now)
    if intento(sim, ticket, a, now).startswith("aceptado"):
        aceptadas += 1
print(f"Autenticaciones aceptadas: {aceptadas} de {20 * 60}")
print(f"Entradas en la caché al final: {len(sim.cache)}")