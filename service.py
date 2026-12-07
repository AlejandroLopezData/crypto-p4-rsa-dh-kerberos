import time
from p4_kdc import dec, enc, pack, unpack, string2key, salt_for, SKEW


class Service:
    def __init__(self, name: str, password: str, use_cache: bool = True):
        self.name = name
        self.key = string2key(password, salt_for(name))
        self.use_cache = use_cache
        self.cache = {}

    def accept(self, ticket: bytes, authenticator: bytes, now: float | None = None):
        if now is None:
            now = time.time()

        # 1 -> descifrar el ticket con la clave del propio servicio
        try:
            t = unpack(dec(self.key, ticket))
            session_key = bytes.fromhex(t['skey'])
            ticket_name = t['cname']
        except Exception:
            raise PermissionError("ticket inválido")

        # 2 -> descifrar el autenticador con la clave de sesión del ticket
        try:
            a = unpack(dec(session_key, authenticator))
            auth_name = a['cname']
            auth_time = a['t']
        except Exception:
            raise PermissionError("autenticador inválido")

        # 3 -> el nombre del autenticador tiene q coincidir con el del ticket
        if auth_name != ticket_name:
            raise PermissionError("el nombre no coincide con el del ticket")

        # 4 -> la marca de tiempo no puede alejarse más de skew secs de now
        if abs(auth_time - now) > SKEW:
            raise PermissionError("autenticador fuera de la ventana de tiempo")

        # cache añadidio , apartado c3
        if self.use_cache:
            # olvidar lo que ya no se aceptaría por el paso 4: t + SKEW < now
            viejos = [k for k, ts in self.cache.items() if ts + SKEW < now]
            for k in viejos:
                del self.cache[k]

            clave = (auth_name, auth_time)
            if clave in self.cache:
                raise PermissionError("replay: autenticador ya usado")
            self.cache[clave] = auth_time

        # 5 -> devolver la misma t que el cliente envio, cifrada con la clave de sesion
        ap_rep = enc(session_key, pack({'t': auth_time}))
        return ticket_name, ap_rep

