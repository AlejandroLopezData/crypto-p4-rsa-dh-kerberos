import time
from p4_kdc import enc, dec, pack, unpack, string2key, salt_for


def as_exchange(kdc, principal: str, password: str):
    k = string2key(password, salt_for(principal))
    preauth = enc(k, pack({'t': time.time()}))
    tgt, enc_part = kdc.as_req(principal, preauth)
    session_key = bytes.fromhex(unpack(dec(k, enc_part))['skey'])
    return tgt, session_key


def make_authenticator(key: bytes, cname: str, t: float | None = None):
    if t is None:
        t = time.time()
    return enc(key, pack({'cname': cname, 't': t})), t


def tgs_exchange(kdc, tgt, session_key, cname, service):
    authenticator, _ = make_authenticator(session_key, cname)
    ticket, enc_part = kdc.tgs_req(tgt, authenticator, service)
    service_key = bytes.fromhex(unpack(dec(session_key, enc_part))['skey'])
    return ticket, service_key


def verify_ap_rep(service_session_key: bytes, ap_rep: bytes, t_sent: float) -> bool:
    try:
        reply = unpack(dec(service_session_key, ap_rep))
    except Exception:
        return False
    return reply.get('t') == t_sent