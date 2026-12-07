import secrets
from rsa import is_probable_prime, random_prime


def safe_prime(bits: int) -> int:
    """p = 2q + 1 con p y q primos, y p de exactamente `bits` bits."""
    while True:
        q = secrets.randbits(bits - 1)
        q |= (1 << (bits - 2))     # q de exactamente "bits-1" bits
        q |= 1                     # impar
        p = 2 * q + 1              # p tiene exactamente "bits" bits
        if is_probable_prime(q) and is_probable_prime(p):
            return p


def dh_keypair(p: int, g: int):
    private = 2 + secrets.randbelow(p - 3)
    public = pow(g, private, p)
    return private, public


def dh_shared(p: int, other_public: int, mine_private: int) -> int:
    if not (2 <= other_public <= p - 2):
        raise ValueError("valor público fuera del rango")
    return pow(other_public, mine_private, p)