import secrets
from basics import modinv

# numeros primos pequeños para la división de prueba (todos los primos < 200)
SMALL_PRIMES = []

for p in range(2, 200):
    es_primo = True

    for d in range(2, p):
        if p % d == 0:
            es_primo = False
            break

    if es_primo:
        SMALL_PRIMES.append(p)


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    # Miller Rabin
    if n < 2:
        return False

    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # n - 1 = 2^r * d, con d impar
    r = 0
    d = n - 1
    while d % 2 == 0:
        d //= 2
        r += 1

    for i in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for i in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False   # a demuestra que n es compuesto
    return True


def random_prime(bits: int) -> int:
    while True:
        n = secrets.randbits(bits)

        n = n + 2**(bits - 1)
        n = n + 2**(bits - 2)

        if n % 2 == 0:
            n += 1

        if is_probable_prime(n):
            return n


def generate_keypair(bits: int = 2048, e: int = 65537):
    while True:
        p = random_prime(bits // 2)
        q = random_prime(bits - bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = modinv(e, phi)
        except ValueError:
            continue
        return (p * q, e), (p * q, d)

def encrypt(pub, m: int) -> int:
    n, e = pub
    if not (0 <= m < n):
        raise ValueError("m debe cumpliir 0 <= m < n")
    return pow(m, e, n)


def decrypt(priv, c: int) -> int:
    n, d = priv
    return pow(c, d, n)


def sign(priv, m: int) -> int:
    n, d = priv
    return pow(m, d, n)


def verify(pub, m: int, s: int) -> bool:
    n, e = pub
    return pow(s, e, n) == m

def forge_product(pub, m1, s1, m2, s2):
    n, e = pub
    return (m1 * m2) % n, (s1 * s2) % n