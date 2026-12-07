import hashlib
from basics import xor_bytes
from dh import safe_prime, dh_keypair, dh_shared
from rsa import generate_keypair, sign, verify


def int_to_bytes(x: int) -> bytes:
    return x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")


def derive_key(secret: int) -> bytes:
    return hashlib.sha256(int_to_bytes(secret)).digest()


def H(x: int, n: int) -> int:
    return int.from_bytes(hashlib.sha256(int_to_bytes(x)).digest(), "big") % n


class Bob:
    def __init__(self, p, g, rsa_priv=None):
        self.p, self.g, self.rsa_priv = p, g, rsa_priv
        self.priv, self.pub = dh_keypair(p, g)

    def send_public(self):
        if self.rsa_priv is None:
            return self.pub, None
        n = self.rsa_priv[0]
        return self.pub, sign(self.rsa_priv, H(self.pub, n))

    def receive_public(self, other_pub):
        self.key = derive_key(dh_shared(self.p, other_pub, self.priv))

    def read(self, ciphertext):
        return xor_bytes(ciphertext, self.key)


class Alice:
    def __init__(self, p, g, bob_rsa_pub=None):
        self.p, self.g, self.bob_rsa_pub = p, g, bob_rsa_pub
        self.priv, self.pub = dh_keypair(p, g)

    def send_public(self):
        return self.pub

    def receive_public(self, other_pub, signature=None):
        if self.bob_rsa_pub is not None:
            n = self.bob_rsa_pub[0]
            if signature is None or not verify(self.bob_rsa_pub, H(other_pub, n), signature):
                raise ValueError("firma de bob no valida por posibl eintermediario")
        self.key = derive_key(dh_shared(self.p, other_pub, self.priv))

    def send(self, msg: bytes):
        return xor_bytes(msg, self.key)


class Mallory:
    def __init__(self, p, g):
        self.p, self.g = p, g
        self.priv_a, self.pub_a = dh_keypair(p, g)
        self.priv_b, self.pub_b = dh_keypair(p, g)

    def from_alice(self, A):
        self.key_alice = derive_key(dh_shared(self.p, A, self.priv_a))
        return self.pub_b

    def from_bob(self, B):
        self.key_bob = derive_key(dh_shared(self.p, B, self.priv_b))
        return self.pub_a

    def relay(self, ciphertext):
        msg = xor_bytes(ciphertext, self.key_alice)
        return msg, xor_bytes(msg, self.key_bob)


def attack_without_signature(p, g, msg=b"hello Bob, im Alice"):
    print("=== B2 sin firma ===")
    alice, bob, mallory = Alice(p, g), Bob(p, g), Mallory(p, g)

    A = alice.send_public()
    B, _ = bob.send_public()
    print(f"Alice -> (Mallory) -> Bob : A  = {str(A)[:20]}...")
    print(f"Mallory -> Bob            : M2 = {str(mallory.pub_b)[:20]}...  (sustituye a A)")
    print(f"Bob -> (Mallory) -> Alice : B  = {str(B)[:20]}...")
    print(f"Mallory -> Alice          : M1 = {str(mallory.pub_a)[:20]}...  (sustituye a B)")

    alice.receive_public(mallory.from_bob(B))
    bob.receive_public(mallory.from_alice(A))
    print(f"Clave de Alice == clave de Bob? {alice.key == bob.key}")

    c1 = alice.send(msg)
    print(f"Alice envía (cifrado)     : {c1.hex()}")
    leido, c2 = mallory.relay(c1)
    print(f"Mallory lee               : {leido}")
    print(f"Mallory recifra para Bob  : {c2.hex()}")
    print(f"Bob lee                   : {bob.read(c2)}")
    print("Ni Alice ni Bob notan nada.\n")


def attack_with_signature(p, g, msg=b"Hola Bob, soy Alice"):
    print("=== B2 con firma RSA de Bob ===")
    bob_pub, bob_priv = generate_keypair(1024)
    alice, bob, mallory = Alice(p, g, bob_pub), Bob(p, g, bob_priv), Mallory(p, g)

    A = alice.send_public()
    B, sig = bob.send_public()

    # Sin Mallory: la firma de Bob es aceptada
    alice_honesta = Alice(p, g, bob_pub)
    alice_honesta.receive_public(B, sig)
    print("without Mallory: alice accept bobs firm")

    # con Mallory -> sustituye B por la suya u reenvia la firma original de Bob
    falsa = mallory.from_bob(B)
    print(f"Mallory substitute B by M1 and resend Bob's signature:")
    try:
        alice.receive_public(falsa, sig)
        print("Alice acepta")
    except ValueError as err:
        print(f"alice rechaza: {err}")

if __name__ == "__main__":
    p = safe_prime(256)
    g = 2
    attack_without_signature(p, g)
    attack_with_signature(p, g)