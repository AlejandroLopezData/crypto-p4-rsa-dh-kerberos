# Practice 4 — RSA, Diffie–Hellman and Kerberos

*RSA from scratch with a malleability forgery, Diffie–Hellman with a man-in-the-middle attack and its fix, and a Kerberos client and service with replay protection, in Python.*

**Author:** Alex López Sanchez-Sierra

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [How to run the tests](#2-how-to-run-the-tests)
3. [Q&A](#3-qa)
4. [Question](#4-question)
5. [Anything that does not work, stated plainly](#5-anything-that-does-not-work-stated-plainly)
6. [LLM Usage](#6-llm-usage)

---

## 1. Introduction

This project implements textbook RSA from scratch (Miller–Rabin, key generation, encryption, signatures) and shows its multiplicative malleability with a forged signature. It then implements Diffie–Hellman over a safe prime, attacks it with a man-in-the-middle, and fixes it with an RSA signature. Finally it writes a Kerberos client and a service that validates tickets offline with mutual authentication and a replay cache.

---

## 2. How to run the tests

Requirements: Python 3.11+. Part C also needs `pip install cryptography` and `p4_kdc.py` in the same folder (not included in the zip).

From the folder:

```
python3 tests/test_a1.py
python3 tests/test_a2.py
python3 tests/test_a3.py
python3 tests/test_b1.py
python3 tests/test_b2.py
python3 tests/test_c1.py
python3 tests/test_c2.py
python3 tests/test_c3.py
```

B2 demo (prints the full attack transcript):

```
python3 mitm.py
```

| Test | What it prints |
| --- | --- |
| `test_a1.py` | Check values, primes below 10 000, Carmichael numbers |
| `test_a2.py` | Toy key values, out-of-range `encrypt`, 50 round trips with 2048 bits |
| `test_a3.py` | Toy signatures, forged signature, `verify` |
| `test_b1.py` | p = 23 values, range check, 256-bit safe prime |
| `test_b2.py` | Substitution detected with the signature |
| `test_c1.py` | Login, wrong password, tickets, `verify_ap_rep` |
| `test_c2.py` | Every row of the C2 table |
| `test_c3.py` | Replay, cache, cleanup, 20-minute simulation |

---

## 3. Q&A

### 3.1 A1 — Primality and Key Generation

Average time of `generate_keypair` (5 runs each):

| Bits | Runs | Average time (s) |
| ---: | ---: | ---: |
| 1024 | 5 | 0.20 |
| 2048 | 5 | 2.03 |

Individual times: 1024 bits: 0.21, 0.22, 0.14, 0.21, 0.24 s. 2048 bits: 0.92, 0.99, 0.96, 2.19, 5.07 s. The variation is large because the prime search is random: the number of candidates tested before finding a prime changes from run to run.

Why 1024 bits is no longer enough: its security level is only about 80 bits, within reach of well-funded attackers, and current standard requires at least 2048 bits.

### 3.2 A2 — Encrypt and Decrypt

Textbook RSA is deterministic: the same message under the same public key always gives the same ciphertext, because `c = m^e mod n` has no randomness in it.

This matters when the message is "yes" or "no". There are only two possible plaintexts, so an attacker who sees a ciphertext does not need to break RSA. They take the public key, encrypt "yes" and "no" themselves, and compare the results with the ciphertext they intercepted. The match reveals the message. The same attack works for any small set of likely messages (a vote, a PIN, a name from a short list). It also leaks whether two ciphertexts carry the same message, because equal ciphertexts mean equal plaintexts.

The fix is randomised padding , which mixes fresh random bytes into the message before encrypting, so the same plaintext gives a different ciphertext each time.

### 3.3 A3 — Textbook RSA Is Malleable

Forgery with the toy key (n = 3233, e = 17, d = 2753):

- Signature on 2: 1027
- Signature on 3: 1857
- Forged signature on 6: 2902 (= 1027 · 1857 mod 3233), and `verify` accepts it. It is the same value `sign` gives with the private key.

Why it works: signing is `s = m^d mod n`, and exponentiation is multiplicative, so

`s1 · s2 = m1^d · m2^d = (m1 · m2)^d (mod n)`.

The product of two valid signatures is a valid signature on the product of the messages. The attacker only needs `n` and two signatures already seen. The private exponent `d` is never used.

Solution: Sign the hash, not the message: s = H(m)^d mod n. Multiplying two signatures gives (H(m1)·H(m2))^d, which isn't H(m3) for any real message m3, so it fails verification.

### 3.4 B1 — The Exchange

**Verification (p=23, g=5, private values 6 and 15):** Alice publishes 8, Bob publishes 19, and both reach the same shared secret: 2.

**Why `dh_shared` rejects 1 and p−1:** if Mallory sends 1, the secret is always `1^x = 1`, regardless of the victim's private key. If she sends p−1, the secret can only be 1 or p−1 (depending on whether x is even or odd). Either way, Mallory can guess the secret without knowing any private key — that's why the function only accepts values between 2 and p−2.

**Time for `safe_prime(256)`:** 0.45s (varies, since prime search is randomized).

**Why 256 bits isn't enough:** discrete log can be attacked with the number field, making 256 bits feasible with modest resources. Real deployments use at least 2048 bits.


### 3.5 B2 — Mallory in the Middle, and the Fix

Transcript (from `python3 mitm.py`):

```
=== B2 sin firma ===
Alice -> (Mallory) -> Bob : A  = 32525712693281140627...
Mallory -> Bob            : M2 = 26442576620321301938...  (sustituye a A)
Bob -> (Mallory) -> Alice : B  = 16968119693314434537...
Mallory -> Alice          : M1 = 12243958988315637020...  (sustituye a B)
Clave de Alice == clave de Bob? False
Alice envía (cifrado)     : 7e5bdbb6305a6ba2db94ba187d6d332f4de295
Mallory lee               : b'hello Bob, im Alice'
Mallory recifra para Bob  : 33e0b570d3207e7cae0bcb516a164ced2261c3
Bob lee                   : b'hello Bob, im Alice'
Ni Alice ni Bob notan nada.

=== B2 con firma RSA de Bob ===
without Mallory: alice accept bobs firm
Mallory substitute B by M1 and resend Bob's signature:
alice rechaza: firma de bob no valida por posibl eintermediario
```

Without the signature, Mallory swaps each public value for her own, so Alice and Bob each share a key with Mallory, not with each other. She reads Alice's message, re-encrypts it for Bob, and Bob notices nothing.

With the signature, Bob sends `sign(priv_bob, H(B))`. Mallory can only forward it next to her own value `M1`, but it signs `H(B)`, not `H(M1)`, so Alice rejects it. Forging a valid one needs Bob's private key.

"Alice knows Bob's public key in advance" means she got it through a channel Mallory cannot tamper with (preinstalled, a CA certificate, a fingerprint checked in person). Part C replaces it with symmetric keys shared in advance with the KDC: a ticket that opens with the service's key can only come from the KDC.

### 3.6 C1 — The Client

Alice logging in with the right password works: `as_exchange` returns a TGT and a session key, and `tgs_exchange` then returns a service ticket and its session key. With a wrong password the exchange fails.

The wrong password is detected by the KDC, inside `as_req`. The client encrypts the timestamp with the key derived from the password it typed, and the KDC tries to decrypt it with Alice's real key. AES-GCM authenticates the data, so decryption raises `InvalidTag`. The client cannot detect it alone, and the password never travels over the network, only proof that it is known.

### 3.7 C2 — The Service

The service derives its own key from its password (`string2key` + `salt_for`), its keytab, and validates everything offline: it decrypts the ticket with that key, takes the session key from it, decrypts the authenticator, checks that the names match and that the timestamp is within `SKEW`, and returns the client's name and an AP-REP echoing the timestamp. Every row of the C2 table gives the expected result (see `python3 tests/test_c2.py`).

The service never contacts the KDC because the ticket is already the proof: only the KDC knows the service's key, so a ticket that decrypts with it was issued by the KDC, and it carries the client's name and the session key. If the service asked the KDC on every login, the KDC would become a bottleneck and a single point of failure (if it went down, nobody could log in), every login would need an extra network round trip, and the service would need its own authenticated channel to the KDC.

### 3.8 C3 — The Replay Cache

Replay without cache: the attacker captures one (ticket, authenticator) pair and sends it again. The service accepts both sends as alice.

With the cache, the same pair sent twice gives: first accepted, second rejected (`replay: autenticador ya usado`). A fresh authenticator on the same ticket is accepted, because it has a different timestamp. Entries older than `SKEW` are removed (the cleanup test shows 1 entry before and 1 after, the old one replaced by the new one).

| | |
| --- | ---: |
| Authentications simulated (1 per second, 20 minutes) | 1200 |
| Entries in the cache at the end | 301 |

The cache does not grow with the 1200 logins: it stabilises at about `SKEW + 1` entries, because older ones are deleted.

How long an entry must be kept: until the service would reject that authenticator anyway, that is, until `now > t + SKEW`. It is not simply `SKEW` seconds after acceptance, because the window is ±`SKEW` around `now`. An authenticator dated 300 s in the future is accepted today and stays acceptable for up to 600 s. Deleting it after `SKEW` seconds from acceptance would let an attacker replay it inside the window. For authenticators dated "now", this gives about 300 s of retention (the 301 entries above).

Two copies behind a load balancer, each with its own cache: each copy only knows the authenticators it has seen. The attacker replays a captured pair, and if the balancer sends it to the other copy, that copy has no record of it and accepts it. Replay protection fails. The fix is a cache shared between the copies (a common database), or routing each client always to the same copy, which breaks if one copy goes down.

## 4. Question

Part B has to trust a public key: Alice must know Bob's key in advance, obtained through a channel an attacker cannot tamper with (preinstalled, a CA certificate, a fingerprint checked in person). If an attacker replaces that key, or steals Bob's private key, they can impersonate Bob to everyone who relies on it, and the signature gives no protection at all. Part C has to trust the KDC and the symmetric keys it shares with every user and service: Alice's key comes from her password and the service's key sits in its keytab. Nobody needs to know anyone else in advance, only the KDC, and no public key is involved. The price is that the KDC is the single point to protect: if an attacker compromises it or its key database, they can issue tickets for any user to any service and impersonate everyone in the realm. In short, B trusts one key per peer and loses that peer when it is compromised; C trusts one central authority and loses the whole realm.

---

## 6. LLM Usage

Tool used: Claude

- **Parts:** Claude helped build some of the more complex tests in `tests/` (for example the Part C tests for the service and the replay cache) and helped write the README in the most linguistically correct way (grammar, wording and structure).