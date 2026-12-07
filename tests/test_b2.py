import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dh import safe_prime
from mitm import attack_without_signature, attack_with_signature

p = safe_prime(256)
g = 2

attack_without_signature(p, g)
attack_with_signature(p, g)
