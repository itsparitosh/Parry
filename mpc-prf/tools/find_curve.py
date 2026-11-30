#!/usr/bin/env python3
# find_curve.py -- how the PRF prime p and the commitment curve were chosen (params.h)
#
# We need a prime p = 2^128 d + 1 with |d| = 256 (the Gold PRF field) AND an elliptic
# curve with exactly p points, so that Pedersen commitments to values in F_p live in a
# 384-bit curve group instead of a 3072-bit group.
#
# CM method with discriminant -3 (curves y^2 = x^3 + b, j = 0, like secp256k1):
#   if p = 1 mod 3, then 4p = s^2 + 3 v^2 has a solution (Cornacchia), and for
#   q = p + 1 +- s' (s' one of the three values s, (s +- 3v)/2) one of the six twists
#   y^2 = x^3 + b over F_q has exactly p points. We draw d at random (fixed seed, so
#   anyone gets the same numbers) until such a q is prime and q = 3 mod 4 (then a
#   square root mod q is one exponentiation, which makes point decoding cheap).
# The curve order is checked by [p]P = O for a random point P (p is prime and close
# to q, so by Hasse the order is exactly p), and the embedding degree is > 1000.
#
# Needs: pip install sympy.   Run: python3 tools/find_curve.py   (about a minute)
import random
import sys
from math import isqrt
from sympy import isprime, sqrt_mod


def ec_mul(k, P, b, q):   # y^2 = x^3 + b, affine, None = identity
    def add(P, Q):
        if P is None: return Q
        if Q is None: return P
        if P[0] == Q[0]:
            if (P[1] + Q[1]) % q == 0: return None
            l = 3 * P[0] * P[0] * pow(2 * P[1], -1, q) % q
        else:
            l = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, q) % q
        x = (l * l - P[0] - Q[0]) % q
        return (x, (l * (P[0] - x) - P[1]) % q)
    R = None
    while k:
        if k & 1: R = add(R, P)
        P = add(P, P)
        k >>= 1
    return R


def cornacchia4(D, p):   # x^2 + D y^2 = 4p  (Cohen, Algorithm 1.5.3)
    r = sqrt_mod(-D % p, p)
    if r is None: return None
    if r % 2 != D % 2: r = p - r
    a, b = 2 * p, r
    while b > isqrt(4 * p): a, b = b, a % b
    rest = 4 * p - b * b
    if rest % D: return None
    y = isqrt(rest // D)
    return (b, y) if D * y * y == rest else None


random.seed(2026)
while True:
    d = random.getrandbits(256) | (1 << 255) | 1
    p = (d << 128) + 1
    if p % 3 != 1 or not isprime(p): continue
    s, v = cornacchia4(3, p)
    for s0 in {s, (s + 3 * v) // 2, (s - 3 * v) // 2, (-s + 3 * v) // 2}:
        for sign in (1, -1):
            q = p + 1 + sign * s0
            if q <= 0 or q % 4 != 3 or q % 3 != 1 or not isprime(q): continue
            for b in range(1, 1000):
                while True:
                    x = random.randrange(q)
                    y = sqrt_mod((x ** 3 + b) % q, q)
                    if y is not None: break
                if ec_mul(p, (x, y), b, q) is None:
                    assert all(pow(q, k, p) != 1 for k in range(1, 1001)), "small embedding degree"
                    print("d =", format(d, "x"))
                    print("p =", format(p, "x"))
                    print("q =", format(q, "x"))
                    print("curve: y^2 = x^3 +", b)
                    sys.exit(0)
