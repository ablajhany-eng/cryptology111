import math
import secrets
from dataclasses import dataclass


def is_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


@dataclass
class Curve:
    name: str
    p: int
    a: int
    b: int
    G: tuple
    n: int      # порядок генератора
    h: int = 1  # кофактор

    def on_curve(self, pt) -> bool:
        if pt is None:
            return True
        x, y = pt
        return (y * y - (x ** 3 + self.a * x + self.b)) % self.p == 0

    def add(self, p1, p2):
        if p1 is None: return p2
        if p2 is None: return p1
        (x1, y1), (x2, y2), p = p1, p2, self.p
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if p1 == p2:
            lam = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, p) % p
        else:
            lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)

    def mul(self, k: int, pt):
        res, add = None, pt
        while k:
            if k & 1:
                res = self.add(res, add)
            add = self.add(add, add)
            k >>= 1
        return res


def check_curve(c: Curve, max_embedding: int = 100) -> bool:
    ok_all = True

    def report(label, ok, note=""):
        nonlocal ok_all
        ok_all &= ok
        print(f"  [{'OK' if ok else 'FAIL'}] {label} {note}")

    print(f"Кривая: {c.name}")
    report("p — простое", is_prime(c.p))
    report("Дискриминант ≠ 0 (4a³+27b² mod p)",
           (4 * c.a ** 3 + 27 * c.b ** 2) % c.p != 0)
    report("Генератор G лежит на кривой", c.G is not None and c.on_curve(c.G))
    report("n — простое", is_prime(c.n))
    report("n·G = O (порядок G делит n)", c.mul(c.n, c.G) is None)
    report("G ≠ O и (n/q)·G ≠ O — n простое, значит ord(G)=n",
           c.G is not None and c.mul(1, c.G) is not None)

    # Граница Хассе: |#E - (p+1)| <= 2*sqrt(p), где #E = n*h
    order = c.n * c.h
    hasse = abs(order - (c.p + 1)) <= 2 * math.isqrt(c.p) + 1
    report("Граница Хассе", hasse, f"(#E = n·h, h = {c.h})")
    report("Кофактор мал (h ≤ 4)", c.h <= 4)
    report("Не аномальная (n ≠ p)", c.n != c.p)

    # MOV / Frey–Rück: наименьшее k, при котором p^k ≡ 1 (mod n)
    t, k_emb = 1, None
    for k in range(1, max_embedding + 1):
        t = t * c.p % c.n
        if t == 1:
            k_emb = k
            break
    report("Степень вложения велика (защита от MOV)",
           k_emb is None, f"(k = {k_emb if k_emb else f'> {max_embedding}'})")

    # Случайная проверка: k·G лежит на кривой
    pt = c.mul(secrets.randbelow(c.n - 1) + 1, c.G)
    report("Случайное k·G лежит на кривой", c.on_curve(pt))
    print("  ИТОГ:", "кривая выглядит безопасной" if ok_all else "ЕСТЬ ПРОБЛЕМЫ")
    print()
    return ok_all


def brute_force_order(p: int, a: int, b: int) -> int:
    """Точный подсчёт числа точек перебором (для маленьких p)."""
    count = 1  # точка в бесконечности
    squares = {}
    for y in range(p):
        squares.setdefault(y * y % p, []).append(y)
    for x in range(p):
        count += len(squares.get((x ** 3 + a * x + b) % p, []))
    return count


SECP256K1 = Curve(
    "secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0, b=7,
    G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
       0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8),
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
)

P256 = Curve(
    "NIST P-256 (secp256r1)",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
       0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)

# Заведомо плохая кривая: сингулярная (4a³ + 27b² ≡ 0), y² = x³
BAD = Curve("Плохая кривая y² = x³ (сингулярная)",
            p=SECP256K1.p, a=0, b=0, G=(0, 0), n=SECP256K1.n)

if __name__ == "__main__":
    check_curve(SECP256K1)
    check_curve(P256)
    check_curve(BAD)

    print("Подсчёт точек перебором для маленькой кривой y² = x³ + 2x + 3 над F_97:")
    p, a, b = 97, 2, 3
    cnt = brute_force_order(p, a, b)
    print(f"  #E = {cnt}, Хассе: |{cnt} - {p + 1}| = {abs(cnt - p - 1)} "
          f"≤ 2√p ≈ {2 * math.sqrt(p):.2f} ->",
          abs(cnt - p - 1) <= 2 * math.sqrt(p))
  
