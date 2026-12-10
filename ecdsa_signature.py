import hashlib
import secrets

# Параметры secp256k1:  y^2 = x^3 + 7  над F_p
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A, B = 0, 7
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

Point = tuple  # (x, y) или None (бесконечно удалённая точка)


def inv(x: int, m: int) -> int:
    return pow(x, -1, m)


def is_on_curve(pt: Point) -> bool:
    if pt is None:
        return True
    x, y = pt
    return (y * y - (x ** 3 + A * x + B)) % P == 0


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k: int, pt: Point) -> Point:
    result, addend = None, pt
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def generate_keypair():
    d = secrets.randbelow(N - 1) + 1
    return d, scalar_mult(d, G)


def _hash_to_int(msg: bytes) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")  # 256 бит == бит N


def sign(d: int, msg: bytes) -> tuple:
    z = _hash_to_int(msg)
    while True:
        k = secrets.randbelow(N - 1) + 1   # k НИКОГДА нельзя повторять/раскрывать!
        R = scalar_mult(k, G)
        r = R[0] % N
        if r == 0:
            continue
        s = inv(k, N) * (z + r * d) % N
        if s == 0:
            continue
        if s > N // 2:                      # нормализация (low-s), как в Bitcoin
            s = N - s
        return r, s


def verify(Q: Point, msg: bytes, sig: tuple) -> bool:
    r, s = sig
    if not (1 <= r < N and 1 <= s < N):
        return False
    if Q is None or not is_on_curve(Q) or scalar_mult(N, Q) is not None:
        return False
    z = _hash_to_int(msg)
    w = inv(s, N)
    u1, u2 = z * w % N, r * w % N
    X = point_add(scalar_mult(u1, G), scalar_mult(u2, Q))
    return X is not None and X[0] % N == r


if __name__ == "__main__":
    d, Q = generate_keypair()
    print("Приватный ключ:", hex(d))
    print("Публичный ключ: x =", hex(Q[0])[:20], "...")
    msg = "Перевод 100 монет Алисе".encode("utf-8")
    sig = sign(d, msg)
    print("Подпись r =", hex(sig[0])[:20], "...")
    print("Верная подпись:   ", verify(Q, msg, sig))
    print("Изменённый текст: ", verify(Q, b"Perevod 1000 monet", sig))
    _, Q2 = generate_keypair()
    print("Чужой ключ:       ", verify(Q2, msg, sig))
