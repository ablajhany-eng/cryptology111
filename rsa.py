import hashlib
import hmac
import secrets

HASH = hashlib.sha256
H_LEN = HASH().digest_size


# ---------- Генерация простых чисел ----------
def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Тест Миллера — Рабина."""
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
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
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits: int) -> int:
    while True:
        # старший бит и младший бит = 1 (нужная длина, нечётное)
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(c):
            return c


# ---------- Ключи ----------
def generate_keypair(bits: int = 2048, e: int = 65537):
    while True:
        p, q = gen_prime(bits // 2), gen_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e == 0:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = pow(e, -1, phi)
        return (n, e), (n, d)


# ---------- OAEP ----------
def mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += HASH(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt(pub, message: bytes, label: bytes = b"") -> bytes:
    n, e = pub
    k = (n.bit_length() + 7) // 8
    if len(message) > k - 2 * H_LEN - 2:
        raise ValueError("Сообщение слишком длинное для этого ключа")
    l_hash = HASH(label).digest()
    ps = b"\x00" * (k - len(message) - 2 * H_LEN - 2)
    db = l_hash + ps + b"\x01" + message
    seed = secrets.token_bytes(H_LEN)
    masked_db = xor(db, mgf1(seed, k - H_LEN - 1))
    masked_seed = xor(seed, mgf1(masked_db, H_LEN))
    em = b"\x00" + masked_seed + masked_db
    c = pow(int.from_bytes(em, "big"), e, n)
    return c.to_bytes(k, "big")


def decrypt(priv, ciphertext: bytes, label: bytes = b"") -> bytes:
    n, d = priv
    k = (n.bit_length() + 7) // 8
    if len(ciphertext) != k:
        raise ValueError("Ошибка расшифровки")
    c = int.from_bytes(ciphertext, "big")
    if c >= n:
        raise ValueError("Ошибка расшифровки")
    em = pow(c, d, n).to_bytes(k, "big")
    masked_seed, masked_db = em[1:1 + H_LEN], em[1 + H_LEN:]
    seed = xor(masked_seed, mgf1(masked_db, H_LEN))
    db = xor(masked_db, mgf1(seed, k - H_LEN - 1))
    l_hash, rest = db[:H_LEN], db[H_LEN:]
    # Одна и та же ошибка на все виды сбоев (защита от oracle-атак)
    idx = rest.find(b"\x01")
    ok = (em[0] == 0
          and hmac.compare_digest(l_hash, HASH(label).digest())
          and idx != -1
          and rest[:idx].strip(b"\x00") == b"")
    if not ok:
        raise ValueError("Ошибка расшифровки")
    return rest[idx + 1:]


if __name__ == "__main__":
    print("Генерация ключей RSA-2048 (может занять несколько секунд)...")
    pub, priv = generate_keypair(2048)
    msg = "Привет, RSA-OAEP!".encode("utf-8")
    ct = encrypt(pub, msg)
    print("Шифртекст:", ct.hex()[:64], "...")
    pt = decrypt(priv, ct)
    print("Расшифровано:", pt.decode("utf-8"))
    assert pt == msg

    # Шифрование рандомизировано: один текст -> разные шифртексты
    assert encrypt(pub, msg) != ct
    # Подделка шифртекста должна ломать расшифровку
    bad = bytearray(ct); bad[10] ^= 1
    try:
        decrypt(priv, bytes(bad))
    except ValueError as ex:
        print("Подделка обнаружена:", ex)
      
