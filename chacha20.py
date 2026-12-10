import struct

MASK = 0xFFFFFFFF


def _rotl(v: int, n: int) -> int:
    return ((v << n) & MASK) | (v >> (32 - n))


def _quarter_round(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """Генерирует один 64-байтный блок гаммы."""
    assert len(key) == 32 and len(nonce) == 12
    state = (
        [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]   # "expand 32-byte k"
        + list(struct.unpack("<8I", key))
        + [counter & MASK]
        + list(struct.unpack("<3I", nonce))
    )
    w = state[:]
    for _ in range(10):  # 10 двойных раундов = 20 раундов
        _quarter_round(w, 0, 4, 8, 12)
        _quarter_round(w, 1, 5, 9, 13)
        _quarter_round(w, 2, 6, 10, 14)
        _quarter_round(w, 3, 7, 11, 15)
        _quarter_round(w, 0, 5, 10, 15)
        _quarter_round(w, 1, 6, 11, 12)
        _quarter_round(w, 2, 7, 8, 13)
        _quarter_round(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + state[i]) & MASK for i in range(16)])


def chacha20_crypt(key: bytes, nonce: bytes, data: bytes, counter: int = 1) -> bytes:
    """Шифрование и расшифрование — одна и та же операция (XOR с гаммой)."""
    out = bytearray()
    for i in range(0, len(data), 64):
        block = chacha20_block(key, counter + i // 64, nonce)
        chunk = data[i:i + 64]
        out.extend(c ^ k for c, k in zip(chunk, block))
    return bytes(out)


if __name__ == "__main__":
    # Тестовый вектор из RFC 8439, п. 2.4.2
    key = bytes(range(32))
    nonce = bytes.fromhex("000000000000004a00000000")
    plaintext = (b"Ladies and Gentlemen of the class of '99: If I could offer "
                 b"you only one tip for the future, sunscreen would be it.")
    ct = chacha20_crypt(key, nonce, plaintext, counter=1)
    expected_start = "6e2e359a2568f98041ba0728dd0d6981"
    print("RFC 8439:", "OK" if ct.hex().startswith(expected_start) else "ОШИБКА")
    assert ct.hex().startswith(expected_start)
    assert chacha20_crypt(key, nonce, ct, counter=1) == plaintext

    # Пример со своим текстом
    import os
    key, nonce = os.urandom(32), os.urandom(12)   # nonce нельзя повторять с тем же ключом!
    msg = "Поточный шифр ChaCha20 работает!".encode("utf-8")
    enc = chacha20_crypt(key, nonce, msg)
    print("Шифртекст:", enc.hex())
    print("Расшифровано:", chacha20_crypt(key, nonce, enc).decode("utf-8"))
