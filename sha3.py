"""
SHA-3 (Keccak) с нуля: SHA3-224/256/384/512 и SHAKE128/256 (FIPS 202).
Только для обучения! Для реальных задач используйте hashlib.sha3_256 и др.
"""

MASK64 = (1 << 64) - 1


def _rol(v: int, n: int) -> int:
    """Циклический сдвиг 64-битного слова влево."""
    n %= 64
    return ((v << n) | (v >> (64 - n))) & MASK64 if n else v


# ---------- Константы, вычисляемые по определению из стандарта ----------
def _round_constants():
    """24 константы раундов iota, генерируются линейным регистром сдвига (LFSR)."""
    consts, R = [], 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            bit = R & 1
            R = ((R << 1) ^ 0x71) & 0xFF if R & 0x80 else (R << 1) & 0xFF
            if bit:
                rc ^= 1 << ((1 << j) - 1)
        consts.append(rc)
    return consts


def _rotation_offsets():
    """Таблица сдвигов для шага rho."""
    r = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        r[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return r


RC = _round_constants()
ROT = _rotation_offsets()


# ---------- Перестановка Keccak-f[1600] ----------
def keccak_f(A):
    """A — состояние 5x5 слов по 64 бита, A[x][y]. 24 раунда."""
    for rc in RC:
        # theta: смешивание столбцов
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ _rol(C[(x + 1) % 5], 1) for x in range(5)]
        A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]

        # rho + pi: сдвиги слов и перестановка позиций
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = _rol(A[x][y], ROT[x][y])

        # chi: единственный нелинейный шаг
        A = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & MASK64 & B[(x + 2) % 5][y])
              for y in range(5)] for x in range(5)]

        # iota: добавление константы раунда
        A[0][0] ^= rc
    return A


# ---------- Конструкция «губка» ----------
def _sponge(rate: int, suffix: int, message: bytes, out_len: int) -> bytes:
    """rate — размер блока в байтах, suffix — байт разделителя домена."""
    # Дополнение: suffix, нули, старший бит 1 в последнем байте
    data = bytearray(message)
    data.append(suffix)
    while len(data) % rate:
        data.append(0)
    data[-1] |= 0x80

    A = [[0] * 5 for _ in range(5)]

    # Впитывание (absorb)
    for off in range(0, len(data), rate):
        block = data[off:off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[8 * i:8 * i + 8], "little")
            A[i % 5][i // 5] ^= lane
        A = keccak_f(A)

    # Выжимание (squeeze)
    out = bytearray()
    while True:
        for i in range(rate // 8):
            out += A[i % 5][i // 5].to_bytes(8, "little")
        if len(out) >= out_len:
            return bytes(out[:out_len])
        A = keccak_f(A)


# ---------- Публичные функции ----------
def sha3_224(data: bytes) -> bytes: return _sponge(144, 0x06, data, 28)
def sha3_256(data: bytes) -> bytes: return _sponge(136, 0x06, data, 32)
def sha3_384(data: bytes) -> bytes: return _sponge(104, 0x06, data, 48)
def sha3_512(data: bytes) -> bytes: return _sponge(72, 0x06, data, 64)
def shake_128(data: bytes, out_len: int) -> bytes: return _sponge(168, 0x1F, data, out_len)
def shake_256(data: bytes, out_len: int) -> bytes: return _sponge(136, 0x1F, data, out_len)


if __name__ == "__main__":
    import hashlib

    # 1. Известное значение для пустой строки
    empty = sha3_256(b"").hex()
    print("SHA3-256(''):", empty)
    assert empty == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"

    # 2. Сверка с hashlib на разных длинах (включая границы блока)
    for n in [0, 1, 71, 72, 73, 135, 136, 137, 500, 1000]:
        msg = bytes(i % 256 for i in range(n))
        assert sha3_224(msg) == hashlib.sha3_224(msg).digest()
        assert sha3_256(msg) == hashlib.sha3_256(msg).digest()
        assert sha3_384(msg) == hashlib.sha3_384(msg).digest()
        assert sha3_512(msg) == hashlib.sha3_512(msg).digest()
        assert shake_128(msg, 200) == hashlib.shake_128(msg).digest(200)
        assert shake_256(msg, 200) == hashlib.shake_256(msg).digest(200)
    print("Сверка с hashlib: OK")

    # 3. Лавинный эффект: один изменённый бит меняет ~половину бит хеша
    a, b = sha3_256(b"hello").hex(), sha3_256(b"hellp").hex()
    diff = bin(int(a, 16) ^ int(b, 16)).count("1")
    print("hello ->", a)
    print("hellp ->", b)
    print(f"Отличается бит: {diff} из 256")

    # 4. Пример со своим текстом
    text = "Привет, SHA-3!".encode("utf-8")
    print("SHA3-512:", sha3_512(text).hex())
    print("SHAKE128 (16 байт):", shake_128(text, 16).hex())
