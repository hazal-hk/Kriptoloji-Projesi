import os


class ManualAESCipherError(Exception):
    #Saf Python AES şifreleme/çözme hataları için fırlatılır.
    pass


# NIST FIPS-197 Standart AES S-Box ve Ters S-Box tabloları
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_INV_SBOX = tuple(_SBOX.index(i) for i in range(256))

_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    #GF(2^8) cisminde 2 ile çarpma (x^8 + x^4 + x^3 + x + 1 indirgemeli).
    return (((a << 1) ^ 0x1B) & 0xFF) if (a & 0x80) else ((a << 1) & 0xFF)


def _gf_mul(a: int, b: int) -> int:
    #GF(2^8) üzerinde iki byte çarpımı.
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


class AES128Manual:
    
    #Harici kütüphane kullanmadan (Pure Python) yazılmış AES-128-CBC + PKCS#7 sınıfı.
    #Çıktı formatı: [16 byte rastgele IV] + [AES-128-CBC şifreli veri]
   

    BLOCK_SIZE = 16
    KEY_SIZE = 16
    ROUNDS = 10

    def __init__(self, key: bytes):
        if len(key) != self.KEY_SIZE:
            raise ValueError(f"AES-128 anahtari tam {self.KEY_SIZE} byte olmalidir (verilen: {len(key)}).")
        self._round_keys = self._key_expansion(key)

    @classmethod
    def _key_expansion(cls, key: bytes) -> list[list[int]]:
        """16 byte anahtardan 11 adet (4x4 = 16 byte) tur anahtarı üretir."""
        words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
        for i in range(4, 4 * (cls.ROUNDS + 1)):
            temp = list(words[i - 1])
            if i % 4 == 0:
                temp = [_SBOX[b] for b in (temp[1:] + temp[:1])]
                temp[0] ^= _RCON[i // 4]
            words.append([words[i - 4][j] ^ temp[j] for j in range(4)])

        round_keys = []
        for r in range(cls.ROUNDS + 1):
            rk = []
            for w in words[r * 4 : (r + 1) * 4]:
                rk.extend(w)
            round_keys.append(rk)
        return round_keys

    @staticmethod
    def _add_round_key(state: list[int], round_key: list[int]) -> None:
        for i in range(16):
            state[i] ^= round_key[i]

    @staticmethod
    def _sub_bytes(state: list[int]) -> None:
        for i in range(16):
            state[i] = _SBOX[state[i]]

    @staticmethod
    def _inv_sub_bytes(state: list[int]) -> None:
        for i in range(16):
            state[i] = _INV_SBOX[state[i]]

    @staticmethod
    def _shift_rows(state: list[int]) -> None:
        # Sütun öncelikli (column-major) 4x4 matriste satır kaydırma
        state[1], state[5], state[9], state[13] = state[5], state[9], state[13], state[1]
        state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
        state[3], state[7], state[11], state[15] = state[15], state[3], state[7], state[11]

    @staticmethod
    def _inv_shift_rows(state: list[int]) -> None:
        state[1], state[5], state[9], state[13] = state[13], state[1], state[5], state[9]
        state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
        state[3], state[7], state[11], state[15] = state[7], state[11], state[15], state[3]

    @staticmethod
    def _mix_columns(state: list[int]) -> None:
        for c in range(0, 16, 4):
            s0, s1, s2, s3 = state[c], state[c + 1], state[c + 2], state[c + 3]
            state[c] = _xtime(s0) ^ (_xtime(s1) ^ s1) ^ s2 ^ s3
            state[c + 1] = s0 ^ _xtime(s1) ^ (_xtime(s2) ^ s2) ^ s3
            state[c + 2] = s0 ^ s1 ^ _xtime(s2) ^ (_xtime(s3) ^ s3)
            state[c + 3] = (_xtime(s0) ^ s0) ^ s1 ^ s2 ^ _xtime(s3)

    @staticmethod
    def _inv_mix_columns(state: list[int]) -> None:
        for c in range(0, 16, 4):
            s0, s1, s2, s3 = state[c], state[c + 1], state[c + 2], state[c + 3]
            state[c] = _gf_mul(s0, 0x0E) ^ _gf_mul(s1, 0x0B) ^ _gf_mul(s2, 0x0D) ^ _gf_mul(s3, 0x09)
            state[c + 1] = _gf_mul(s0, 0x09) ^ _gf_mul(s1, 0x0E) ^ _gf_mul(s2, 0x0B) ^ _gf_mul(s3, 0x0D)
            state[c + 2] = _gf_mul(s0, 0x0D) ^ _gf_mul(s1, 0x09) ^ _gf_mul(s2, 0x0E) ^ _gf_mul(s3, 0x0B)
            state[c + 3] = _gf_mul(s0, 0x0B) ^ _gf_mul(s1, 0x0D) ^ _gf_mul(s2, 0x09) ^ _gf_mul(s3, 0x0E)

    def _encrypt_block(self, block: bytes) -> bytes:
        state = list(block)
        self._add_round_key(state, self._round_keys[0])

        for r in range(1, self.ROUNDS):
            self._sub_bytes(state)
            self._shift_rows(state)
            self._mix_columns(state)
            self._add_round_key(state, self._round_keys[r])

        self._sub_bytes(state)
        self._shift_rows(state)
        self._add_round_key(state, self._round_keys[self.ROUNDS])
        return bytes(state)

    def _decrypt_block(self, block: bytes) -> bytes:
        state = list(block)
        self._add_round_key(state, self._round_keys[self.ROUNDS])

        for r in range(self.ROUNDS - 1, 0, -1):
            self._inv_shift_rows(state)
            self._inv_sub_bytes(state)
            self._add_round_key(state, self._round_keys[r])
            self._inv_mix_columns(state)

        self._inv_shift_rows(state)
        self._inv_sub_bytes(state)
        self._add_round_key(state, self._round_keys[0])
        return bytes(state)

    @classmethod
    def _pkcs7_pad(cls, data: bytes) -> bytes:
        pad_len = cls.BLOCK_SIZE - (len(data) % cls.BLOCK_SIZE)
        return data + bytes([pad_len] * pad_len)

    @classmethod
    def _pkcs7_unpad(cls, padded: bytes) -> bytes:
        if not padded or len(padded) % cls.BLOCK_SIZE != 0:
            raise ManualAESCipherError("Geçersiz PKCS#7 blok uzunlugu.")
        pad_len = padded[-1]
        if pad_len < 1 or pad_len > cls.BLOCK_SIZE or padded[-pad_len:] != bytes([pad_len] * pad_len):
            raise ManualAESCipherError("PKCS#7 dolgu dogrulamasi basarisiz (yanlis anahtar veya bozuk veri).")
        return padded[:-pad_len]

    def encrypt(self, plaintext: bytes) -> bytes:
        iv = os.urandom(self.BLOCK_SIZE)
        padded = self._pkcs7_pad(plaintext)
        out = bytearray(iv)
        prev_block = iv

        for i in range(0, len(padded), self.BLOCK_SIZE):
            block = padded[i : i + self.BLOCK_SIZE]
            xored = bytes(a ^ b for a, b in zip(block, prev_block))
            enc_block = self._encrypt_block(xored)
            out.extend(enc_block)
            prev_block = enc_block

        return bytes(out)

    def decrypt(self, iv_and_ciphertext: bytes) -> bytes:
        if len(iv_and_ciphertext) < self.BLOCK_SIZE * 2:
            raise ManualAESCipherError("Sifreli veri cok kisa.")
        iv = iv_and_ciphertext[: self.BLOCK_SIZE]
        ciphertext = iv_and_ciphertext[self.BLOCK_SIZE :]
        if len(ciphertext) % self.BLOCK_SIZE != 0:
            raise ManualAESCipherError("Şifreli veri 16 byte'in kati degil.")

        padded_out = bytearray()
        prev_block = iv
        for i in range(0, len(ciphertext), self.BLOCK_SIZE):
            enc_block = ciphertext[i : i + self.BLOCK_SIZE]
            dec_block = self._decrypt_block(enc_block)
            padded_out.extend(bytes(a ^ b for a, b in zip(dec_block, prev_block)))
            prev_block = enc_block

        return self._pkcs7_unpad(bytes(padded_out))