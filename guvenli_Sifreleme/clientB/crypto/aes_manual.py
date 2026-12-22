"""
Kütüphanesiz AES-128 Gerçekleştirimi (NIST FIPS 197 Standardi)
Bu modul; S-Box , ShiftRows, MixColumns, AddRoundKey ve Anahtar genisletme
(Key Expansion) adimlarini harici bir sifreleme kutuphanesi kullanmadan gerceklestirir.
"""

# Standart AES S-Box tablosu 
S_BOX = [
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
]

# Ters S-Box tablosu (desifreleme icin)
INV_S_BOX = [0] * 256
for _idx, _val in enumerate(S_BOX):
    INV_S_BOX[_val] = _idx

# Anahtar genisletme sirasinda kullanilan Round Sabitleri
RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


class ManualAES128:
    """
    Harici kutuphane kullanmadan AES-128 blok ve CBC sifreleme/cozme yapan sinif.
    Parametreler:
      - Blok boyutu: 128 bit (16 byte -> 4x4 durum matrisi)
      - Anahtar boyutu: 128 bit (16 byte)
      - Tur (Round) sayisi: 10
    """

    BLOCK_SIZE = 16
    KEY_SIZE = 16
    NUM_ROUNDS = 10

    def __init__(self, key: bytes):
        if len(key) != self.KEY_SIZE:
            raise ValueError(f"AES-128 anahtari 16 byte olmalidir (verilen: {len(key)} byte).")
        self._key = key
        # 16 byte'lik ana anahtardan 11 adet round anahtari (toplam 176 byte) turet
        self._round_keys = self._key_expansion(key)

    @staticmethod
    def _xtime(byte_val: int) -> int:
        """Galois Cismi GF(2^8) uerinde 2 ile carpma islemi (MixColumns icin temel islem)."""
        shifted = (byte_val << 1) & 0xFF
        # Eger en yuksek bit (8. bit) 1 ise indirgeme polinomu (0x1B) ile XOR yapılır
        return shifted ^ 0x1B if (byte_val & 0x80) else shifted

    def _gf_mul(self, a: int, b: int) -> int:
        """GF(2^8) sonlu cisminde iki baytin carpimini hesaplar."""
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            a = self._xtime(a)
            b >>= 1
        return result

    def _key_expansion(self, key: bytes) -> list[list[list[int]]]:
        """
        16 byte (4 word) baslangic anahtarini genisleterek 11 adet 4x4 round anahtari üretir.
        """
        # Baslangic anahtarini 4 byte'lik 4 kelimeye (word) böl
        words = [list(key[i : i + 4]) for i in range(0, 16, 4)]

        for i in range(4, 4 * (self.NUM_ROUNDS + 1)):
            temp = list(words[i - 1])
            if i % 4 == 0:
                # RotWord: Kelimedeki baytlari 1 birim sola dondur
                temp = temp[1:] + temp[:1]
                # SubWord: Her bayti S-Box tablosundan gecir
                temp = [S_BOX[b] for b in temp]
                # İlk bayti Rcon sabiti ile XOR'la
                temp[0] ^= RCON[i // 4]
            # Yeni kelime = 4 adim önceki kelime XOR temp
            new_word = [words[i - 4][j] ^ temp[j] for j in range(4)]
            words.append(new_word)

        # 44 kelimeyi 11 adet 4x4 sutun-oncelikli matrise donustur
        round_keys = []
        for r in range(self.NUM_ROUNDS + 1):
            rk_words = words[r * 4 : (r + 1) * 4]
            matrix = [[rk_words[col][row] for col in range(4)] for row in range(4)]
            round_keys.append(matrix)
        return round_keys

    @staticmethod
    def _bytes_to_state(block: bytes) -> list[list[int]]:
        """16 byte'lık düz diziyi 4x4 AES durum (state) matrisine dönüştürür (sütun bazlı)."""
        return [[block[col * 4 + row] for col in range(4)] for row in range(4)]

    @staticmethod
    def _state_to_bytes(state: list[list[int]]) -> bytes:
        """4x4 durum matrisini tekrar 16 byte'lık düz byte dizisine çevirir."""
        out = bytearray(16)
        for col in range(4):
            for row in range(4):
                out[col * 4 + row] = state[row][col]
        return bytes(out)

    @staticmethod
    def _add_round_key(state: list[list[int]], round_key: list[list[int]]) -> None:
        """Durum matrisinin her elemanını ilgili round anahtarı ile XOR işlemine sokar."""
        for row in range(4):
            for col in range(4):
                state[row][col] ^= round_key[row][col]

    @staticmethod
    def _sub_bytes(state: list[list[int]]) -> None:
        """Durum matrisindeki her baytı S-Box tablosundaki karşılığıyla değiştirir."""
        for row in range(4):
            for col in range(4):
                state[row][col] = S_BOX[state[row][col]]

    @staticmethod
    def _inv_sub_bytes(state: list[list[int]]) -> None:
        """Deşifreleme için durum matrisindeki her baytı Ters S-Box ile geri çevirir."""
        for row in range(4):
            for col in range(4):
                state[row][col] = INV_S_BOX[state[row][col]]

    @staticmethod
    def _shift_rows(state: list[list[int]]) -> None:
        """Satırları sırasıyla 0, 1, 2 ve 3 birim sola dairesel kaydırır (permütasyon)."""
        for row in range(1, 4):
            state[row] = state[row][row:] + state[row][:row]

    @staticmethod
    def _inv_shift_rows(state: list[list[int]]) -> None:
        """Deşifreleme için satırları sırasıyla 0, 1, 2 ve 3 birim sağa dairesel kaydırır."""
        for row in range(1, 4):
            state[row] = state[row][-row:] + state[row][:-row]

    def _mix_columns(self, state: list[list[int]]) -> None:
        """Her sütunu GF(2^8) üzerinde sabit polinom matrisiyle çarparak difüzyon sağlar."""
        for col in range(4):
            s0, s1, s2, s3 = state[0][col], state[1][col], state[2][col], state[3][col]
            state[0][col] = self._gf_mul(0x02, s0) ^ self._gf_mul(0x03, s1) ^ s2 ^ s3
            state[1][col] = s0 ^ self._gf_mul(0x02, s1) ^ self._gf_mul(0x03, s2) ^ s3
            state[2][col] = s0 ^ s1 ^ self._gf_mul(0x02, s2) ^ self._gf_mul(0x03, s3)
            state[3][col] = self._gf_mul(0x03, s0) ^ s1 ^ s2 ^ self._gf_mul(0x02, s3)

    def _inv_mix_columns(self, state: list[list[int]]) -> None:
        """Deşifreleme için her sütunu ters MixColumns matrisi (0x0E, 0x0B, 0x0D, 0x09) ile çarpar."""
        for col in range(4):
            s0, s1, s2, s3 = state[0][col], state[1][col], state[2][col], state[3][col]
            state[0][col] = (
                self._gf_mul(0x0E, s0) ^ self._gf_mul(0x0B, s1) ^ self._gf_mul(0x0D, s2) ^ self._gf_mul(0x09, s3)
            )
            state[1][col] = (
                self._gf_mul(0x09, s0) ^ self._gf_mul(0x0E, s1) ^ self._gf_mul(0x0B, s2) ^ self._gf_mul(0x0D, s3)
            )
            state[2][col] = (
                self._gf_mul(0x0D, s0) ^ self._gf_mul(0x09, s1) ^ self._gf_mul(0x0E, s2) ^ self._gf_mul(0x0B, s3)
            )
            state[3][col] = (
                self._gf_mul(0x0B, s0) ^ self._gf_mul(0x0D, s1) ^ self._gf_mul(0x09, s2) ^ self._gf_mul(0x0E, s3)
            )

    def encrypt_block(self, block: bytes) -> bytes:
        """Tam 16 byte'lık tek bir bloğu (ECB temel bloğu) 10 tur boyunca şifreler."""
        if len(block) != self.BLOCK_SIZE:
            raise ValueError("Blok boyutu tam 16 byte olmalıdır.")

        state = self._bytes_to_state(block)

        # Baslangıc turu: Sadece AddRoundKey (Round 0)
        self._add_round_key(state, self._round_keys[0])

        # Ana 9 tur: SubBytes -> ShiftRows -> MixColumns -> AddRoundKey
        for rnd in range(1, self.NUM_ROUNDS):
            self._sub_bytes(state)
            self._shift_rows(state)
            self._mix_columns(state)
            self._add_round_key(state, self._round_keys[rnd])

        # Son tur (Round 10): MixColumns adımı uygulanmaz
        self._sub_bytes(state)
        self._shift_rows(state)
        self._add_round_key(state, self._round_keys[self.NUM_ROUNDS])

        return self._state_to_bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        """Tam 16 byte'lık şifreli bir bloğu ters işlemlerle çözer."""
        if len(block) != self.BLOCK_SIZE:
            raise ValueError("Blok boyutu tam 16 byte olmalıdır.")

        state = self._bytes_to_state(block)

        # Son turun tersi
        self._add_round_key(state, self._round_keys[self.NUM_ROUNDS])
        self._inv_shift_rows(state)
        self._inv_sub_bytes(state)

        # 9'dan 1'e geriye doğru ana turlar
        for rnd in range(self.NUM_ROUNDS - 1, 0, -1):
            self._add_round_key(state, self._round_keys[rnd])
            self._inv_mix_columns(state)
            self._inv_shift_rows(state)
            self._inv_sub_bytes(state)

        # Başlangıç anahtarı ile son XOR
        self._add_round_key(state, self._round_keys[0])

        return self._state_to_bytes(state)

    @classmethod
    def pkcs7_pad(cls, data: bytes) -> bytes:
        """Veriyi 16 byte'ın katı olacak şekilde PKCS#7 standardına göre doldurur."""
        pad_len = cls.BLOCK_SIZE - (len(data) % cls.BLOCK_SIZE)
        return data + bytes([pad_len] * pad_len)

    @classmethod
    def pkcs7_unpad(cls, padded_data: bytes) -> bytes:
        """PKCS#7 dolgu baytlarını kontrol ederek kaldırır."""
        if not padded_data or len(padded_data) % cls.BLOCK_SIZE != 0:
            raise ValueError("Geçersiz PKCS#7 blok uzunluğu.")
        pad_len = padded_data[-1]
        if pad_len < 1 or pad_len > cls.BLOCK_SIZE or padded_data[-pad_len:] != bytes([pad_len] * pad_len):
            raise ValueError("Bozuk PKCS#7 dolgusu.")
        return padded_data[:-pad_len]

    def encrypt_cbc(self, plaintext: bytes, iv: bytes) -> bytes:
        """Verilen 16 byte IV ve PKCS#7 dolgusu kullanarak AES-128-CBC şifreleme yapar."""
        if len(iv) != self.BLOCK_SIZE:
            raise ValueError("IV tam 16 byte olmalıdır.")

        padded = self.pkcs7_pad(plaintext)
        ciphertext = bytearray()
        prev_block = iv

        # Her 16 byte'lık bloğu bir önceki şifreli blok (ilk blokta IV) ile XOR'layıp şifrele
        for i in range(0, len(padded), self.BLOCK_SIZE):
            block = padded[i : i + self.BLOCK_SIZE]
            xored = bytes(a ^ b for a, b in zip(block, prev_block))
            encrypted_block = self.encrypt_block(xored)
            ciphertext.extend(encrypted_block)
            prev_block = encrypted_block

        return iv + bytes(ciphertext)

    def decrypt_cbc(self, iv_and_ciphertext: bytes) -> bytes:
        """Baştaki 16 byte IV'yi ayırarak AES-128-CBC şifreli veriyi çözer."""
        if len(iv_and_ciphertext) < self.BLOCK_SIZE * 2:
            raise ValueError("Şifreli veri çok kısa.")

        iv = iv_and_ciphertext[: self.BLOCK_SIZE]
        ciphertext = iv_and_ciphertext[self.BLOCK_SIZE :]
        if len(ciphertext) % self.BLOCK_SIZE != 0:
            raise ValueError("Şifreli veri 16 byte katı olmalıdır.")

        padded_plain = bytearray()
        prev_block = iv

        for i in range(0, len(ciphertext), self.BLOCK_SIZE):
            enc_block = ciphertext[i : i + self.BLOCK_SIZE]
            decrypted_block = self.decrypt_block(enc_block)
            plain_block = bytes(a ^ b for a, b in zip(decrypted_block, prev_block))
            padded_plain.extend(plain_block)
            prev_block = enc_block

        return self.pkcs7_unpad(bytes(padded_plain))