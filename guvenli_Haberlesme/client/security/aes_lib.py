import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding


class AESCipherError(Exception):
    """AES şifreleme veya çözme sırasında oluşan hatalar için fırlatılır."""
    pass


class AES128Lib:
    #cryptography kütüphanesi kullanarak AES-128-CBC + PKCS#7 şifreleme/çözme yapan sınıf. Çıktı formatı: [16 byte rastgele IV] + [AES-128-CBC şifreli veri]
    BLOCK_SIZE_BITS = 128
    BLOCK_SIZE_BYTES = 16
    KEY_SIZE_BYTES = 16

    def __init__(self, key: bytes):
        if len(key) != self.KEY_SIZE_BYTES:
            raise ValueError(
                f"AES-128 anahtari tam {self.KEY_SIZE_BYTES} byte olmalidir (verilen: {len(key)})."
            )
        self._key = key

    def encrypt(self, plaintext: bytes) -> bytes:
        """Düz veriyi PKCS7 ile doldurur, rastgele IV üretir ve IV + Ciphertext döner."""
        iv = os.urandom(self.BLOCK_SIZE_BYTES)

        padder = padding.PKCS7(self.BLOCK_SIZE_BITS).padder()
        padded_data = padder.update(plaintext) + padder.finalize()

        cipher = Cipher(algorithms.AES(self._key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        return iv + ciphertext

    def decrypt(self, iv_and_ciphertext: bytes) -> bytes:
         #Baştaki 16 byte IV'yi ayırır, veriyi çözer ve PKCS7 dolgusunu temizler.
        if len(iv_and_ciphertext) < self.BLOCK_SIZE_BYTES * 2:
            raise AESCipherError("Şifreli veri çok kisa (en az 16B IV + 16B blok olmali).")

        iv = iv_and_ciphertext[: self.BLOCK_SIZE_BYTES]
        ciphertext = iv_and_ciphertext[self.BLOCK_SIZE_BYTES :]

        if len(ciphertext) % self.BLOCK_SIZE_BYTES != 0:
            raise AESCipherError("Sifreli veri uzunlugu 16 byte'in kati degil.")

        try:
            cipher = Cipher(algorithms.AES(self._key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

            unpadder = padding.PKCS7(self.BLOCK_SIZE_BITS).unpadder()
            return unpadder.update(padded_plaintext) + unpadder.finalize()
        except ValueError as exc:
            raise AESCipherError(
                "AES çözme veya PKCS7 dolgu hatasi (yanlis anahtar veya bozuk veri)."
            ) from exc