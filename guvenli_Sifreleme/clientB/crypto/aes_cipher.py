import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

class AESEncryptionError(Exception):
    """AES sifreleme/desifreleme sirasinda olusan ozel hata sinifi."""
    pass

class AESCipher:
    """
    Kutuphane destekli AES sifrelme/cozme sinifi. 
    Ag uzerinden iletilen cikti formati: 16 byte rastgele IV + sifrelenmis veri.
    """

    BLOCK_SIZE_BITS = 128 
    BLOCK_SIZE_BYTES = 16
    KEY_SIZE_BYTES = 16

    def __init__(self, key: bytes):
        if len(key) != self.KEY_SIZE_BYTES:
            raise ValueError(
                f"AES-128 anahtarı 16 byte olmalıdır (verilen: {len(key)} byte)."
            )
        self._key = key

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Acik veriyi ile 16 byte katina tamamlar,
        her mesaj icin kriptografik olarak guvenli rastgele IV uretir ve sifreler.
        """
        # CBC modunda ayn duz metnin farkli sifreli cikti uretmesi icin 16 byte rastgele IV üret
        iv = os.urandom(self.BLOCK_SIZE_BYTES)

        # Veriyi 16 byte'lik blok sinirlarina hizalamak için PKCS#7 ekle
        padder = padding.PKCS7(self.BLOCK_SIZE_BITS).padder()
        padded_data = padder.update(plaintext) + padder.finalize()

        # AES-128-CBC sifreleyeciyi olustur ve veriyi sifrele
        cipher = Cipher(algorithms.AES(self._key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        # alici tarafin sifreyi cozebilmesi icin IV'yi sifreli verinin başına ekleyerek döndür
        return iv + ciphertext

    def decrypt(self, iv_and_ciphertext: bytes) -> bytes:
        """
        Gelen paketin ilk 16 byte'ini IV olarak ayirir , kalan sifreli bloklari
        AES-128-CBC ile cozer ve sondaki PKCS#7 dolgu byte'larini temizler.
        """
        # Paket en az 16 byte IV + 16 byte (1 blok) sifreli veri icermelidir
        if len(iv_and_ciphertext) < self.BLOCK_SIZE_BYTES * 2:
            raise AESEncryptionError("Sifreli paket cok kisa (en az 32 byte olmalidir).")

        # İlk 16 byte'i IV, geri kalanını sifreli metin olarak ayir
        iv = iv_and_ciphertext[: self.BLOCK_SIZE_BYTES]
        ciphertext = iv_and_ciphertext[self.BLOCK_SIZE_BYTES :]

        # Sifreli metin uzunluğu AES blok boyutunun (16 byte) tam katı olmalıdır
        if len(ciphertext) % self.BLOCK_SIZE_BYTES != 0:
            raise AESEncryptionError("Sifreli blok uzunluğu 16 byte katı değil.")

        try:
            # Ayrılan IV ve oturum anahtarıyla AES-128-CBC çözücüyü başlat
            cipher = Cipher(algorithms.AES(self._key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

            # PKCS#7 dolgu byte'larini dogrulayarak kaldir ve orijinal veriyi dondür
            unpadder = padding.PKCS7(self.BLOCK_SIZE_BITS).unpadder()
            return unpadder.update(padded_plaintext) + unpadder.finalize()
        except ValueError as exc:
            raise AESEncryptionError(
                "Sifre cozme veya PKCS#7 dolgu hatasi (anahtar uyuşmazligi veya bozuk veri)."
            ) from exc



