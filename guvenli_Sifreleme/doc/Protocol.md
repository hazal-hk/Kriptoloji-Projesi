# Sunucu - Istemci Haberlesme Protokolu (Protocol Specification)

## 1. TCP Cerceve Yapisi (Framing)
Tum paketler Big-Endian (`!IB`) formatinda 5 byte sabit baslik ile gonderilir:
- **Payload Length (4 Byte - uint32):** Basliktan sonra gelen veri uzunlugu (Maksimum 10 MB).
- **Message Type (1 Byte - uint8):** Paket turu kodu.

| Kod | Sabit | Aciklama |
| :--- | :--- | :--- |
| `0x01` | `HELLO` | Istemci kayit, mod (`0x00` Guvensiz / `0x01` Guvenli) ve algoritma secimi |
| `0x02` | `KEY_EXCHANGE` | RSA-2048, DH-2048, ECDH-P256 veya Kyber-768 el sikisma verisi |
| `0x03` | `ACK` | Sunucu el sikisma onayi (`READY` veya `START_KX`) |
| `0x04` | `TEXT` | Metin mesaji (Guvenli modda AES-128-CBC sifreli) |
| `0x05` | `FILE_START` | Dosya boyutu (8B) + dosya adi uzunlugu (2B) + dosya adi |
| `0x06` | `FILE_CHUNK` | Sira numarasi (4B) + 4096 byte PDF veri blogu |
| `0x07` | `FILE_END` | Dosya butunlugu icin 32 byte SHA-256 ozeti |
| `0xFF` | `ERROR` | Hata kodu (1B) + UTF-8 hata aciklamasi |

## 2. Guvenli Mod Akisi
1. Istemci `HELLO` paketi gonderir (`mode=0x01`, `kx_alg=0x01..0x04`).
2. Sunucu `ACK (START_KX)` doner.
3. Secilen yonteme gore `KEY_EXCHANGE` paketleri takas edilir ve HKDF-SHA256 ile 16 byte AES-128 oturum anahtari uretilir.
4. Sonraki tum `TEXT` ve `FILE_*` paketleri `[16B Rastgele IV] + [AES-128-CBC + PKCS#7 Ciphertext]` formatinda iletilir.