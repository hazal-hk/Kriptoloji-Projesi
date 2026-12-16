# Güvenli Haberleşme Protokolü

Topoloji: `İstemci 1 ◄──► Sunucu ◄──► İstemci 2` (TCP). İstemciler birbirine doğrudan bağlanmaz.
Aynı `room_id`'ye bağlanan iki istemci eşleşir; bir odada en fazla 2 istemci olabilir.

## 1. Çerçeve (Frame)

Her mesaj tek bir çerçevedir (büyük-endian, `struct "!IB"`):

| Alan | Boyut | Açıklama |
|---|---|---|
| payload_len | 4 B | Payload uzunluğu (en fazla 10 MB) |
| msg_type | 1 B | Mesaj tipi |
| payload | N B | Mesaj verisi |

Başlık 5 byte'tır; ağa giden toplam boyut `5 + payload_len` olur.

## 2. Mesaj Tipleri

| Kod | Ad | Payload |
|---|---|---|
| 0x01 | HELLO | `mode(1) kx_alg(1) name_len(1) room_len(1) name room` |
| 0x02 | KEY_EXCHANGE | Algoritmaya özel (bkz. 4) |
| 0x03 | ACK | `READY` (güvensiz) veya `START_KX` (güvenli) |
| 0x04 | TEXT | UTF-8 metin |
| 0x05 | FILE_START | `file_size(8) name_len(2) file_name` |
| 0x06 | FILE_CHUNK | `seq(4) data` (en fazla 4096 B veri) |
| 0x07 | FILE_END | 32 B SHA-256 özeti |
| 0xFF | ERROR | `error_code(1) mesaj` |

`mode`: 0x00 güvensiz, 0x01 güvenli. `kx_alg`: 0x00 yok, 0x01 RSA-2048, 0x02 DH-2048, 0x03 ECDH P-256, 0x04 Kyber (ML-KEM-768).

Hata kodları: 0x01 INVALID_FRAME, 0x02 KEY_MISMATCH, 0x03 DECRYPT_FAILED, 0x04 PEER_OFFLINE, 0x05 FILE_CORRUPTED, 0x06 TRANSFER_CANCELLED, 0x07 ROOM_FULL.

## 3. Akış

### Güvensiz mod
```
İstemci                         Sunucu                        Diğer istemci
  │── HELLO(mode=0) ───────────►│
  │◄── ACK("READY") ────────────│
  │── TEXT / FILE_* ───────────►│── (aynen) TEXT / FILE_* ────►│
```
Sunucu içeriği ekrana yazar, dosyayı `server_files/` altına kaydeder ve SHA-256'yı doğrular. Wireshark'ta içerik açık okunur.

### Güvenli mod
```
İstemci                         Sunucu
  │── HELLO(mode=1, kx_alg) ───►│  oda doluysa ERROR(ROOM_FULL)
  │◄── ACK("START_KX") ─────────│
  │◄─► KEY_EXCHANGE (1-2 mesaj) ►│  sunucu yanıtlayıcı (responder), istemci başlatıcı (initiator)
  │   (iki taraf da 16 B AES anahtarı K türetir)
  │── AES(K1, TEXT/FILE_*) ────►│  sunucu K1 ile çözer, ekrana yazar / dosyayı kaydeder
                                │── AES(K2, TEXT/FILE_*) ────► diğer istemci (K2 = onun anahtarı)
```
- Her istemcinin sunucuyla kendi anahtarı vardır (K1 ≠ K2). Sunucu mesajı çözer ve alıcının anahtarıyla yeniden şifreler.
- Anahtar hazır olmadan gelen TEXT/FILE_* mesajına sunucu `KEY_MISMATCH` döner.
- Alıcının anahtarı hazır değilse veya alıcı yoksa gönderene `PEER_OFFLINE` döner.
- Çözme hatasında `DECRYPT_FAILED` döner.
- Şifreleme TEXT ve FILE_START/FILE_CHUNK/FILE_END payload'larının her birine ayrı ayrı uygulanır; çerçeve başlığı şifrelenmez.

## 4. Anahtar Dağıtım Yöntemleri

Veri her zaman AES-128 ile şifrelenir; aşağıdaki yöntemler yalnızca AES anahtarını taşır/türetir.
Ham ortak sır, HKDF-SHA256 ile 16 byte AES anahtarına dönüştürülür (`info` alanı algoritmaya göre: `DH-2048-AES128`, `ECDH-P256-AES128`, `KYBER-768-AES128`).

| Yöntem | Sunucu (yanıtlayıcı) | İstemci (başlatıcı) |
|---|---|---|
| RSA-2048 | RSA anahtar çifti üretir, açık anahtarı (PEM) gönderir | Rastgele AES anahtarı üretir, RSA-OAEP (SHA-256) ile şifreleyip gönderir; sunucu özel anahtarıyla açar |
| DH-2048 | RFC 3526 Grup 14 parametreleriyle açık değerini (PEM) gönderir | Kendi açık değerini (PEM) gönderir; iki taraf ortak sırrı hesaplar |
| ECDH P-256 | Açık anahtarını (PEM) gönderir | Kendi açık anahtarını (PEM) gönderir; iki taraf ortak sırrı hesaplar |
| Kyber (ML-KEM-768) | `(ek, dk)` üretir, `ek` gönderir | `ek` ile encaps yapar, ciphertext gönderir; sunucu `dk` ile decaps yapar |

## 5. Veri Şifreleme

AES-128-CBC + PKCS#7. Çıktı biçimi: `[16 B rastgele IV][şifreli veri]`.

## 6. Sunucu Ölçümleri

Güvenli modda her anahtar değişiminde sunucu şu değerleri `kx_olcumler.csv`'ye ekler:
anahtar üretme süresi (ms), anahtar değişim süresi (ms) ve KEY_EXCHANGE için ağa giden toplam byte (başlık dahil).
`python -m server.olcum_ozet` algoritma bazında ortalamayı yazdırır.