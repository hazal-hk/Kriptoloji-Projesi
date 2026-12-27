# Güvenli Haberleşme Projesi

## Grup Üyeleri ve Görev Dağılımı

| Ad Soyad | Öğrenci No | Rol | Sorumluluk |
|---|---|---|---|
| Hazal Karayiğit | `448887` | Master (sunucu) |
| Ali Berk Bacaksız | `445844` | İstemci | 
| Alpar Amirahmadov | `449460` | İstemci |

Ortak: Giriş, karşılaşılan sorunlar, sonuç, görev dağılımı tablosu ve commit özeti.

## Dil ve Platform

- Dil: Python 3
- Platform: Masaüstü, TCP socket
- Kütüphaneler: `cryptography`, `kyber-py`

## Mimari

```
İstemci 1 ◄──► Sunucu ◄──► İstemci 2
```

| Bilgisayar | Çalışan program |
|---|---|
| Bilgisayar 1 (Hazal) | `python -m server.server` |
| Bilgisayar 2 (Ali)| `python -m client.main` (İstemci 1) |
| Bilgisayar 3 (Alper)| `python -m client.main` (İstemci 2) |

Her iki komut da `guvenli_Haberlesme` klasöründen çalıştırılır. Kurulum: `pip install -r requirements.txt`.
Güvenli modda iki istemci de anahtar değişiminde **Başlatıcı (initiator)** rolünü seçmelidir; sunucu yanıtlayıcı olur.
Protokol ayrıntıları: [`guvenli_Haberlesme/doc/Protocol.md`](guvenli_Haberlesme/doc/Protocol.md).


## Durum

- [x] Güvensiz mod (metin + PDF, sunucu üzerinden yönlendirme)
- [x] Anahtar dağıtım yöntemleri (RSA, DH, ECC, Kyber)
- [x] Güvenli mod (AES, K1/K2 yeniden şifreleme)
- [x] Kütüphanesiz AES ve karşılaştırma
- [x] Süre ve paket boyutu ölçüm aracı (`kx_olcumler.csv`, `python -m server.olcum_ozet`); final ölçüm ayrı bilgisayarlarda alınacak
- [x] Wireshark yakalamaları (her mod için)
- [x] Rapor
