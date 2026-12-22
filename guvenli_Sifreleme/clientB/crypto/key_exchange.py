import os
from abc import ABC, abstractmethod
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, dh, ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kyber_py.ml_kem import ML_KEM_768

from clientB.protocol.packet_handler import KeyExchangeAlgorithm


class KeyExchangeError(Exception):
    """Anahtar değişimi veya kapsülleme sürecinde oluşan hatalar için özel sınıf."""
    pass


def derive_aes128_session_key(shared_secret: bytes, info: bytes) -> bytes:
    """
    Ham ortak sırdan (shared secret) HKDF-SHA256 anahtar türetme fonksiyonu kullanarak
    kriptografik olarak güçlü, tam 16 byte (128 bit) AES oturum anahtarı türetir.
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=16,      # AES-128 için 16 byte çıktı uzunluğu
        salt=None,
        info=info,      # Algoritmaya özgü bağlam etiketi (sunucu ile birebir aynı olmalı)
    )
    return hkdf.derive(shared_secret)


class BaseKeyExchange(ABC):
    """
    Tüm anahtar dağıtım yöntemleri (RSA-2048, DH-2048, ECDH, Kyber-768) için ortak temel sınıf.
    Client B sunucuya bağlandığı için varsayılan olarak başlatıcı (is_initiator=True) rolündedir.
    """

    def __init__(self, is_initiator: bool = True):
        self.is_initiator = is_initiator
        self._aes_key: bytes | None = None

    @property
    def aes_key(self) -> bytes:
        """El sıkışma tamamlandığında elde edilen 16 byte'lık AES-128 anahtarını döndürür."""
        if self._aes_key is None or len(self._aes_key) != 16:
            raise KeyExchangeError("16 byte AES oturum anahtarı henüz oluşturulmadı.")
        return self._aes_key

    @abstractmethod
    def initiate(self) -> bytes | None:
        """
        Anahtar değişimi başlangıcında sunucuya gönderilecek ilk veriyi üretir.
        Sunucunun ilk adımı atması gereken yöntemlerde (RSA, Kyber) None döndürür.
        """
        raise NotImplementedError

    @abstractmethod
    def handle_peer_payload(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        """
        Sunucudan gelen KEY_EXCHANGE paketini işler.
        Dönüş değeri: (sunucuya gönderilecek yanıt verisi veya None, işlem tamamlandı mı bool)
        """
        raise NotImplementedError


class RSAKeyExchangeClient(BaseKeyExchange):
    """
    1. Yöntem: RSA-2048 (OAEP-SHA256) Anahtar Aktarımı
    - Sunucu (Responder): 2048-bit RSA anahtar çifti üretir ve açık anahtarını (PEM) gönderir.
    - Client B (Initiator): Rastgele 16 byte AES anahtarı üretir, sunucunun açık anahtarıyla
      OAEP-SHA256 kullanarak şifreler ve sunucuya gönderir.
    """

    def __init__(self, is_initiator: bool = True):
        super().__init__(is_initiator)
        self._private_key = None

    def initiate(self) -> bytes | None:
        if self.is_initiator:
            # İstemci önce sunucunun RSA-2048 açık anahtarını göndermesini bekler
            return None

        # Test amaçlı Responder rolünde çalıştırılırsa 2048-bit RSA anahtar çifti üretir
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def handle_peer_payload(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        if self.is_initiator:
            try:
                # Sunucudan gelen PEM formatındaki RSA açık anahtarını yükle
                server_pub_key = serialization.load_pem_public_key(peer_data)
                # Oturum için kriptografik olarak rastgele 16 byte AES-128 anahtarı üret
                session_key = os.urandom(16)
                # AES anahtarını sunucunun açık anahtarı ve OAEP-SHA256 dolgusu ile şifrele
                encrypted_session_key = server_pub_key.encrypt(
                    session_key,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )
                self._aes_key = session_key
                return encrypted_session_key, True
            except Exception as exc:
                raise KeyExchangeError(f"RSA-2048 şifreleme hatası: {exc}") from exc
        else:
            if self._private_key is None:
                raise KeyExchangeError("RSA özel anahtarı oluşturulmamış.")
            try:
                session_key = self._private_key.decrypt(
                    peer_data,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )
                self._aes_key = session_key
                return None, True
            except Exception as exc:
                raise KeyExchangeError(f"RSA-2048 deşifreleme hatası: {exc}") from exc


# RFC 3526 2048-bit MODP Group (Group 14) standart asal modül (p) ve üreteç (g=2) parametreleri
_RFC3526_GROUP14_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
_DH_2048_PARAMS = dh.DHParameterNumbers(_RFC3526_GROUP14_P, 2).parameters()


class DHKeyExchangeClient(BaseKeyExchange):
    """
    2. Yöntem: Klasik Diffie-Hellman (2048-bit RFC 3526 Group 14) Anahtar Anlaşması
    - İki taraf kendi özel anahtarını üretir ve açık değerlerini (PEM) karşılıklı gönderir.
    - Ortak sır hesaplandıktan sonra HKDF-SHA256 ile 16 byte AES anahtarı türetilir.
    """

    def __init__(self, is_initiator: bool = True):
        super().__init__(is_initiator)
        # 2048-bit DH özel ve açık anahtar çiftini oluştur
        self._private_key = _DH_2048_PARAMS.generate_private_key()
        self._public_pem = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def initiate(self) -> bytes | None:
        # El sıkışma başlar başlamaz kendi açık DH değerimizi sunucuya göndeririz
        return self._public_pem

    def handle_peer_payload(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        try:
            # Sunucunun gönderdiği açık DH anahtarını yükle ve ortak sırrı hesapla
            server_pub_key = serialization.load_pem_public_key(peer_data)
            shared_secret = self._private_key.exchange(server_pub_key)
            # Sunucu ile birebir aynı info etiketiyle 16 byte AES anahtarı türet
            self._aes_key = derive_aes128_session_key(shared_secret, info=b"DH-2048-AES128")
            return None, True
        except Exception as exc:
            raise KeyExchangeError(f"DH-2048 anahtar anlaşma hatası: {exc}") from exc


class ECDHKeyExchangeClient(BaseKeyExchange):
    """
    3. Yöntem: Eliptik Eğri Diffie-Hellman (ECDH - NIST P-256 / SECP256R1)
    - DH ile aynı mantıkta çalışır ancak 256-bit eliptik eğri üzerinde çok daha küçük
      paket boyutu ve düşük işlem maliyetiyle ortak sır üretir.
    """

    def __init__(self, is_initiator: bool = True):
        super().__init__(is_initiator)
        # NIST P-256 eğrisi üzerinde geçici (ephemeral) anahtar çifti üret
        self._private_key = ec.generate_private_key(ec.SECP256R1())
        self._public_pem = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def initiate(self) -> bytes | None:
        # El sıkışma başlangıcında kendi açık ECDH noktamızı sunucuya göndeririz
        return self._public_pem

    def handle_peer_payload(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        try:
            # Sunucunun açık ECDH anahtarını kullanarak ortak sırrı hesapla
            server_pub_key = serialization.load_pem_public_key(peer_data)
            shared_secret = self._private_key.exchange(ec.ECDH(), server_pub_key)
            # Ortak sırdan 16 byte AES-128 anahtarını türet
            self._aes_key = derive_aes128_session_key(shared_secret, info=b"ECDH-P256-AES128")
            return None, True
        except Exception as exc:
            raise KeyExchangeError(f"ECDH-P256 anahtar anlaşma hatası: {exc}") from exc


class KyberKeyExchangeClient(BaseKeyExchange):
    # Kuantum Sonrasi Kriptografi - Kyber (NIST ML-KEM-768) Anahtar Kapsulleme (KEM)
    # - Sunucu (Responder): (ek, dk) uretir ve kapsulleme anahtarini (ek) gonderir.
    # - Client B (Initiator): Sunucunun acik anahtari (ek) ile rastgele sirri kapsuller
    #   (encapsulate) ve olusan sifreli kapsulu (ciphertext) sunucuya gonderir.
    # - Sunucu: Ozel anahtariyla (dk) kapsulu acarak (decapsulate) ayni sirri elde eder.

    def __init__(self, is_initiator: bool = True):
        super().__init__(is_initiator)
        self._decaps_key: bytes | None = None

    def initiate(self) -> bytes | None:
        if self.is_initiator:
            # Istemci once sunucunun kapsulleme acik anahtarini (ek) gondermesini bekler
            return None

        # Test amacli Responder rolunde calistirilirsa ML-KEM-768 anahtar cifti uretir
        encaps_key, decaps_key = ML_KEM_768.keygen()
        self._decaps_key = decaps_key
        return encaps_key

    def handle_peer_payload(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        if self.is_initiator:
            try:
                # Sunucunun gonderdigi encaps_key kullanarak ortak sir ve ciphertext uret
                shared_secret, ciphertext = ML_KEM_768.encaps(peer_data)
                # Ortak sirdan 16 byte AES-128 anahtarini turet
                self._aes_key = derive_aes128_session_key(shared_secret, info=b"KYBER-768-AES128")
                # Sunucunun decapsulate edebilmesi icin ciphertext'i geri gonder
                return ciphertext, True
            except Exception as exc:
                raise KeyExchangeError(f"Kyber-768 kapsulleme (encaps) hatasi: {exc}") from exc
        else:
            if self._decaps_key is None:
                raise KeyExchangeError("Kyber cozme anahtari (dk) baslatilmamis.")
            try:
                shared_secret = ML_KEM_768.decaps(self._decaps_key, peer_data)
                self._aes_key = derive_aes128_session_key(shared_secret, info=b"KYBER-768-AES128")
                return None, True
            except Exception as exc:
                raise KeyExchangeError(f"Kyber-768 acma (decaps) hatasi: {exc}") from exc


def create_key_exchange_client(
    algorithm: KeyExchangeAlgorithm, is_initiator: bool = True
) -> BaseKeyExchange:
    # Secilen algoritma koduna gore ilgili anahtar degisim stratejisi nesnesini uretir
    mapping = {
        KeyExchangeAlgorithm.RSA_2048: RSAKeyExchangeClient,
        KeyExchangeAlgorithm.DH_2048: DHKeyExchangeClient,
        KeyExchangeAlgorithm.ECDH_P256: ECDHKeyExchangeClient,
        KeyExchangeAlgorithm.KYBER_768: KyberKeyExchangeClient,
    }
    strategy_cls = mapping.get(algorithm)
    if strategy_cls is None:
        raise KeyExchangeError(f"Desteklenmeyen anahtar degisim algoritmasi: {algorithm}")
    return strategy_cls(is_initiator=is_initiator)