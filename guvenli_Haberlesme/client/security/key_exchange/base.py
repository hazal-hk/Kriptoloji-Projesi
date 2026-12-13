from abc import ABC, abstractmethod
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from client.protocol.messages import KeyExchangeAlgorithm


class KeyExchangeError(Exception):
    #Anahtar değişimi veya kapsülleme sırasında oluşan hatalar için fırlatılır.
    pass


def derive_aes128_key(shared_secret: bytes, info: bytes = b"KTU-AES128-SESSION") -> bytes:
    #Ham ortak sırdan HKDF-SHA256 kullanarak tam 16 byte (128-bit) AES anahtarı türetir.
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=info,
    )
    return hkdf.derive(shared_secret)


class KeyExchangeStrategy(ABC):
    
    # Tüm anahtar dağıtım stratejileri (RSA, ECDH, DH, Kyber) için ortak arayüz. Initiator (Başlatıcı) ve Responder (Yanıtlayıcı) adımlarını yönetir.
    

    def __init__(self, is_initiator: bool):
        self.is_initiator = is_initiator
        self._shared_aes_key: bytes | None = None

    @property
    def aes_key(self) -> bytes:
        if self._shared_aes_key is None or len(self._shared_aes_key) != 16:
            raise KeyExchangeError("16 byte AES oturum anahtari henüz olusturulmadi.")
        return self._shared_aes_key

    @abstractmethod
    def start(self) -> bytes | None:
        
       # El sıkışma başlangıcında karşı tarafa gönderilecek ilk mesajı üretir.
       # Gönderilecek ilk veri yoksa None döner.
       
        raise NotImplementedError

    @abstractmethod
    def process_peer_message(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        
        # Karşı taraftan gelen KEY_EXCHANGE yükünü işler.
        #Dönüş: (varsa karşıya gönderilecek yanıt byte'ı, anahtar değişimi tamamlandı mı bool)
        
        raise NotImplementedError