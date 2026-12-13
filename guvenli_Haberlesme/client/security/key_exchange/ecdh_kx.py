from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from client.security.key_exchange.base import (
    KeyExchangeStrategy,
    KeyExchangeError,
    derive_aes128_key,
)


class ECDHKeyExchange(KeyExchangeStrategy):
    
    #ECDH (NIST P-256 / SECP256R1) tabanlı anahtar anlaşması.
    #Her iki taraf açık anahtarını gönderir ve ortak sırdan HKDF ile 16B AES anahtarı türetir.
    

    def __init__(self, is_initiator: bool):
        super().__init__(is_initiator)
        self._private_key = ec.generate_private_key(ec.SECP256R1())
        self._public_bytes = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def start(self) -> bytes | None:
        return self._public_bytes

    def process_peer_message(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        try:
            peer_pub_key = serialization.load_pem_public_key(peer_data)
            shared_secret = self._private_key.exchange(ec.ECDH(), peer_pub_key)
            self._shared_aes_key = derive_aes128_key(shared_secret, info=b"ECDH-P256-AES128")
            return None, True
        except Exception as exc:
            raise KeyExchangeError(f"ECDH anahtar anlaşma hatasi: {exc}") from exc