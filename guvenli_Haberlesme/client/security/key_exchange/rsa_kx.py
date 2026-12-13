import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from client.security.key_exchange.base import KeyExchangeStrategy, KeyExchangeError


class RSAKeyExchange(KeyExchangeStrategy):
    
    #RSA-2048 (OAEP-SHA256) tabanlı anahtar aktarımı:
    #- Responder: 2048-bit RSA anahtar çifti üretir, Public Key gönderir.
    #- Initiator: 16 byte AES anahtarı üretir, Public Key ile şifreleyip gönderir.
   

    def __init__(self, is_initiator: bool):
        super().__init__(is_initiator)
        self._private_key = None

    def start(self) -> bytes | None:
        if self.is_initiator:
            # Initiator önce Responder'ın açık anahtarını bekler
            return None

        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_pem = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return public_pem

    def process_peer_message(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        if self.is_initiator:
            try:
                peer_pub_key = serialization.load_pem_public_key(peer_data)
                session_key = os.urandom(16)
                encrypted_key = peer_pub_key.encrypt(
                    session_key,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )
                self._shared_aes_key = session_key
                return encrypted_key, True
            except Exception as exc:
                raise KeyExchangeError(f"RSA şifreleme hatasi: {exc}") from exc
        else:
            if self._private_key is None:
                raise KeyExchangeError("RSA özel anahtari başlatilmamis.")
            try:
                session_key = self._private_key.decrypt(
                    peer_data,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )
                self._shared_aes_key = session_key
                return None, True
            except Exception as exc:
                raise KeyExchangeError(f"RSA çözme hatasi: {exc}") from exc