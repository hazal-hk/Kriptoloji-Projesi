from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh
from client.security.key_exchange.base import (
    KeyExchangeStrategy,
    KeyExchangeError,
    derive_aes128_key,
)

# RFC 3526 2048-bit MODP Group (Group 14) sabit p ve g değerleri
_RFC3526_2048_P = int(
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
_DH_PARAMETERS = dh.DHParameterNumbers(_RFC3526_2048_P, 2).parameters()


class DHKeyExchange(KeyExchangeStrategy):
    
    #Klasik Diffie-Hellman (2048-bit RFC 3526 Group 14) tabanlı anahtar anlaşması.
    

    def __init__(self, is_initiator: bool):
        super().__init__(is_initiator)
        self._private_key = _DH_PARAMETERS.generate_private_key()
        self._public_bytes = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def start(self) -> bytes | None:
        return self._public_bytes

    def process_peer_message(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        try:
            peer_pub_key = serialization.load_pem_public_key(peer_data)
            shared_secret = self._private_key.exchange(peer_pub_key)
            self._shared_aes_key = derive_aes128_key(shared_secret, info=b"DH-2048-AES128")
            return None, True
        except Exception as exc:
            raise KeyExchangeError(f"Diffie-Hellman anahtar anlasma hatasi: {exc}") from exc