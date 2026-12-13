from kyber_py.ml_kem import ML_KEM_768
from client.security.key_exchange.base import (
    KeyExchangeStrategy,
    KeyExchangeError,
    derive_aes128_key,
)


class KyberKeyExchange(KeyExchangeStrategy):
    
    #Kuantum Sonrası Kriptografi (PQC): Kyber (NIST ML-KEM-768) Anahtar Kapsülleme (KEM).
    #- Responder: (ek, dk) üretir ve kapsülleme anahtarını (ek) gönderir.
    #- Initiator: ek ile kapsülleme yaparak (shared_secret, ciphertext) üretir ve ciphertext'i gönderir.
    #- Responder: dk ile ciphertext'i açarak aynı shared_secret değerini elde eder.
   

    def __init__(self, is_initiator: bool):
        super().__init__(is_initiator)
        self._decaps_key: bytes | None = None

    def start(self) -> bytes | None:
        if self.is_initiator:
            return None

        encaps_key, decaps_key = ML_KEM_768.keygen()
        self._decaps_key = decaps_key
        return encaps_key

    def process_peer_message(self, peer_data: bytes) -> tuple[bytes | None, bool]:
        if self.is_initiator:
            try:
                shared_secret, ciphertext = ML_KEM_768.encaps(peer_data)
                self._shared_aes_key = derive_aes128_key(shared_secret, info=b"KYBER-768-AES128")
                return ciphertext, True
            except Exception as exc:
                raise KeyExchangeError(f"Kyber kapsülleme (encaps) hatasi: {exc}") from exc
        else:
            if self._decaps_key is None:
                raise KeyExchangeError("Kyber çözme anahtari (dk) başlatilmamis.")
            try:
                shared_secret = ML_KEM_768.decaps(self._decaps_key, peer_data)
                self._shared_aes_key = derive_aes128_key(shared_secret, info=b"KYBER-768-AES128")
                return None, True
            except Exception as exc:
                raise KeyExchangeError(f"Kyber açma (decaps) hatasi: {exc}") from exc