import os
import time
import warnings
from cryptography.utils import CryptographyDeprecationWarning

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

from client.security.aes_lib import AES128Lib
from client.security.aes_manual import AES128Manual
from client.security.key_exchange.rsa_kx import RSAKeyExchange
from client.security.key_exchange.dh_kx import DHKeyExchange
from client.security.key_exchange.ecdh_kx import ECDHKeyExchange
from client.security.key_exchange.kyber_kx import KyberKeyExchange


def benchmark_aes(data_size_kb: int = 16, iterations: int = 10) -> None:
    key = os.urandom(16)
    sample_data = os.urandom(data_size_kb * 1024)

    lib_aes = AES128Lib(key)
    man_aes = AES128Manual(key)

    # Çapraz doğrulama: Kütüphaneli şifreler -> Kütüphanesiz çözer (ve tersi)
    assert man_aes.decrypt(lib_aes.encrypt(sample_data[:64])) == sample_data[:64]
    assert lib_aes.decrypt(man_aes.encrypt(sample_data[:64])) == sample_data[:64]

    t0 = time.perf_counter()
    for _ in range(iterations):
        enc = lib_aes.encrypt(sample_data)
        _ = lib_aes.decrypt(enc)
    lib_ms = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        enc = man_aes.encrypt(sample_data)
        _ = man_aes.decrypt(enc)
    man_ms = ((time.perf_counter() - t0) / iterations) * 1000

    print(f"\n=== AES-128-CBC PERFORMANS KIYASLAMASI ({data_size_kb} KB Veri, {iterations} Tekrar Ort.) ===")
    print(f"{'Yöntem':<35} | {'Ort. Süre (ms)':>15} | {'Hız Oranı':>15}")
    print("-" * 71)
    print(f"{'AES128Lib (cryptography C-Backend)':<35} | {lib_ms:>15.3f} | {'1.00x':>15}")
    print(f"{'AES128Manual (Kütüphanesiz Python)':<35} | {man_ms:>15.3f} | {f'{man_ms / lib_ms:.1f}x yavaş':>15}")


def benchmark_key_exchange(iterations: int = 10) -> None:
    algorithms = [
        ("RSA-2048 (OAEP-SHA256)", RSAKeyExchange),
        ("Diffie-Hellman (DH-2048)", DHKeyExchange),
        ("ECDH (NIST P-256)", ECDHKeyExchange),
        ("Kyber (Post-Quantum ML-KEM-768)", KyberKeyExchange),
    ]

    print(f"\n=== ANAHTAR DAĞITIM ALGORİTMALARI KIYASLAMASI ({iterations} Tekrar Ort.) ===")
    print(
        f"{'Algoritma':<32} | {'Anahtar Üretme (ms)':>19} | {'Anahtar Değişimi (ms)':>21} | {'Paket Boyutu (B)':>16}"
    )
    print("-" * 97)

    for label, cls in algorithms:
        total_keygen_ms = 0.0
        total_kx_ms = 0.0
        tx_bytes = 0

        for _ in range(iterations):
            # 1. Aşama: Anahtar Çifti Üretimi (KeyGen)
            t_kg_start = time.perf_counter()
            initiator = cls(is_initiator=True)
            responder = cls(is_initiator=False)
            m_resp = responder.start()
            m_init = initiator.start()
            total_keygen_ms += (time.perf_counter() - t_kg_start) * 1000

            # 2. Aşama: Anahtar Değişimi / Kapsülleme ve Ortak Sır Hesaplama
            t_kx_start = time.perf_counter()
            current_tx = 0

            if m_resp is not None and m_init is not None:
                # Çift yönlü açık anahtar değişimi (DH-2048 ve ECDH)
                current_tx = len(m_resp) + len(m_init)
                initiator.process_peer_message(m_resp)
                responder.process_peer_message(m_init)
            elif m_resp is not None:
                # Responder açık anahtar yollar, Initiator kapsüller/şifreler (RSA-2048 ve Kyber-768)
                current_tx = len(m_resp)
                reply, _ = initiator.process_peer_message(m_resp)
                if reply is not None:
                    current_tx += len(reply)
                    responder.process_peer_message(reply)
            elif m_init is not None:
                current_tx = len(m_init)
                reply, _ = responder.process_peer_message(m_init)
                if reply is not None:
                    current_tx += len(reply)
                    initiator.process_peer_message(reply)

            total_kx_ms += (time.perf_counter() - t_kx_start) * 1000
            tx_bytes = current_tx

            assert initiator.aes_key == responder.aes_key

        avg_keygen = total_keygen_ms / iterations
        avg_kx = total_kx_ms / iterations
        print(
            f"{label:<32} | {avg_keygen:>19.3f} | {avg_kx:>21.3f} | {tx_bytes:>16}"
        )


if __name__ == "__main__":
    benchmark_aes(data_size_kb=16, iterations=10)
    benchmark_key_exchange(iterations=10)