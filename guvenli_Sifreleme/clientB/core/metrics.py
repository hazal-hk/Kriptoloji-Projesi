import time
import statistics
from dataclasses import dataclass
from typing import List, Dict

from clientB.protocol.packet_handler import KeyExchangeAlgorithm
from clientB.crypto.key_exchange import create_key_exchange_client


@dataclass
class MeasurementResult:
    # Tek bir anahtar degisimi olcumunun sonucunu tutan veri yapisi
    algorithm_name: str
    keygen_ms: float
    exchange_ms: float
    wire_bytes: int


class BenchmarkMetrics:
    """
    Proje yonergesinin 4. bolumundeki tablo icin 4 anahtar dagitim yonteminin:
      1. Anahtar uretme suresini (ms),
      2. Anahtar degisimi (kapsulleme/ortak sir hesaplama) suresini (ms),
      3. Ag uzerinden giden toplam paket boyutunu (byte)
    10 olcum ortalamasiyla hesaplayan sinif.
    """

    @staticmethod
    def measure_single_run(algorithm: KeyExchangeAlgorithm) -> MeasurementResult:
        # 1. Asama: Baslatici (Client B) ve Yanitlayici (Sunucu) nesnelerinin olusturulma (keygen) suresi
        t0 = time.perf_counter()
        client_kx = create_key_exchange_client(algorithm, is_initiator=True)
        server_kx = create_key_exchange_client(algorithm, is_initiator=False)
        t1 = time.perf_counter()
        keygen_ms = (t1 - t0) * 1000.0

        # 2. Asama: El sikisma (handshake) mesajlarinin uretilmesi, islenmesi ve byte hesabi
        wire_bytes = 0
        t2 = time.perf_counter()

        # Sunucu tarafi baslangic paketi uretir (RSA ve Kyber icin acik anahtar, DH/ECDH icin acik nokta)
        server_init_msg = server_kx.initiate()
        if server_init_msg is not None:
            # 5 byte TCP cerceve basligi (!IB) + payload uzunlugu
            wire_bytes += 5 + len(server_init_msg)
            client_reply, client_done = client_kx.handle_peer_payload(server_init_msg)
            if client_reply is not None:
                wire_bytes += 5 + len(client_reply)
                server_kx.handle_peer_payload(client_reply)

        # DH ve ECDH gibi iki tarafli yontemlerde istemci de kendi acik anahtarini gonderir
        client_init_msg = client_kx.initiate()
        if client_init_msg is not None:
            wire_bytes += 5 + len(client_init_msg)
            server_kx.handle_peer_payload(client_init_msg)

        t3 = time.perf_counter()
        exchange_ms = (t3 - t2) * 1000.0

        # Her iki tarafin ayni 16 byte AES-128 anahtarina ulastigini dogrula
        assert client_kx.aes_key == server_kx.aes_key, f"{algorithm.name} anahtarlari uyusmadi!"

        return MeasurementResult(
            algorithm_name=algorithm.name,
            keygen_ms=keygen_ms,
            exchange_ms=exchange_ms,
            wire_bytes=wire_bytes,
        )

    @classmethod
    def run_all_benchmarks(cls, iterations: int = 10) -> List[Dict[str, object]]:
        """
        RSA-2048, DH-2048, ECDH-P256 ve KYBER-768 icin belirtilen tekrar sayisi kadar
        olcum yapar ve rapor tablosuna dogrudan yazilabilecek ortalama degerleri dondurur.
        """
        algorithms = [
            KeyExchangeAlgorithm.RSA_2048,
            KeyExchangeAlgorithm.DH_2048,
            KeyExchangeAlgorithm.ECDH_P256,
            KeyExchangeAlgorithm.KYBER_768,
        ]
        summary_rows = []

        for alg in algorithms:
            keygen_samples = []
            exchange_samples = []
            byte_samples = []

            for _ in range(iterations):
                res = cls.measure_single_run(alg)
                keygen_samples.append(res.keygen_ms)
                exchange_samples.append(res.exchange_ms)
                byte_samples.append(res.wire_bytes)

            summary_rows.append(
                {
                    "algorithm": alg.name,
                    "avg_keygen_ms": round(statistics.mean(keygen_samples), 3),
                    "avg_exchange_ms": round(statistics.mean(exchange_samples), 3),
                    "wire_bytes": int(statistics.mean(byte_samples)),
                }
            )

        return summary_rows