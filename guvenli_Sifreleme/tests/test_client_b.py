import unittest
from unittest.mock import Mock, patch
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

from clientB.crypto.aes_manual import ManualAES128
from clientB.crypto.aes_cipher import AESCipher
from clientB.core.session_manager import ClientBSessionManager
from clientB.protocol.packet_handler import (
    PacketHandler,
    MessageType,
    OperationCode,
    KeyExchangeAlgorithm,
)
from clientB.core.metrics import BenchmarkMetrics


class TestClientBModules(unittest.TestCase):
    """Client B kriptografi, protokol ve benchmark modulleri icin birim testleri."""

    def test_manual_aes_matches_cryptography_library(self):
        # Ayni 16 byte anahtar ve ayni 16 byte IV ile manuel AES ve cryptography ciktisi birebir ayni olmalidir
        key = b"0123456789ABCDEF"
        iv = b"FEDCBA9876543210"
        plaintext = b"Karadeniz Teknik Universitesi Of Teknoloji Fakultesi - AES Test"

        # 1. Manuel AES-128-CBC sifreleme
        manual = ManualAES128(key)
        manual_cipher_with_iv = manual.encrypt_cbc(plaintext, iv)

        # 2. Standart kutuphane ile ayni IV kullanilarak sifreleme
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        lib_cipher_with_iv = iv + encryptor.update(padded) + encryptor.finalize()

        self.assertEqual(manual_cipher_with_iv, lib_cipher_with_iv)
        self.assertEqual(manual.decrypt_cbc(manual_cipher_with_iv), plaintext)

    def test_aes_cipher_roundtrip(self):
        # Rastgele IV ureten AESCipher sinifinin sifreleme ve cozme dongusunu dogrula
        key = b"ABCDEF0123456789"
        aes = AESCipher(key)
        data = b"PDF ikili veri blogu testi 123456"
        encrypted = aes.encrypt(data)
        self.assertNotEqual(encrypted, data)
        self.assertEqual(aes.decrypt(encrypted), data)

    def test_hello_packet_packing(self):
        # HELLO paketinin sunucu protokolune uygun bayt dizilimini dogrula
        packed = PacketHandler.pack_hello(
            OperationCode.SECURE, KeyExchangeAlgorithm.KYBER_768, "Client B", "oda1"
        )
        unpacked = PacketHandler.unpack_hello(packed)
        self.assertEqual(unpacked.mode, OperationCode.SECURE)
        self.assertEqual(unpacked.kx_algorithm, KeyExchangeAlgorithm.KYBER_768)
        self.assertEqual(unpacked.client_name, "Client B")
        self.assertEqual(unpacked.room_id, "oda1")

    def test_secure_connect_resets_counters_before_starting_listener(self):
        events = []
        fake_socket = Mock()
        fake_socket.recv_frame.return_value = (int(MessageType.ACK), b"START_KX")
        fake_socket.reset_byte_counters.side_effect = lambda: events.append("reset")

        class RecordingThread:
            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                events.append("listener")

        session = ClientBSessionManager("Test Client")
        with patch(
            "clientB.core.session_manager.SocketClient.connect",
            return_value=fake_socket,
        ), patch("clientB.core.session_manager.threading.Thread", RecordingThread):
            session.connect(
                "127.0.0.1",
                5000,
                OperationCode.SECURE,
                KeyExchangeAlgorithm.RSA_2048,
            )
            try:
                self.assertEqual(events, ["reset", "listener"])
                self.assertTrue(session.is_connected)
            finally:
                session.disconnect()

    def test_all_four_key_exchange_benchmarks(self):
        # 4 anahtar dagitim algoritmasinin (RSA, DH, ECDH, Kyber) hatasiz calistigini dogrula
        rows = BenchmarkMetrics.run_all_benchmarks(iterations=2)
        self.assertEqual(len(rows), 4)


if __name__ == "__main__":
    unittest.main()