import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from client.transport.tcp import TCPTransport, TransportError
from client.protocol.messages import (
    MessageType,
    OperationCode,
    KeyExchangeAlgorithm,
    ProtocolSession,
)
from client.services.messenger import MessengerService


class TestProtocolAndFileTransfer(unittest.TestCase):
    """
    Sunucu dosyasına ihtiyaç duymadan iki istemci (Client-A ve Client-B)
    arasında metin ve 4 KB parçalı PDF aktarımını test eder.
    """

    def test_send_text_and_chunked_pdf(self):
        # 1. Geçici yerel test soketi (arkadaşının sunucusunu simüle eder)
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(2)
        port = srv_sock.getsockname()[1]

        sessions: list[ProtocolSession] = []
        sessions_lock = threading.Lock()
        stop_event = threading.Event()

        def relay_worker(conn: socket.socket):
            transport = TCPTransport(conn)
            session = ProtocolSession(transport)
            try:
                # HELLO al ve ACK dön
                msg_type, _ = session.receive_message()
                self.assertEqual(msg_type, MessageType.HELLO)
                session.send_message(MessageType.ACK, b"READY")

                with sessions_lock:
                    sessions.append(session)

                # Gelen frame'i diğer istemciye olduğu gibi aktar
                while not stop_event.is_set():
                    m_type, payload = session.receive_message()
                    with sessions_lock:
                        peers = [s for s in sessions if s is not session]
                    for peer in peers:
                        peer.send_message(m_type, payload)
            except TransportError:
                pass
            finally:
                transport.close()

        def accept_loop():
            for _ in range(2):
                conn, _ = srv_sock.accept()
                threading.Thread(target=relay_worker, args=(conn,), daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()

        # 2. Alıcı ve gönderici istemcileri başlat
        received_texts = []
        received_files = []
        file_done_event = threading.Event()

        with tempfile.TemporaryDirectory() as tmp_dir:
            download_dir = Path(tmp_dir) / "downloads"

            client_b = MessengerService(
                client_name="Client-B",
                download_dir=str(download_dir),
                on_text_received=lambda txt: received_texts.append(txt),
                on_file_received=lambda p, sz: (received_files.append((p, sz)), file_done_event.set()),
            )
            client_a = MessengerService(
                client_name="Client-A",
                download_dir=str(download_dir),
            )

            client_b.connect(
                "127.0.0.1",
                port,
                mode=OperationCode.INSECURE,
                kx_alg=KeyExchangeAlgorithm.NONE,
            )
            client_a.connect(
                "127.0.0.1",
                port,
                mode=OperationCode.INSECURE,
                kx_alg=KeyExchangeAlgorithm.NONE,
            )

            # İki istemcinin de el sıkışmasının tamamlanması için kısa bekleme
            threading.Event().wait(0.15)

            # 3. Metin gönderimi testi
            client_a.send_text("Merhaba Client-B, bu Adim 3 test mesajdir!")

            # 4. 10.5 KB'lık (3 parçaya bölünecek) örnek PDF dosyası oluştur ve gönder
            sample_pdf = Path(tmp_dir) / "ornek_rapor.pdf"
            original_content = b"%PDF-1.4\n" + os.urandom(10500) + b"\n%%EOF"
            sample_pdf.write_bytes(original_content)

            client_a.send_file(str(sample_pdf))

            # Dosyanın karşı tarafta birleştirilmesini bekle
            self.assertTrue(file_done_event.wait(timeout=3.0), "PDF dosyasi zamaninda ulasmadi!")

            # Doğrulamalar
            self.assertEqual(received_texts, ["Merhaba Client-B, bu Adim 3 test mesajdir!"])
            self.assertEqual(len(received_files), 1)
            saved_path, saved_size = received_files[0]
            self.assertEqual(saved_size, len(original_content))
            self.assertEqual(Path(saved_path).read_bytes(), original_content)

            stop_event.set()
            client_a.disconnect()
            client_b.disconnect()
            srv_sock.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)