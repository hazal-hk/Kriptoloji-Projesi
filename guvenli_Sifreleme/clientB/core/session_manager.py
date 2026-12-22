import os
import time
import hashlib
import threading
import logging
from pathlib import Path
from typing import Callable, Optional

from clientB.config import CLIENT_NAME, DEFAULT_ROOM_ID, CHUNK_SIZE, DOWNLOADS_DIR
from clientB.protocol.packet_handler import (
    MessageType,
    OperationCode,
    KeyExchangeAlgorithm,
    PacketHandler,
    PacketFormatError,
)
from clientB.transport.socket_client import SocketClient, SocketTransportError
from clientB.crypto.aes_cipher import AESCipher, AESEncryptionError
from clientB.crypto.key_exchange import (
    BaseKeyExchange,
    KeyExchangeError,
    create_key_exchange_client,
)

logger = logging.getLogger("clientB.session")


class ClientBSessionManager:
    """
    Client B'nin tum oturum yasam dongusunu yoneten cekirdek servis sinifi:
      - Sunucuya baglanma ve HELLO/ACK el sikismasi
      - Guvensiz ve Guvenli mod gecisleri
      - 4 farkli anahtar dagitim yontemiyle AES-128 oturum anahtari olusturma
      - Metin ve PDF dosyalarini parcalama, sifreleme, gonderme ve alma
    """

    def __init__(
        self,
        client_name: str = CLIENT_NAME,
        downloads_dir: str = DOWNLOADS_DIR,
        on_text_received: Optional[Callable[[str], None]] = None,
        on_file_received: Optional[Callable[[str, int], None]] = None,
        on_status_update: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ):
        self.client_name = client_name
        self.downloads_dir = Path(downloads_dir)
        self.downloads_dir.mkdir(parents=True, exist_ok=True)

        # Arayuz (GUI veya CLI) geri bildirim fonksiyonlari
        self.on_text_received = on_text_received or (lambda msg: print(f"[GELEN MESAJ]: {msg}"))
        self.on_file_received = on_file_received or (
            lambda path, size: print(f"[PDF KAYDEDILDI]: {path} ({size} byte)")
        )
        self.on_status_update = on_status_update or (lambda st: logger.info("DURUM: %s", st))
        self.on_error = on_error or (lambda err: logger.error("HATA: %s", err))

        self._socket: Optional[SocketClient] = None
        self._listener_thread: Optional[threading.Thread] = None
        self._connected = False

        # Oturum guvenlik durumu
        self.mode = OperationCode.INSECURE
        self.kx_alg = KeyExchangeAlgorithm.NONE
        self.room_id = DEFAULT_ROOM_ID
        self._kx_client: Optional[BaseKeyExchange] = None
        self._aes_cipher: Optional[AESCipher] = None
        self._session_ready_event = threading.Event()

        # Canli anahtar degisimi olcum degerleri
        self.last_kx_duration_ms: float = 0.0
        self.last_kx_wire_bytes: int = 0
        self._kx_start_time: float = 0.0

        # Gelen PDF parcalarini birlestirme tamponu
        self._incoming_file_name: Optional[str] = None
        self._incoming_file_size: int = 0
        self._incoming_chunks: list[bytes] = []

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def is_ready_to_send(self) -> bool:
        # Guvensiz modda baglanti aninda, guvenli modda ise AES anahtari olusunca True doner
        return self._connected and (
            self.mode == OperationCode.INSECURE or self._session_ready_event.is_set()
        )

    def _activate_aes_key(self, key: bytes) -> None:
        """Paylasilan 16 byte AES-128 anahtarini oturum sifrelemesi icin aktif eder."""
        self._aes_cipher = AESCipher(key)
        self._session_ready_event.set()

    def _encrypt_if_secure(self, raw_bytes: bytes) -> bytes:
        """Guvenli mod aktifse veriyi AES-128-CBC ile sifreler, degilse acik birakir."""
        if self.mode == OperationCode.SECURE:
            if self._aes_cipher is None:
                raise RuntimeError("Guvenli mod secili ancak AES oturum anahtari henuz hazir degil!")
            return self._aes_cipher.encrypt(raw_bytes)
        return raw_bytes

    def _decrypt_if_secure(self, incoming_bytes: bytes) -> bytes:
        """Guvenli mod aktifse gelen sifreli paketi cozer, degilse oldugu gibi dondurur."""
        if self.mode == OperationCode.SECURE:
            if self._aes_cipher is None:
                raise RuntimeError("Guvenli mod secili ancak AES oturum anahtari henuz hazir degil!")
            return self._aes_cipher.decrypt(incoming_bytes)
        return incoming_bytes

    def connect(
        self,
        host: str,
        port: int,
        mode: OperationCode = OperationCode.INSECURE,
        kx_alg: KeyExchangeAlgorithm = KeyExchangeAlgorithm.NONE,
        room_id: str = DEFAULT_ROOM_ID,
    ) -> None:
        """Sunucuya TCP baglantisi acar, HELLO paketini yollar ve el sikismayi baslatir."""
        if self._connected:
            self.disconnect()

        self.mode = mode
        self.kx_alg = kx_alg if mode == OperationCode.SECURE else KeyExchangeAlgorithm.NONE
        self.room_id = room_id.strip() or DEFAULT_ROOM_ID
        self._aes_cipher = None
        self._session_ready_event.clear()

        # 1. TCP baglantisini kur
        self._socket = SocketClient.connect(host, port)

        # 2. Sunucuya ilk kimlik ve mod bilgisini (HELLO) gonder
        hello_bytes = PacketHandler.pack_hello(
            self.mode, self.kx_alg, self.client_name, self.room_id
        )
        self._socket.send_frame(int(MessageType.HELLO), hello_bytes)

        # 3. Sunucudan ACK (READY veya START_KX) yanitini bekle
        raw_type, ack_payload = self._socket.recv_frame()
        if raw_type == int(MessageType.ERROR):
            err = PacketHandler.unpack_error(ack_payload)
            self._socket.close()
            raise PacketFormatError(f"Sunucu baglantiyi reddetti [{err.error_code.name}]: {err.message}")
        if raw_type != int(MessageType.ACK):
            self._socket.close()
            raise PacketFormatError(f"Beklenmeyen el sikisma yaniti alindi: 0x{raw_type:02X}")

        if self.mode == OperationCode.SECURE:
            self._socket.reset_byte_counters()
            self._kx_start_time = time.perf_counter()
            self._kx_client = create_key_exchange_client(self.kx_alg, is_initiator=True)

        # 4. Arka plan dinleme thread'ini baslat
        self._connected = True
        self._listener_thread = threading.Thread(target=self._receive_loop, daemon=True)
        self._listener_thread.start()

        # 5. Mod kontrolu: Guvenli mod ise anahtar degisimini baslat
        if self.mode == OperationCode.SECURE:
            self.on_status_update(
                f"Sunucuya baglanildi ({host}:{port}) | Mod: GUVENLI ({self.kx_alg.name})"
            )
            self._start_key_exchange()
        else:
            self._session_ready_event.set()
            self.on_status_update(
                f"Sunucuya baglanildi ({host}:{port}) | Mod: GUVENSIZ (Sifresiz)"
            )

    def _start_key_exchange(self) -> None:
        """Secilen algoritmanin baslangic paketini (DH ve ECDH icin acik anahtar) gonderir."""
        if not self._kx_client or not self._socket:
            return
        init_payload = self._kx_client.initiate()
        if init_payload is not None:
            self._socket.send_frame(int(MessageType.KEY_EXCHANGE), init_payload)
            self.on_status_update(
                f"[{self.kx_alg.name}] Acik anahtar sunucuya gonderildi ({len(init_payload)} byte)."
            )

    def send_text(self, message: str) -> int:
        """Klavyeden yazilan metni mod ayarina gore sifreleyerek sunucuya gonderir."""
        if not self.is_ready_to_send or not self._socket:
            raise RuntimeError("Mesaj gondermek icin baglanti ve anahtar degisimi tamamlanmis olmalidir.")

        plain_bytes = PacketHandler.pack_text(message)
        wire_payload = self._encrypt_if_secure(plain_bytes)
        sent_bytes = self._socket.send_frame(int(MessageType.TEXT), wire_payload)
        return sent_bytes

    def send_pdf_file(self, file_path: str) -> None:
        """Secilen PDF dosyasini 4 KB parcalara boler, moduna gore sifreler ve sunucuya yollar."""
        if not self.is_ready_to_send or not self._socket:
            raise RuntimeError("Dosya gondermek icin baglanti ve anahtar degisimi tamamlanmis olmalidir.")

        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Secilen dosya bulunamadi: {file_path}")

        file_size = path.stat().st_size
        sha256_hasher = hashlib.sha256()

        # 1. Adim: FILE_START (Dosya boyutu ve adi)
        start_plain = PacketHandler.pack_file_start(file_size, path.name)
        self._socket.send_frame(int(MessageType.FILE_START), self._encrypt_if_secure(start_plain))

        # 2. Adim: Dosyayi 4096 byte'lik bloklar halinde oku ve FILE_CHUNK olarak gonder
        seq_num = 0
        with open(path, "rb") as pdf_file:
            while True:
                chunk = pdf_file.read(CHUNK_SIZE)
                if not chunk:
                    break
                sha256_hasher.update(chunk)
                chunk_plain = PacketHandler.pack_file_chunk(seq_num, chunk)
                self._socket.send_frame(
                    int(MessageType.FILE_CHUNK), self._encrypt_if_secure(chunk_plain)
                )
                seq_num += 1

        # 3. Adim: FILE_END (Dosya butunluk kontrolu icin 32 byte SHA-256 ozeti)
        end_plain = PacketHandler.pack_file_end(sha256_hasher.digest())
        self._socket.send_frame(int(MessageType.FILE_END), self._encrypt_if_secure(end_plain))

        self.on_status_update(
            f"PDF gonderildi: {path.name} ({seq_num} parca, {file_size} byte, "
            f"sifreli={self.mode == OperationCode.SECURE})"
        )

    def _receive_loop(self) -> None:
        """Sunucudan gelen paketleri surekli dinleyen ve isleyen arka plan dongusu."""
        assert self._socket is not None
        while self._connected:
            try:
                raw_type, raw_payload = self._socket.recv_frame()

                if raw_type == int(MessageType.ERROR):
                    err = PacketHandler.unpack_error(raw_payload)
                    self.on_error(f"Sunucu Hatasi [{err.error_code.name}]: {err.message}")
                    continue

                # Anahtar degisimi (KEY_EXCHANGE) paketlerini isleme
                if raw_type == int(MessageType.KEY_EXCHANGE):
                    if self._kx_client is None:
                        continue
                    reply_bytes, is_done = self._kx_client.handle_peer_payload(raw_payload)
                    if reply_bytes is not None:
                        self._socket.send_frame(int(MessageType.KEY_EXCHANGE), reply_bytes)
                    if is_done:
                        self._activate_aes_key(self._kx_client.aes_key)
                        self.last_kx_duration_ms = (time.perf_counter() - self._kx_start_time) * 1000.0
                        self.last_kx_wire_bytes = self._socket.total_bytes
                        self.on_status_update(
                            f"[{self.kx_alg.name}] AES-128 anahtari hazir! "
                            f"(Sure: {self.last_kx_duration_ms:.2f} ms | Ag: {self.last_kx_wire_bytes} B)"
                        )
                    continue

                # Uygulama verisi paketlerini (TEXT / FILE_*) guvenli moddaysa coz
                payload = self._decrypt_if_secure(raw_payload)

                if raw_type == int(MessageType.TEXT):
                    text = PacketHandler.unpack_text(payload)
                    self.on_text_received(text)

                elif raw_type == int(MessageType.FILE_START):
                    meta = PacketHandler.unpack_file_start(payload)
                    self._incoming_file_name = os.path.basename(meta.file_name)
                    self._incoming_file_size = meta.file_size
                    self._incoming_chunks = []
                    self.on_status_update(
                        f"PDF aliniyor: {self._incoming_file_name} ({meta.file_size} byte)"
                    )

                elif raw_type == int(MessageType.FILE_CHUNK):
                    chunk = PacketHandler.unpack_file_chunk(payload)
                    self._incoming_chunks.append(chunk.data)

                elif raw_type == int(MessageType.FILE_END):
                    expected_sha256 = PacketHandler.unpack_file_end(payload)
                    full_bytes = b"".join(self._incoming_chunks)
                    actual_sha256 = hashlib.sha256(full_bytes).digest()

                    if actual_sha256 != expected_sha256:
                        self.on_error("Alinan PDF dosyasi bozuk! SHA-256 ozeti uyusmuyor.")
                    elif self._incoming_file_name:
                        save_path = self.downloads_dir / self._incoming_file_name
                        with open(save_path, "wb") as out_file:
                            out_file.write(full_bytes)
                        self.on_file_received(str(save_path), len(full_bytes))

                    self._incoming_file_name = None
                    self._incoming_chunks = []

            except (SocketTransportError, PacketFormatError, AESEncryptionError, KeyExchangeError) as exc:
                if self._connected:
                    self._connected = False
                    self.on_error(f"Baglanti veya sifre cozme hatasi: {exc}")
                break

    def disconnect(self) -> None:
        """Sunucu baglantisini kapatir ve oturumu temizler."""
        self._connected = False
        if self._socket:
            self._socket.close()
            self._socket = None