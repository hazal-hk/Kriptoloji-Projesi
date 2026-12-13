import os
import hashlib
import threading
import logging
from pathlib import Path
from typing import Callable, Optional
from client.protocol.messages import (
    MessageType,
    OperationCode,
    KeyExchangeAlgorithm,
    ProtocolCodec,
    ProtocolSession,
    ProtocolError,
)
from client.transport.tcp import TCPTransport, TransportError
from client.security.aes_lib import AES128Lib, AESCipherError
from client.security.key_exchange.base import KeyExchangeStrategy, KeyExchangeError
from client.security.key_exchange.rsa_kx import RSAKeyExchange
from client.security.key_exchange.ecdh_kx import ECDHKeyExchange
from client.security.key_exchange.dh_kx import DHKeyExchange
from client.security.key_exchange.kyber_kx import KyberKeyExchange

logger = logging.getLogger("service.messenger")
CHUNK_SIZE = 4096  # 4 KB


def create_kx_strategy(kx_alg: KeyExchangeAlgorithm, is_initiator: bool) -> KeyExchangeStrategy:
    #Seçilen algoritmaya uygun anahtar dağıtım stratejisini oluşturur.
    mapping = {
        KeyExchangeAlgorithm.RSA_2048: RSAKeyExchange,
        KeyExchangeAlgorithm.ECDH_P256: ECDHKeyExchange,
        KeyExchangeAlgorithm.DH_2048: DHKeyExchange,
        KeyExchangeAlgorithm.KYBER_768: KyberKeyExchange,
    }
    cls = mapping.get(kx_alg)
    if cls is None:
        raise KeyExchangeError(f"Desteklenmeyen anahtar değişim algoritması: {kx_alg}")
    return cls(is_initiator=is_initiator)


class MessengerService:
    
    #İstemci uygulama (Service) katmani.
    #Oda (room_id) destekli el sıkışma, dinamik anahtar dağıtımı ve AES-128-CBC şifreli veri iletimi yapar.
    

    def __init__(
        self,
        client_name: str,
        download_dir: str = "received_files",
        on_text_received: Optional[Callable[[str], None]] = None,
        on_file_received: Optional[Callable[[str, int], None]] = None,
        on_status_change: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ):
        self.client_name = client_name
        self.download_dir = Path(download_dir)
        self.download_dir.mkdir(parents=True, exist_ok=True)

        self.on_text_received = on_text_received or (lambda msg: print(f"\n[GELEN MESAJ]: {msg}"))
        self.on_file_received = on_file_received or (
            lambda path, size: print(f"\n[DOSYA KAYDEDİLDİ]: {path} ({size} byte)")
        )
        self.on_status_change = on_status_change or (lambda st: logger.info("DURUM: %s", st))
        self.on_error = on_error or (lambda err: logger.error("HATA: %s", err))

        self._transport: Optional[TCPTransport] = None
        self._session: Optional[ProtocolSession] = None
        self._recv_thread: Optional[threading.Thread] = None
        self._running = False

        self.mode = OperationCode.INSECURE
        self.kx_alg = KeyExchangeAlgorithm.NONE
        self.room_id = "genel"
        self.is_initiator = True
        self._kx_strategy: Optional[KeyExchangeStrategy] = None
        self._cipher: Optional[AES128Lib] = None
        self._key_ready = threading.Event()

        # Gelen dosya birleştirme tamponu
        self._incoming_file_name: Optional[str] = None
        self._incoming_file_size: int = 0
        self._incoming_chunks: list[bytes] = []

    @property
    def is_key_established(self) -> bool:
        return self.mode == OperationCode.INSECURE or self._key_ready.is_set()

    def set_aes_key(self, key: bytes) -> None:
        #Paylasilan 16 byte AES anahtarini aktif eder.
        self._cipher = AES128Lib(key)
        self._key_ready.set()

    def _pack_app_payload(self, plain_payload: bytes) -> bytes:
        #Güvenli modda payload'u AES-128-CBC ile sifreler, güvensiz modda düz birakir.
        if self.mode == OperationCode.SECURE:
            if not self._cipher:
                raise RuntimeError("Güvenli mod aktif ancak anahtar degisimi tamamlanmadi!")
            return self._cipher.encrypt(plain_payload)
        return plain_payload

    def _unpack_app_payload(self, raw_payload: bytes) -> bytes:
        #Güvenli modda gelen payload'u AES-128-CBC ile çözer, güvensiz modda düz döner.
        if self.mode == OperationCode.SECURE:
            if not self._cipher:
                raise RuntimeError("Güvenli mod aktif ancak AES anahtari hazir degil!")
            return self._cipher.decrypt(raw_payload)
        return raw_payload

    def connect(
        self,
        host: str,
        port: int,
        mode: OperationCode = OperationCode.INSECURE,
        kx_alg: KeyExchangeAlgorithm = KeyExchangeAlgorithm.NONE,
        room_id: str = "genel",
        is_initiator: bool = True,
    ) -> None:
        self.mode = mode
        self.kx_alg = kx_alg
        self.room_id = room_id.strip() or "genel"
        self.is_initiator = is_initiator
        self._cipher = None
        self._key_ready.clear()

        self._transport = TCPTransport.connect(host, port)
        self._session = ProtocolSession(self._transport)

        hello_payload = ProtocolCodec.encode_hello(mode, kx_alg, self.client_name, self.room_id)
        self._session.send_message(MessageType.HELLO, hello_payload)

        msg_type, ack_payload = self._session.receive_message()
        if msg_type == MessageType.ERROR:
            err = ProtocolCodec.decode_error(ack_payload)
            raise ProtocolError(f"Sunucu reddetti [{err.error_code.name}]: {err.message}")
        if msg_type != MessageType.ACK:
            raise ProtocolError(f"Beklenmeyen el sikisma yaniti: {msg_type}")



        if self.mode == OperationCode.SECURE:
            self._kx_strategy = create_kx_strategy(kx_alg, is_initiator=self.is_initiator)

        self._running = True
        self._recv_thread = threading.Thread(target=self._receive_loop, daemon=True)
        self._recv_thread.start()

        if self.mode == OperationCode.SECURE:
            self.on_status_change(
                f"Bağlanildi ({host}:{port}) | Oda: {self.room_id} | Mod: {mode.name} ({kx_alg.name})"
            )
            self.initiate_key_exchange()
        else:
            self._key_ready.set()
            self.on_status_change(f"Bağlanildi ({host}:{port}) | Oda: {self.room_id} | Mod: {mode.name}")

    def initiate_key_exchange(self) -> None:
        #Anahtar degisimi baslangic paketini (varsa) karsi tarafa gönderir.
        if self.mode != OperationCode.SECURE or not self._kx_strategy or not self._session:
            return
        initial_msg = self._kx_strategy.start()
        if initial_msg is not None:
            self._session.send_message(MessageType.KEY_EXCHANGE, initial_msg)
            self.on_status_change(
                f"[{self.kx_alg.name}] El sikisma paketi gönderildi ({len(initial_msg)} byte)."
            )

    def send_text(self, text: str) -> int:
        if not self._session or not self._running:
            raise RuntimeError("Sunucuya aktif bir bağlantı yok.")
        if not self.is_key_established:
            raise RuntimeError("Anahtar degisimi tamamlanmadan mesaj gönderilemez!")
        plain = ProtocolCodec.encode_text(text)
        payload = self._pack_app_payload(plain)
        sent = self._session.send_message(MessageType.TEXT, payload)
        logger.info("TEXT gönderildi | %d byte | sifreli=%s", sent, self.mode == OperationCode.SECURE)
        return sent

    def send_file(self, file_path: str) -> None:
        if not self._session or not self._running:
            raise RuntimeError("Sunucuya aktif bir bağlanti yok.")
        if not self.is_key_established:
            raise RuntimeError("Anahtar degisimi tamamlanmadan dosya gönderilemez!")

        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Dosya bulunamadi: {file_path}")

        file_size = path.stat().st_size
        sha256 = hashlib.sha256()

        # 1. FILE_START
        start_plain = ProtocolCodec.encode_file_start(file_size, path.name)
        self._session.send_message(MessageType.FILE_START, self._pack_app_payload(start_plain))

        # 2. 4 KB FILE_CHUNK paketleri
        seq_num = 0
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                sha256.update(chunk)
                chunk_plain = ProtocolCodec.encode_file_chunk(seq_num, chunk)
                self._session.send_message(MessageType.FILE_CHUNK, self._pack_app_payload(chunk_plain))
                seq_num += 1

        # 3. FILE_END (SHA-256 özeti)
        end_plain = ProtocolCodec.encode_file_end(sha256.digest())
        self._session.send_message(MessageType.FILE_END, self._pack_app_payload(end_plain))
        self.on_status_change(
            f"Dosya gönderildi: {path.name} ({seq_num} parca, {file_size} byte, sifreli={self.mode == OperationCode.SECURE})"
        )

    def _receive_loop(self) -> None:
        assert self._session is not None
        while self._running:
            try:
                msg_type, raw_payload = self._session.receive_message()

                if msg_type == MessageType.ERROR:
                    err = ProtocolCodec.decode_error(raw_payload)
                    self.on_error(f"[{err.error_code.name}] {err.message}")
                    continue

                if msg_type == MessageType.KEY_EXCHANGE:
                    if self._kx_strategy is None:
                        continue
                    reply_bytes, done = self._kx_strategy.process_peer_message(raw_payload)
                    if reply_bytes is not None:
                        self._session.send_message(MessageType.KEY_EXCHANGE, reply_bytes)
                    if done:
                        self.set_aes_key(self._kx_strategy.aes_key)
                        self.on_status_change(
                            f"[{self.kx_alg.name}] Ortak AES-128 oturum anahtari olusturuldu! ({self._kx_strategy.aes_key.hex()[:8]}...)"
                        )
                    continue

                # Güvenli moddaysa gelen paketi çöz
                payload = self._unpack_app_payload(raw_payload)

                if msg_type == MessageType.TEXT:
                    text = ProtocolCodec.decode_text(payload)
                    self.on_text_received(text)

                elif msg_type == MessageType.FILE_START:
                    meta = ProtocolCodec.decode_file_start(payload)
                    self._incoming_file_name = os.path.basename(meta.file_name)
                    self._incoming_file_size = meta.file_size
                    self._incoming_chunks = []
                    self.on_status_change(
                        f"Dosya aliniyor: {self._incoming_file_name} ({meta.file_size} byte)"
                    )

                elif msg_type == MessageType.FILE_CHUNK:
                    chunk = ProtocolCodec.decode_file_chunk(payload)
                    self._incoming_chunks.append(chunk.data)

                elif msg_type == MessageType.FILE_END:
                    expected_hash = ProtocolCodec.decode_file_end(payload)
                    full_data = b"".join(self._incoming_chunks)
                    actual_hash = hashlib.sha256(full_data).digest()

                    if actual_hash != expected_hash:
                        self.on_error("Dosya bozuk! SHA-256 özeti uyusmuyor.")
                    elif self._incoming_file_name:
                        out_path = self.download_dir / self._incoming_file_name
                        with open(out_path, "wb") as f:
                            f.write(full_data)
                        self.on_file_received(str(out_path), len(full_data))

                    self._incoming_file_name = None
                    self._incoming_chunks = []

            except (TransportError, ProtocolError, AESCipherError, KeyExchangeError) as exc:
                if self._running:
                    self._running = False
                    self.on_error(f"Iletisim/Kripto hatasi: {exc}")
                break

    def disconnect(self) -> None:
        self._running = False
        if self._transport:
            self._transport.close()
            self._transport = None
            self._session = None