
import hashlib
import logging
import os
import socket
import threading
from pathlib import Path
from typing import Dict, Optional

from client.services.messenger import create_kx_strategy
from client.security.key_exchange.base import KeyExchangeError
from client.transport.tcp import TCPTransport, TransportError
from client.protocol.messages import (
    MessageType,
    OperationCode,
    ErrorCode,
    ProtocolCodec,
    ProtocolSession,
    ProtocolError,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [SUNUCU] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("server")


class SimpleServer:
    def __init__(self, host: str = "0.0.0.0", port: int = 5000, save_dir: str = "server_files"):
        self.host = host
        self.port = port
        self.save_dir = Path(save_dir)
        self.save_dir.mkdir(parents=True, exist_ok=True)
        self._sessions: Dict[int, ProtocolSession] = {}  # istemci_id -> oturum
        self._names: Dict[int, str] = {}
        self._keys: Dict[int, Optional[bytes]] = {}  # istemci_id -> AES anahtari
        self._rooms: Dict[int, str] = {}  # istemci_id -> oda adi
        self._lock = threading.Lock()
        self._next_id = 1

    def start(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(5)
        logger.info("Sunucu baslatildi (%s:%d)", self.host, self.port)
        try:
            while True:
                conn, addr = srv.accept()
                threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()
        except KeyboardInterrupt:
            logger.info("Sunucu kapatiliyor...")
        finally:
            srv.close()

    def _peer(self, my_id: int) -> Optional[ProtocolSession]:
        with self._lock:
            for cid, s in self._sessions.items():
                if cid != my_id and self._rooms.get(cid) == self._rooms.get(my_id):
                    return s
        return None

    def _send_error(self, session: ProtocolSession, code: ErrorCode, text: str) -> None:
        session.send_message(MessageType.ERROR, ProtocolCodec.encode_error(code, text))

    def _handle(self, conn: socket.socket, addr: tuple) -> None:
        transport = TCPTransport(conn)
        session = ProtocolSession(transport)
        cid: Optional[int] = None
        name = str(addr)

        try:
            # 1. İlk mesaj HELLO olmali
            msg_type, payload = session.receive_message()
            if msg_type != MessageType.HELLO:
                self._send_error(session, ErrorCode.INVALID_FRAME, "Ilk mesaj HELLO olmali.")
                return
            hello = ProtocolCodec.decode_hello(payload)
            name = hello.client_name

            secure = hello.mode == OperationCode.SECURE

            # 3. Kayit (en fazla 2 istemci)
            with self._lock:
                if list(self._rooms.values()).count(hello.room_id) >= 2:
                    self._send_error(session, ErrorCode.ROOM_FULL, f"'{hello.room_id}' odasi dolu (maksimum 2 istemci).")
                    return
                cid = self._next_id
                self._next_id += 1
                self._sessions[cid] = session
                self._names[cid] = name
                self._keys[cid] = None
                self._rooms[cid] = hello.room_id

            logger.info("Istemci baglandi [ID=%d | Ad=%s | Adres=%s:%d]", cid, name, addr[0], addr[1])
            session.send_message(MessageType.ACK, b"START_KX" if secure else b"READY")
            kx = None
            if secure:
                kx = create_kx_strategy(hello.kx_algorithm, is_initiator=False)
                first = kx.start()
                if first is not None:
                    session.send_message(MessageType.KEY_EXCHANGE, first)
            # 4. Dosya aktarimi durumu (bu istemciden gelen)
            file_name: Optional[str] = None
            chunks: list = []
            skip_file = False  # karsi taraf yokken gelen dosyayi atla

            while True:
                msg_type, payload = session.receive_message()
                peer = self._peer(cid)
                if secure and self._keys[cid] is None and msg_type != MessageType.KEY_EXCHANGE:
                    self._send_error(session, ErrorCode.KEY_MISMATCH, "Once anahtar degisimi yapilmali.")
                    continue
                    if kx and msg_type == MessageType.KEY_EXCHANGE:
                        reply, done = kx.process_peer_message(payload)
                        if reply is not None:
                            session.send_message(MessageType.KEY_EXCHANGE, reply)
                        if done:
                            self._keys[cid] = kx.aes_key
                            logger.info("[%s] %s anahtar degisimi tamamlandi.", name, hello.kx_algorithm.name)
                        continue

                if msg_type == MessageType.TEXT:
                    text = ProtocolCodec.decode_text(payload)
                    logger.info("[%s -> SUNUCU] TEXT (%d B): %s", name, len(payload), text)
                    if peer:
                        peer.send_message(MessageType.TEXT, payload)
                        logger.info("[SUNUCU -> diger istemci] TEXT iletildi.")
                    else:
                        self._send_error(session, ErrorCode.PEER_OFFLINE, "Diger istemci bagli degil.")

                elif msg_type == MessageType.FILE_START:
                    meta = ProtocolCodec.decode_file_start(payload)
                    file_name = os.path.basename(meta.file_name)
                    chunks = []
                    skip_file = peer is None
                    logger.info("[%s -> SUNUCU] FILE_START: %s (%d B)", name, file_name, meta.file_size)
                    if skip_file:
                        self._send_error(session, ErrorCode.PEER_OFFLINE, "Diger istemci bagli degil.")
                    else:
                        peer.send_message(MessageType.FILE_START, payload)

                elif msg_type == MessageType.FILE_CHUNK:
                    if skip_file:
                        continue
                    chunks.append(ProtocolCodec.decode_file_chunk(payload).data)
                    if peer:
                        peer.send_message(MessageType.FILE_CHUNK, payload)

                elif msg_type == MessageType.FILE_END:
                    if skip_file:
                        skip_file = False
                        continue
                    expected = ProtocolCodec.decode_file_end(payload)
                    data = b"".join(chunks)
                    if hashlib.sha256(data).digest() != expected:
                        logger.warning("Dosya bozuk (SHA-256 uyusmuyor): %s", file_name)
                        self._send_error(session, ErrorCode.FILE_CORRUPTED, "SHA-256 uyusmuyor.")
                    elif file_name:
                        out = self.save_dir / file_name
                        out.write_bytes(data)
                        logger.info("Dosya kaydedildi: %s (%d B)", out, len(data))
                    if peer:
                        peer.send_message(MessageType.FILE_END, payload)
                    file_name, chunks = None, []

                else:
                    logger.info("Yoksayilan mesaj tipi: %s", msg_type.name)

        except (TransportError, ProtocolError, KeyExchangeError) as exc:
            logger.info("Istemci ayrildi (%s): %s", name, exc)
        except Exception:
            logger.exception("Beklenmeyen hata (%s)", name)
        finally:
            if cid is not None:
                with self._lock:
                    self._sessions.pop(cid, None)
                    self._names.pop(cid, None)
                    self._keys.pop(cid, None)
                    self._rooms.pop(cid, None)
            transport.close()


if __name__ == "__main__":
    SimpleServer(host="0.0.0.0", port=5000).start()
