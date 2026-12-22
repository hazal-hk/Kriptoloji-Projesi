
import hashlib
import logging
import os
import socket
import threading
import time
from pathlib import Path
from typing import Dict, Optional

from client.transport.tcp import TCPTransport, TransportError, HeaderSize
from client.security.aes_lib import AES128Lib, AESCipherError
from client.services.messenger import create_kx_strategy
from client.security.key_exchange.base import KeyExchangeError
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

    def _peer_id(self, my_id: int) -> Optional[int]:
        with self._lock:
            for cid in self._sessions:
                if cid != my_id and self._rooms.get(cid) == self._rooms.get(my_id):
                    return cid
        return None

    def _send_to_peer(self, my_id: int, msg_type: MessageType, plain: bytes) -> bool:
        # Düz veriyi karsi tarafin KENDI anahtariyla sifreleyip (guvenli ise) iletir.
        peer_id = self._peer_id(my_id)
        if peer_id is None:
            return False
        if peer_id in self._keys:  # karsi taraf guvenli modda
            if self._keys[peer_id] is None:
                return False  # karsi tarafin anahtari henuz hazir degil
            plain = AES128Lib(self._keys[peer_id]).encrypt(plain)
        self._sessions[peer_id].send_message(msg_type, plain)
        return True

    def _save_measurement(self, alg: str, keygen_ms: float, kx_ms: float, pkt_bytes: int) -> None:
        path = Path("kx_olcumler.csv")
        with self._lock:
            new = not path.exists()
            with open(path, "a", encoding="utf-8") as f:
                if new:
                    f.write("algoritma,anahtar_uretme_ms,anahtar_degisimi_ms,paket_byte\n")
                f.write(f"{alg},{keygen_ms:.3f},{kx_ms:.3f},{pkt_bytes}\n")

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
                if secure:
                    self._keys[cid] = None  # None = anahtar henuz yok
                self._rooms[cid] = hello.room_id

            logger.info("Istemci baglandi [ID=%d | Ad=%s | Adres=%s:%d]", cid, name, addr[0], addr[1])
            session.send_message(MessageType.ACK, b"START_KX" if secure else b"READY")

            # Güvenli modda sunucu anahtar degisiminde YANITLAYICI (responder) olur
            kx = None
            if secure:
                t0 = time.perf_counter()
                kx = create_kx_strategy(hello.kx_algorithm, is_initiator=False)
                first = kx.start()
                keygen_ms = (time.perf_counter() - t0) * 1000
                kx_t0 = time.perf_counter()
                kx_bytes = 0  # anahtar degisiminde ag uzerinden giden toplam byte (baslik dahil)
                if first is not None:
                    kx_bytes += session.send_message(MessageType.KEY_EXCHANGE, first)

            # 4. Dosya aktarimi durumu (bu istemciden gelen)
            file_name: Optional[str] = None
            chunks: list = []
            skip_file = False  # karsi taraf yokken gelen dosyayi atla

            while True:
                msg_type, payload = session.receive_message()
                if secure and self._keys[cid] is None and msg_type != MessageType.KEY_EXCHANGE:
                    self._send_error(session, ErrorCode.KEY_MISMATCH, "Once anahtar degisimi yapilmali.")
                    continue

                if kx and msg_type == MessageType.KEY_EXCHANGE:
                    kx_bytes += HeaderSize + len(payload)
                    reply, done = kx.process_peer_message(payload)
                    if reply is not None:
                        kx_bytes += session.send_message(MessageType.KEY_EXCHANGE, reply)
                    if done:
                        first_time = self._keys[cid] is None
                        self._keys[cid] = kx.aes_key
                        if first_time:
                            kx_ms = (time.perf_counter() - kx_t0) * 1000
                            alg = hello.kx_algorithm.name
                            logger.info("[%s] %s tamam | uretme=%.3f ms | degisim=%.3f ms | paket=%d B",
                                        name, alg, keygen_ms, kx_ms, kx_bytes)
                            self._save_measurement(alg, keygen_ms, kx_ms, kx_bytes)
                    continue

                # Guvenli modda gonderenin anahtariyla coz (guvensizse plain == payload)
                try:
                    plain = AES128Lib(self._keys[cid]).decrypt(payload) if self._keys.get(cid) else payload
                except AESCipherError:
                    self._send_error(session, ErrorCode.DECRYPT_FAILED, "AES cozme hatasi.")
                    continue
                enc_info = f" | sifreli(ilk 16B)={payload[:16].hex()}" if secure else ""

                if msg_type == MessageType.TEXT:
                    text = ProtocolCodec.decode_text(plain)
                    logger.info("[%s -> SUNUCU] TEXT (%d B)%s | cozulen: %s", name, len(payload), enc_info, text)
                    if self._send_to_peer(cid, MessageType.TEXT, plain):
                        logger.info("[SUNUCU -> diger istemci] TEXT iletildi.")
                    else:
                        self._send_error(session, ErrorCode.PEER_OFFLINE, "Diger istemci hazir degil.")

                elif msg_type == MessageType.KEY_EXCHANGE:
                    if peer:
                        peer.send_message(MessageType.KEY_EXCHANGE, payload)
                        self._keys[cid] = b"KEY_EXCHANGE_READY"
                        logger.info("[SUNUCU -> diger istemci] KEY_EXCHANGE iletildi.")
                    else:
                        self._send_error(session, ErrorCode.PEER_OFFLINE, "Diger istemci bagli degil.")

                elif msg_type == MessageType.FILE_START:
                    meta = ProtocolCodec.decode_file_start(plain)
                    file_name = os.path.basename(meta.file_name)
                    chunks = []
                    logger.info("[%s -> SUNUCU] FILE_START: %s (%d B)%s", name, file_name, meta.file_size, enc_info)
                    skip_file = not self._send_to_peer(cid, MessageType.FILE_START, plain)
                    if skip_file:
                        self._send_error(session, ErrorCode.PEER_OFFLINE, "Diger istemci hazir degil.")

                elif msg_type == MessageType.FILE_CHUNK:
                    if skip_file:
                        continue
                    chunks.append(ProtocolCodec.decode_file_chunk(plain).data)
                    self._send_to_peer(cid, MessageType.FILE_CHUNK, plain)

                elif msg_type == MessageType.FILE_END:
                    if skip_file:
                        skip_file = False
                        continue
                    expected = ProtocolCodec.decode_file_end(plain)
                    data = b"".join(chunks)
                    if hashlib.sha256(data).digest() != expected:
                        logger.warning("Dosya bozuk (SHA-256 uyusmuyor): %s", file_name)
                        self._send_error(session, ErrorCode.FILE_CORRUPTED, "SHA-256 uyusmuyor.")
                    elif file_name:
                        out = self.save_dir / file_name
                        out.write_bytes(data)
                        logger.info("Dosya kaydedildi: %s (%d B)", out, len(data))
                    self._send_to_peer(cid, MessageType.FILE_END, plain)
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
