import socket
import threading
import logging
from dataclasses import dataclass
from typing import Dict, Optional
from client.transport.tcp import TCPTransport, TransportError
from client.protocol.messages import (
    MessageType,
    OperationCode,
    KeyExchangeAlgorithm,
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


@dataclass
class ClientContext:
    #Sunucuya bağlı her bir istemcinin bilgilerini tutan sınıf
    client_id: int
    name: str
    mode: OperationCode
    kx_alg: KeyExchangeAlgorithm
    session: ProtocolSession
    aes_key: Optional[bytes] = None

class RelayServer:
    #istemci arasında köprü görevi gören  referans TCP sunucusu.

    def __init__(self,host:str="0.0.0.0",port:int=5000):
        self.host = host
        self.port = port
        self._clients: Dict[int, ClientContext] = {}
        self._lock = threading.Lock()
        self._nextid = 1
        self._server_sock: Optional[socket.socket] = None


    def start(self) -> None:
        #Sunucu başlatılır 
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self._server_sock.listen(5)
        logger.info("Sunucu baslatildi (%s:%d)", self.host, self.port)

        try:
            while True:
                conn, addr = self._server_sock.accept()
                threading.Thread(
                    target=self._handle_client, args=(conn, addr), daemon=True
                ).start()
        except KeyboardInterrupt:
            logger.info("Sunucu kapatiliyor...")
        finally:
            self._server_sock.close()


    def _get_other_client(self, sender_id: int) -> Optional[ClientContext]:
        with self._lock:
            for cid, ctx in self._clients.items():
                if cid != sender_id:
                    return ctx
        return None

    def _handle_client(self, conn: socket.socket, addr: tuple) -> None:
        transport = TCPTransport(conn)
        session = ProtocolSession(transport)
        client_ctx: Optional[ClientContext] = None

        try:
            # 1. İlk mesaj HELLO olmalı
            msg_type, payload = session.receive_message()
            if msg_type != MessageType.HELLO:
                err = ProtocolCodec.encode_error(ErrorCode.INVALID_FRAME, "İlk mesaj HELLO olmali.")
                session.send_message(MessageType.ERROR, err)
                return

            hello = ProtocolCodec.decode_hello(payload)

            with self._lock:
                if len(self._clients) >= 2:
                    err = ProtocolCodec.encode_error(
                        ErrorCode.INVALID_FRAME, "Sunucu dolu (maksimum 2 istemci)."
                    )
                    session.send_message(MessageType.ERROR, err)
                    logger.warning("3. istemci reddedildi: %s (%s)", hello.client_name, addr)
                    return

                cid = self._nextid
                self._nextid += 1
                client_ctx = ClientContext(
                    client_id=cid,
                    name=hello.client_name,
                    mode=hello.mode,
                    kx_alg=hello.kx_algorithm,
                    session=session,
                )
                self._clients[cid] = client_ctx

            logger.info(
                "İstemci baglandi [ID=%d | Ad=%s | Mod=%s | Adres=%s:%d]",
                client_ctx.client_id,
                client_ctx.name,
                client_ctx.mode.name,
                addr[0],
                addr[1],
            )

            # 2. Güvensiz modda READY onayı gönder
            if client_ctx.mode == OperationCode.INSECURE:
                session.send_message(MessageType.ACK, b"READY")
            else:
                session.send_message(MessageType.ACK, b"START_KX")

            # 3. İstemciden gelen mesajları dinle ve diğer istemciye yönlendir
            while True:
                msg_type, payload = session.receive_message()

                if msg_type == MessageType.TEXT:
                    text = ProtocolCodec.decode_text(payload)
                    logger.info("[%s -> SUNUCU] TEXT (%d B): %s", client_ctx.name, len(payload), text)

                    peer = self._get_other_client(client_ctx.client_id)
                    if not peer:
                        warn = ProtocolCodec.encode_error(
                            ErrorCode.PEER_OFFLINE, "Diger istemci henüz sunucuya bagli degil."
                        )
                        session.send_message(MessageType.ERROR, warn)
                        continue

                    peer.session.send_message(MessageType.TEXT, ProtocolCodec.encode_text(text))
                    logger.info("[SUNUCU -> %s] TEXT iletildi.", peer.name)

        except (TransportError, ProtocolError) as exc:
            name = client_ctx.name if client_ctx else str(addr)
            logger.info("İstemci ayrildi (%s): %s", name, exc)
        finally:
            if client_ctx:
                with self._lock:
                    self._clients.pop(client_ctx.client_id, None)
            transport.close()


if __name__ == "__main__":
    server = RelayServer(host="0.0.0.0", port=5000)
    server.start()

