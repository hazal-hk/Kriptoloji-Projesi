import socket
import struct
import threading
import logging

#Ag katmani olaylarini izlemek icin logger nesnesi 
logger = logging.getLogger("clientB.transport")

#Tek pakette maksimum 10mb veri
MAX_FRAME_SIZE = 10 * 1024 * 1024

# I 4byte ve B 1 byte
HEADER_FORMAT = "!IB"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT) #Toplam 5 byte header 

class SocketTransportError(Exception):
    """Socket ve paket cerceveleme hatalari icin exception sinifi"""
    pass

class PeerDisconnectedError(SocketTransportError):
    """Sunucu TCP baglantisini kapattiginda firlatilan exception"""
    pass

class OversizedFrameError(SocketTransportError):
    """10mb siniri asildiginda firlatilan exception"""
    pass

class SocketClient:
    """ClientB icin TCP socket baglantisini, paket cerceveleme ve byte sayaclarini yoneten sinif."""

    def __init__(self, sock: socket.socket):
        self._sock = sock
        # Nagle algoritmasini devre disi birakir ve kucuk kontrol paketlerinin hemen gonderilmesini saglar
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # Eszamanli gonderme ve alma islemlerini engellemek icin lock nesneleri
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        # Rapor amacli gonderilen ve alinan byte sayaclari
        self._bytes_sent = 0
        self._bytes_received = 0

    @classmethod
    def connect(cls, host: str, port: int, timeout: float = 10.0) -> "SocketClient":
        """Belirtilen IP ve porta TCP baglantisini kurar ve hazir SocketClient nesnesi dondurur."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)  # baglanti kurulumu icin zaman asimi suresi
        sock.connect((host, port))
        sock.settimeout(None)  # baglanti saglandiktan sonra surekli dinleme moduna gec
        logger.info("Sunucuya TCP baglantisi kuruldu: %s:%d", host, port)
        return cls(sock)

    def reset_byte_counters(self) -> None:
        """Anahtar degisimi veya dosya transferi olcumu oncesinde byte sayaclarini sifirlar."""
        with self._send_lock, self._recv_lock:
            self._bytes_sent = 0
            self._bytes_received = 0
    @property
    def bytes_sent(self) -> int:
        """Ağa gönderilen toplam byte miktarını döndürür."""
        return self._bytes_sent

    @property
    def bytes_received(self) -> int:
        """Ağdan alınan toplam byte miktarını döndürür."""
        return self._bytes_received

    @property
    def total_bytes(self) -> int:
        """Gönderilen ve alınan toplam ağ trafiği miktarını (byte) döndürür."""
        return self._bytes_sent + self._bytes_received

    def _recv_exact(self, num_bytes: int) -> bytes:
        """
        TCP akışından tam olarak `num_bytes` kadar veri okunana kadar bekler.
        Parçalı gelen TCP segmentlerini birleştirerek veri bütünlüğünü garanti eder.
        """
        if num_bytes == 0:
            return b""

        chunks = []
        remaining = num_bytes
        while remaining > 0:
            try:
                chunk = self._sock.recv(remaining)
            except OSError as exc:
                raise PeerDisconnectedError(f"Soket okuma hatası: {exc}") from exc

            # Boş byte dizisi (b"") karşı tarafın bağlantıyı kapattığını gösterir
            if not chunk:
                raise PeerDisconnectedError("Sunucu bağlantıyı kapattı.")

            chunks.append(chunk)
            remaining -= len(chunk)

        self._bytes_received += num_bytes
        return b"".join(chunks)

    def send_frame(self, msg_type: int, payload: bytes = b"") -> int:
        """
        Mesaj tipini ve veriyi 5 byte'lik (!IB) baslikla birlestirip sokete yazar.
        Aga gonderilen toplam byte sayisini (5 + len(payload)) döndürür.
        """
        payload_len = len(payload)
        if payload_len > MAX_FRAME_SIZE:
            raise OversizedFrameError(f"Paket boyutu siniri asildi: {payload_len} byte")

        # Başlık (4 byte uzunluk + 1 byte tip) ile asıl veriyi birleştir
        header = struct.pack(HEADER_FORMAT, payload_len, msg_type)
        frame = header + payload

        with self._send_lock:
            try:
                self._sock.sendall(frame)
            except OSError as exc:
                raise PeerDisconnectedError(f"Soket yazma hatasi: {exc}") from exc
            self._bytes_sent += len(frame)

        return len(frame)

    def recv_frame(self) -> tuple[int, bytes]:
        """
        Soketten once 5 byte basligi okuyarak paketin uzunlugunu ve tipini ogrenir,
        ardindan belirtilen uzunluk kadar govde (payload) verisini okur.
        """
        with self._recv_lock:
            header_bytes = self._recv_exact(HEADER_SIZE)
            payload_len, msg_type = struct.unpack(HEADER_FORMAT, header_bytes)

            if payload_len > MAX_FRAME_SIZE:
                raise OversizedFrameError(f"Gelen paket siniri asiyor: {payload_len} byte")

            payload = self._recv_exact(payload_len)

        return msg_type, payload

    def close(self) -> None:
        """TCP soketini guvenli sekilde sonlandirir ve isletim sistemi kaynaklarini serbest birakir."""
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        finally:
            self._sock.close()
            logger.info("TCP baglantisi kapatildi.")
