#TCP akisindan  tam olarak istenen byte sayisini almak icin kullanilan  sinifmiz
import socket
import struct
import threading
import logging


logger = logging.getLogger("transport")

#Boyutun ust siniri 10 MB olarak belirlenmistir
MaxFrameSize = 1024 * 1024 * 10 
HeaderFormat = "!IB"  # 4 byte olarak belirtildi. Bu 4 bytelık alan, verinin boyutunu temsil eder.
HeaderSize = struct.calcsize(HeaderFormat)  # 5 byte 

#hatalari hangi durumlarda fırlatacağımızı belirten sınıflar  

#baglanti hatalarini ve çerçeveleme hatalarını temsil eden temel sınıf
class TransportError(Exception):
    
    pass

#baglanti kapandiginda fırlatılan hata sınıfı
class ConnectionClosedError(TransportError):
    
    pass

#gelen frame boyutu güvenlik sınırını aştığında fırlatılan hata sınıfı
class FrameTooLargeError(TransportError):
    
    pass


class TCPTransport:
    def __init__(self, sock: socket.socket):
        self._sock = sock
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._bytes_sent = 0
        self._bytes_received = 0

    @classmethod
    def connect(cls,host: str, port: int,timeout: float = 10.0) -> "TCPTransport":
       #Belirtilen host ve port ile TCP bağlantısı kurar ve bir TCPTransport örneği döndürür.
       sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
       sock.settimeout(timeout)
       sock.connect((host, port))
       # Bağlantı kurulduktan sonra bloklayıcı (blocking) moda geç
       sock.settimeout(None)
       logger.info("TCP bağlantisi kuruldu: %s:%d", host, port)
       return cls(sock)

    def resetCounters(self)-> None:
        #Gonderilen ve alınan byte sayısını sıfırlar.
       with self._send_lock, self._recv_lock:
        self._bytes_sent = 0
        self._bytes_received = 0

    @property
    def bytesSent(self) -> int:
        #Gonderilen toplam byte sayısını döndürür.
        return self._bytes_sent

    @property
    def bytesReceived(self) -> int:
        #Alınan toplam byte sayısını döndürür.
        return self._bytes_received

    @property
    def totalBytes(self) -> int:
        #Gonderilen ve alınan toplam byte sayısını döndürür.
        return self._bytes_sent + self._bytes_received

    def recvExact(self, num_bytes: int) -> bytes:

        #TCP akışından tam olarak `num_bytes` kadar veri okur. Parçalı gelen TCP paketlerini birleştirir; bağlantı kapanırsa hata fırlatır.
        if num_bytes == 0:
            return b""

        chunks = []
        remaining = num_bytes
        while remaining > 0:
            try:
                chunk = self._sock.recv(remaining)
            except OSError as exc:
                raise ConnectionClosedError(f"Soket okuma hatasi: {exc}") from exc

            if not chunk:
                raise ConnectionClosedError("Karsi taraf baglantiyi kapatti.")

            chunks.append(chunk)
            remaining -= len(chunk)

        self._bytes_received += num_bytes
        return b"".join(chunks)

    def sendFrame(self, msg_type: int, payload: bytes = b"") -> int:
        #Verilen mesaj tipi ve payload verisini çerçeveleyerek sokete yazar.
        #Dönüş değeri: Ağa gönderilen toplam byte sayısı (5 byte başlık + payload).
        payload_len = len(payload)
        if payload_len > MaxFrameSize:
            raise FrameTooLargeError(
                f"Gönderilmek istenen payload çok büyük: {payload_len} byte"
            )

        header = struct.pack(HeaderFormat, payload_len, msg_type)
        frame = header + payload

        with self._send_lock:
            try:
                self._sock.sendall(frame)
            except OSError as exc:
                raise ConnectionClosedError(f"Soket yazma hatası: {exc}") from exc
            self._bytes_sent += len(frame)

        logger.debug(
            "FRAME GÖNDERİLDİ | tip=0x%02X | payload=%d B | toplam=%d B",
            msg_type,
            payload_len,
            len(frame),
        )
        return len(frame)

    def recvFrame(self) -> tuple[int, bytes]:
        #Soketten bir çerçeve okur ve mesaj tipini ve payload verisini döndürür.
        with self._recv_lock:
            header_bytes = self.recvExact(HeaderSize )
            payload_len, msg_type = struct.unpack(HeaderFormat, header_bytes)

            if payload_len > MaxFrameSize:
                raise FrameTooLargeError(
                    f"Gelen frame güvenlik sinirini asiyor: {payload_len} byte"
                )

            payload = self.recvExact(payload_len)

        logger.debug(
            "FRAME ALINDI     | tip=0x%02X | payload=%d B | toplam=%d B",
            msg_type,
            payload_len,
            HeaderSize + payload_len,
        )
        return msg_type, payload

    
    def close(self) -> None:
        #Soketi kapatır ve kaynakları serbest bırakır.
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        finally:
            self._sock.close()
            logger.info("TCP bağlantisi kapatildi.")