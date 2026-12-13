import struct
from enum import IntEnum
from dataclasses import dataclass
from client.transport.tcp import TCPTransport


class MessageType(IntEnum):
    # Mesaj Tipi sabitleri
    HELLO = 0x01
    KEY_EXCHANGE = 0x02
    ACK = 0x03
    TEXT = 0x04
    FILE_START = 0x05
    FILE_CHUNK = 0x06
    FILE_END = 0x07
    ERROR = 0xFF


class OperationCode(IntEnum):
    # Operasyon Kodu sabitleri
    INSECURE = 0x00
    SECURE = 0x01


class KeyExchangeAlgorithm(IntEnum):
    # Anahtar Değişim Algoritması sabitleri
    NONE = 0x00
    RSA_2048 = 0x01
    DH_2048 = 0x02
    ECDH_P256 = 0x03
    KYBER_768 = 0x04


class ErrorCode(IntEnum):
    # Hata Kodu sabitleri
    INVALID_FRAME = 0x01
    KEY_MISMATCH = 0x02
    DECRYPT_FAILED = 0x03
    PEER_OFFLINE = 0x04
    FILE_CORRUPTED = 0x05
    TRANSFER_CANCELLED = 0x06
    ROOM_FULL = 0x07


class ProtocolError(Exception):
    # Protokol hatalarını temsil eden temel sınıf
    pass


@dataclass
class HelloPayload:
    mode: OperationCode
    kx_algorithm: KeyExchangeAlgorithm
    client_name: str
    room_id: str = "genel"


@dataclass
class FileStartPayload:
    file_size: int
    file_name: str


@dataclass
class FileChunkPayload:
    seq_num: int
    data: bytes


@dataclass
class ErrorPayload:
    error_code: ErrorCode
    message: str


class ProtocolCodec:
    # Protokol mesajlarının byte dizilerine dönüştürülmesi (encode) ve çözümlenmesi (decode) işlemlerini yürüten katman.

    @staticmethod
    def encode_hello(
        mode: OperationCode,
        kx_alg: KeyExchangeAlgorithm,
        client_name: str,
        room_id: str = "genel",
    ) -> bytes:
        name_bytes = client_name.encode("utf-8")
        room_bytes = room_id.encode("utf-8")
        if not (1 <= len(name_bytes) <= 64):
            raise ProtocolError("İstemci adi UTF-8 olarak 1 ile 64 byte arasinda olmalidir.")
        if not (1 <= len(room_bytes) <= 64):
            raise ProtocolError("Oda adi (room_id) UTF-8 olarak 1 ile 64 byte arasinda olmalidir.")
        return (
            struct.pack("!BBBB", int(mode), int(kx_alg), len(name_bytes), len(room_bytes))
            + name_bytes
            + room_bytes
        )

    @staticmethod
    def decode_hello(payload: bytes) -> HelloPayload:
        if len(payload) < 5:
            raise ProtocolError("HELLO payload çok kisa.")
        mode_val, kx_val, name_len, room_len = struct.unpack("!BBBB", payload[:4])
        if len(payload) != 4 + name_len + room_len:
            raise ProtocolError("HELLO istemci/oda adi uzunlugu uyusmuyor.")
        try:
            mode = OperationCode(mode_val)
            kx_alg = KeyExchangeAlgorithm(kx_val)
            client_name = payload[4 : 4 + name_len].decode("utf-8")
            room_id = payload[4 + name_len :].decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProtocolError(f"Geçersiz HELLO alani: {exc}") from exc
        return HelloPayload(
            mode=mode,
            kx_algorithm=kx_alg,
            client_name=client_name,
            room_id=room_id,
        )

    @staticmethod
    def encode_text(text: str) -> bytes:
        return text.encode("utf-8")

    @staticmethod
    def decode_text(payload: bytes) -> str:
        try:
            return payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolError(f"Metin UTF-8 olarak çözülemedi: {exc}") from exc

    @staticmethod
    def encode_file_start(file_size: int, file_name: str) -> bytes:
        name_bytes = file_name.encode("utf-8")
        if len(name_bytes) > 65535:
            raise ProtocolError("Dosya adi çok uzun.")
        return struct.pack("!QH", file_size, len(name_bytes)) + name_bytes

    @staticmethod
    def decode_file_start(payload: bytes) -> FileStartPayload:
        if len(payload) < 10:
            raise ProtocolError("FILE_START payload çok kisa.")
        file_size, name_len = struct.unpack("!QH", payload[:10])
        if len(payload) != 10 + name_len:
            raise ProtocolError("FILE_START dosya adi uzunlugu uyuşmuyor.")
        try:
            file_name = payload[10:].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolError(f"Dosya adi UTF-8 olarak çözülemedi: {exc}") from exc
        return FileStartPayload(file_size=file_size, file_name=file_name)

    @staticmethod
    def encode_file_chunk(seq_num: int, chunk_data: bytes) -> bytes:
        return struct.pack("!I", seq_num) + chunk_data

    @staticmethod
    def decode_file_chunk(payload: bytes) -> FileChunkPayload:
        if len(payload) < 4:
            raise ProtocolError("FILE_CHUNK payload çok kisa.")
        (seq_num,) = struct.unpack("!I", payload[:4])
        return FileChunkPayload(seq_num=seq_num, data=payload[4:])

    @staticmethod
    def encode_file_end(sha256_digest: bytes) -> bytes:
        if len(sha256_digest) != 32:
            raise ProtocolError("FILE_END özeti tam 32 byte (SHA-256) olmalidir.")
        return sha256_digest

    @staticmethod
    def decode_file_end(payload: bytes) -> bytes:
        if len(payload) != 32:
            raise ProtocolError("FILE_END payload uzunluğu 32 byte olmalidir.")
        return payload

    @staticmethod
    def encode_error(error_code: ErrorCode, message: str) -> bytes:
        return struct.pack("!B", int(error_code)) + message.encode("utf-8")

    @staticmethod
    def decode_error(payload: bytes) -> ErrorPayload:
        if len(payload) < 1:
            raise ProtocolError("ERROR payload bos olamaz.")
        try:
            code = ErrorCode(payload[0])
            msg = payload[1:].decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProtocolError(f"Geçersiz ERROR alani: {exc}") from exc
        return ErrorPayload(error_code=code, message=msg)


class ProtocolSession:
    # Transport katmanı üzerinde protokol mesajlarını gönderip alan oturum sarmalayıcısı.

    def __init__(self, transport: TCPTransport):
        self.transport = transport

    def send_message(self, msg_type: MessageType, payload: bytes = b"") -> int:
        return self.transport.sendFrame(int(msg_type), payload)

    def receive_message(self) -> tuple[MessageType, bytes]:
        raw_type, payload = self.transport.recvFrame()
        try:
            msg_type = MessageType(raw_type)
        except ValueError as exc:
            raise ProtocolError(f"Bilinmeyen mesaj tipi: 0x{raw_type:02X}") from exc
        return msg_type, payload