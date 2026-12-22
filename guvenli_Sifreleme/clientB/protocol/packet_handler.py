import struct
from enum import IntEnum
from dataclasses import dataclass


class MessageType(IntEnum):
    HELLO = 0x01
    KEY_EXCHANGE = 0x02
    ACK = 0x03
    TEXT = 0x04
    FILE_START = 0x05
    FILE_CHUNK = 0x06
    FILE_END = 0x07
    ERROR = 0xFF


class OperationCode(IntEnum):
    INSECURE = 0x00
    SECURE = 0x01


class KeyExchangeAlgorithm(IntEnum):
    NONE = 0x00
    RSA_2048 = 0x01
    DH_2048 = 0x02
    ECDH_P256 = 0x03
    KYBER_768 = 0x04


class ErrorCode(IntEnum):
    INVALID_FRAME = 0x01
    KEY_MISMATCH = 0x02
    DECRYPT_FAILED = 0x03
    PEER_OFFLINE = 0x04
    FILE_CORRUPTED = 0x05
    TRANSFER_CANCELLED = 0x06
    ROOM_FULL = 0x07


class PacketFormatError(Exception):
    """Protokol paket formati hatalari."""
    pass


@dataclass
class HelloPacket:
    mode: OperationCode
    kx_algorithm: KeyExchangeAlgorithm
    client_name: str
    room_id: str = "genel"


@dataclass
class FileStartPacket:
    file_size: int
    file_name: str


@dataclass
class FileChunkPacket:
    seq_num: int
    data: bytes


@dataclass
class ErrorPacket:
    error_code: ErrorCode
    message: str


class PacketHandler:
    """ClientB icin protokol paketlerini isleyen sinif."""

    @staticmethod
    def pack_hello(
        mode: OperationCode,
        kx_alg: KeyExchangeAlgorithm,
        client_name: str,
        room_id: str = "genel",
    ) -> bytes:
        name_bytes = client_name.encode("utf-8")
        room_bytes = room_id.encode("utf-8")
        if not (1 <= len(name_bytes) <= 64):
            raise PacketFormatError("Istemci adi 1-64 byte arasinda olmalidir.")
        if not (1 <= len(room_bytes) <= 64):
            raise PacketFormatError("Oda adi 1-64 byte arasinda olmalidir.")
        header = struct.pack("!BBBB", int(mode), int(kx_alg), len(name_bytes), len(room_bytes))
        return header + name_bytes + room_bytes

    @staticmethod
    def unpack_hello(payload: bytes) -> HelloPacket:
        if len(payload) < 5:
            raise PacketFormatError("HELLO paketi çok kisa.")
        mode_val, kx_val, name_len, room_len = struct.unpack("!BBBB", payload[:4])
        if len(payload) != 4 + name_len + room_len:
            raise PacketFormatError("HELLO alan uzunluklari uyusmuyor.")
        try:
            return HelloPacket(
                mode=OperationCode(mode_val),
                kx_algorithm=KeyExchangeAlgorithm(kx_val),
                client_name=payload[4 : 4 + name_len].decode("utf-8"),
                room_id=payload[4 + name_len :].decode("utf-8"),
            )
        except (ValueError, UnicodeDecodeError) as exc:
            raise PacketFormatError(f"Gecersiz HELLO icerigi: {exc}") from exc

    @staticmethod
    def pack_text(text: str) -> bytes:
        return text.encode("utf-8")

    @staticmethod
    def unpack_text(payload: bytes) -> str:
        try:
            return payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PacketFormatError(f"Metin UTF-8 cozulemedi: {exc}") from exc

    @staticmethod
    def pack_file_start(file_size: int, file_name: str) -> bytes:
        name_bytes = file_name.encode("utf-8")
        if len(name_bytes) > 65535:
            raise PacketFormatError("Dosya adi çok uzun.")
        return struct.pack("!QH", file_size, len(name_bytes)) + name_bytes

    @staticmethod
    def unpack_file_start(payload: bytes) -> FileStartPacket:
        if len(payload) < 10:
            raise PacketFormatError("FILE_START paketi çok kisa.")
        file_size, name_len = struct.unpack("!QH", payload[:10])
        if len(payload) != 10 + name_len:
            raise PacketFormatError("FILE_START dosya adi uzunlugu uyusmuyor.")
        try:
            file_name = payload[10:].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PacketFormatError(f"Dosya adi UTF-8 cozulemedi: {exc}") from exc
        return FileStartPacket(file_size=file_size, file_name=file_name)

    @staticmethod
    def pack_file_chunk(seq_num: int, data: bytes) -> bytes:
        return struct.pack("!I", seq_num) + data

    @staticmethod
    def unpack_file_chunk(payload: bytes) -> FileChunkPacket:
        if len(payload) < 4:
            raise PacketFormatError("FILE_CHUNK paketi cok kisa.")
        (seq_num,) = struct.unpack("!I", payload[:4])
        return FileChunkPacket(seq_num=seq_num, data=payload[4:])

    @staticmethod
    def pack_file_end(sha256_digest: bytes) -> bytes:
        if len(sha256_digest) != 32:
            raise PacketFormatError("FILE_END ozeti tam 32 byte olmalidir.")
        return sha256_digest

    @staticmethod
    def unpack_file_end(payload: bytes) -> bytes:
        if len(payload) != 32:
            raise PacketFormatError("FILE_END uzunlugu 32 byte olmalidir.")
        return payload

    @staticmethod
    def pack_error(error_code: ErrorCode, message: str) -> bytes:
        return struct.pack("!B", int(error_code)) + message.encode("utf-8")

    @staticmethod
    def unpack_error(payload: bytes) -> ErrorPacket:
        if len(payload) < 1:
            raise PacketFormatError("ERROR paketi bos olamaz.")
        try:
            return ErrorPacket(
                error_code=ErrorCode(payload[0]),
                message=payload[1:].decode("utf-8"),
            )
        except (ValueError, UnicodeDecodeError) as exc:
            raise PacketFormatError(f"Gecersiz ERROR icerigi: {exc}") from exc