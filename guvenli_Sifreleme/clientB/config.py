import os

DEFAULT_SERVER_HOST = "127.0.0.1"
DEFAULT_SERVER_PORT = 5000

CLIENT_NAME = "Client B"
DEFAULT_ROOM_ID = "genel"

CHUNK_SIZE = 4096 #Pdfi 4 kblik parcalara bol
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DOWNLOADS_DIR = os.path.join(BASE_DIR, "downloads")

os.makedirs(DOWNLOADS_DIR, exist_ok=True)
