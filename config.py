import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

HOST = "0.0.0.0"            # Server listens on all network interfaces.
SERVER_HOST = "127.0.0.1"   # Change to the server PC IP when using another computer.
PORT = 5000

ENCODING = "utf-8"
RECV_SIZE = 4096            # Bytes read from the socket each time.
FILE_CHUNK_SIZE = 4096      # File transfer chunk size.
HASH_CHUNK_SIZE = 4096      # Chunk size used when calculating SHA-256.
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB upload limit.

SERVER_FILES_DIR = os.path.join(BASE_DIR, "server_files")
DOWNLOAD_DIR = os.path.join(BASE_DIR, "downloads")
LOG_FILE = os.path.join(BASE_DIR, "server.log")
