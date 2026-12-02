import hashlib
import socket
from config import ENCODING, RECV_SIZE, FILE_CHUNK_SIZE, HASH_CHUNK_SIZE

DELIMITER = "|"
MESSAGE_END = "\n"

COMMAND_ARGUMENTS = {
    "LOGIN": 1,
    "MSG": 1,
    "PRIVATE": 2,
    "USERS": 0,
    "LIST_FILES": 0,
    "UPLOAD": 3,       # UPLOAD|filename|size|sha256
    "DOWNLOAD": 1,     # DOWNLOAD|filename
    "RUN": 1,          # RUN|TIME
    "FILE_OK": 1,      # Receiver says: hash matched
    "FILE_ERROR": 1,   # Receiver says: hash did not match
    "HELP": 0,
    "LOGOUT": 0,
}

def parse_message(raw_message: str):
    raw_message = raw_message.strip()
    if not raw_message:
        return "", []
    command, separator, rest = raw_message.partition(DELIMITER)
    command = command.upper()
    expected = COMMAND_ARGUMENTS.get(command)
    if expected is None or not separator:
        return command, []
    if expected <= 1:
        return command, [rest]  # Keep the whole text (MSG text may contain "|").
    return command, rest.split(DELIMITER, expected - 1)

def validate_command(command: str, args: list[str]):
    if command not in COMMAND_ARGUMENTS:
        return False, "ERROR|Unknown command"
    expected = COMMAND_ARGUMENTS[command]
    if len(args) != expected:
        return False, f"ERROR|{command} expects {expected} argument(s)"
    return True, ""

def frame_message(message: str) -> bytes:
    return (message + MESSAGE_END).encode(ENCODING)

def sha256_file(path: str) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as file:
        while True:
            chunk = file.read(HASH_CHUNK_SIZE)
            if not chunk:
                break
            sha.update(chunk)
    return sha.hexdigest()

class LineReader:
    """Reads text lines and raw file bytes from the same TCP socket."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buffer = b""

    def read_line(self) -> str:
        while b"\n" not in self.buffer:
            data = self.sock.recv(RECV_SIZE)
            if not data:
                raise ConnectionError("Connection closed")
            self.buffer += data
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.decode(ENCODING).strip()

    def read_chunks(self, size: int):
        remaining = size
        while remaining > 0:
            if not self.buffer:
                data = self.sock.recv(RECV_SIZE)
                if not data:
                    raise ConnectionError("Connection closed during file transfer")
                self.buffer = data
            chunk = self.buffer[:min(remaining, FILE_CHUNK_SIZE)]
            self.buffer = self.buffer[len(chunk):]
            remaining -= len(chunk)
            yield chunk
