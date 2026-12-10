import hashlib
import socket
from config import ENCODING, RECV_SIZE, FILE_CHUNK_SIZE, HASH_CHUNK_SIZE, MAX_LINE_LENGTH

DELIMITER = "|"
MESSAGE_END = "\n"

COMMAND_ARGUMENTS = {
    "LOGIN": 1,
    "MSG": 1,
    "PRIVATE": 2,
    "USERS": 0,
    "LIST_FILES": 0,
    "UPLOAD": 3,       
    "DOWNLOAD": 1,    
    "RUN": 1,          
    "FILE_OK": 1,      
    "FILE_ERROR": 1, 
    "HELP": 0,
    "LOGOUT": 0,
}
def build_message(command: str, *args) -> str:
    return DELIMITER.join([command, *(str(arg) for arg in args)])

def parse_message(raw_message: str):
    raw_message = raw_message.strip()
    if not raw_message:
        return "", []
    command, separator, rest = raw_message.partition(DELIMITER)
    command = command.strip().upper()
    expected = COMMAND_ARGUMENTS.get(command)
    if expected is None or not separator:
        return command, []
    if expected <= 1:
        return command, [rest]  
    return command, rest.split(DELIMITER, expected - 1)

def validate_command(command: str, args: list[str]):
    if command not in COMMAND_ARGUMENTS:
        return False, build_message("ERROR", "Unknown command")
    expected = COMMAND_ARGUMENTS[command]
    if len(args) != expected:
        return False, build_message("ERROR", f"{command} expects {expected} argument(s)")
#Mazen
#Add protocol-level argument checks here if needed(rejecting empty/whitespace-only arguments or invalid characters).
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
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buffer = b""

    def read_line(self) -> str:
        while b"\n" not in self.buffer:
            data = self.sock.recv(RECV_SIZE)
            if not data:
                raise ConnectionError("Connection closed")
            self.buffer += data
            if b"\n" not in self.buffer and len(self.buffer) > MAX_LINE_LENGTH:
                raise ConnectionError("Line too long")
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.decode(ENCODING, errors="replace").strip()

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
