import logging
import os
import platform
import socket
import threading
from datetime import datetime
from config import HOST, PORT, SERVER_FILES_DIR, LOG_FILE, MAX_FILE_SIZE, FILE_CHUNK_SIZE
from protocol import (DELIMITER, LineReader, parse_message, validate_command,
                      frame_message, sha256_file)

clients: dict[socket.socket, str] = {}
clients_lock = threading.Lock()
send_locks: dict[socket.socket, threading.Lock] = {}  # One send lock per client.

# ---------- Approved server-side commands (allow-list) ----------

def list_server_files() -> list[str]:
    names = [n for n in os.listdir(SERVER_FILES_DIR)
             if os.path.isfile(os.path.join(SERVER_FILES_DIR, n)) and not n.endswith(".part")]
    return sorted(names)

def cmd_time() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def cmd_hostname() -> str:
    return socket.gethostname()

def cmd_server_info() -> str:
    return f"{platform.system()} {platform.release()}, Python {platform.python_version()}"

def cmd_list_files() -> str:
    return ",".join(list_server_files()) or "(no files)"

ALLOWED_COMMANDS = {
    "TIME": cmd_time,
    "HOSTNAME": cmd_hostname,
    "SERVER_INFO": cmd_server_info,
    "LIST_FILES": cmd_list_files,
}

# ---------- Helpers ----------

def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.FileHandler(LOG_FILE, encoding="utf-8"), logging.StreamHandler()],
    )

def get_local_ip() -> str:
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))  # No data is sent; used only to find our IP.
        ip = probe.getsockname()[0]
        probe.close()
        return ip
    except OSError:
        return "127.0.0.1"

def is_safe_filename(name: str) -> bool:
    return bool(name) and "/" not in name and "\\" not in name \
        and name not in (".", "..") and not name.endswith(".part")

def send_line(sock: socket.socket, message: str) -> None:
    lock = send_locks.get(sock)
    if lock is None:
        raise OSError("Client is not connected")
    with lock:
        sock.sendall(frame_message(message))

def send_file(sock: socket.socket, header: str, path: str) -> None:
    lock = send_locks.get(sock)
    if lock is None:
        raise OSError("Client is not connected")
    with lock:  # Hold the lock so no other message is mixed into the file bytes.
        sock.sendall(frame_message(header))
        with open(path, "rb") as file:
            while True:
                chunk = file.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                sock.sendall(chunk)

def get_username(sock: socket.socket):
    with clients_lock:
        return clients.get(sock)

def broadcast(message: str, exclude: socket.socket | None = None) -> None:
    with clients_lock:
        targets = list(clients.keys())
    for sock in targets:
        if sock is exclude:
            continue
        try:
            send_line(sock, message)
        except OSError:
            pass

# ---------- File transfer ----------

def handle_upload(sock: socket.socket, reader: LineReader, args: list[str]) -> None:
    username = get_username(sock)
    if not username:
        send_line(sock, "ERROR|Please LOGIN first")
        return
    filename, size_text, expected_hash = args
    expected_hash = expected_hash.strip().lower()

    if not is_safe_filename(filename):
        send_line(sock, "ERROR|Invalid filename")
        return
    if not size_text.isdigit() or int(size_text) > MAX_FILE_SIZE:
        send_line(sock, "ERROR|Invalid or too large file size")
        return
    if len(expected_hash) != 64 or any(c not in "0123456789abcdef" for c in expected_hash):
        send_line(sock, "ERROR|Invalid SHA-256 hash")
        return

    size = int(size_text)
    final_path = os.path.join(SERVER_FILES_DIR, filename)
    temp_path = final_path + ".part"
    logging.info("Upload started: %s uploads %s (%d bytes)", username, filename, size)
    send_line(sock, f"READY|{filename}")

    try:
        with open(temp_path, "wb") as file:
            for chunk in reader.read_chunks(size):
                file.write(chunk)
    except ConnectionError:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        logging.error("Upload interrupted: %s from %s", filename, username)
        raise

    actual_hash = sha256_file(temp_path)
    if actual_hash == expected_hash:
        os.replace(temp_path, final_path)
        logging.info("Upload OK: %s from %s (SHA-256 %s)", filename, username, actual_hash)
        send_line(sock, f"FILE_OK|{filename}|{actual_hash}")
    else:
        os.remove(temp_path)
        logging.error("Upload INTEGRITY ERROR: %s from %s (expected %s, got %s)",
                      filename, username, expected_hash, actual_hash)
        send_line(sock, f"FILE_ERROR|{filename}|Integrity error: SHA-256 mismatch")

def handle_download(sock: socket.socket, args: list[str]) -> None:
    username = get_username(sock)
    if not username:
        send_line(sock, "ERROR|Please LOGIN first")
        return
    filename = args[0]
    path = os.path.join(SERVER_FILES_DIR, filename)
    if not is_safe_filename(filename) or not os.path.isfile(path):
        logging.warning("Download failed: %s requested missing file %s", username, filename)
        send_line(sock, f"ERROR|File not found: {filename}")
        return
    size = os.path.getsize(path)
    file_hash = sha256_file(path)
    logging.info("Download started: %s downloads %s (%d bytes, SHA-256 %s)",
                 username, filename, size, file_hash)
    send_file(sock, f"FILE|{filename}|{size}|{file_hash}", path)

# ---------- Commands ----------

def handle_command(sock: socket.socket, command: str, args: list[str]):
    if command == "LOGIN":
        username = args[0].strip()
        if not username:
            return "ERROR|Username cannot be empty", False
        if DELIMITER in username or "," in username:
            return "ERROR|Username cannot contain | or ,", False
        with clients_lock:
            if sock in clients:
                return "ERROR|Already logged in", False
            if username in clients.values():
                logging.warning("Login rejected (duplicate username): %s", username)
                return "ERROR|Username already in use", False
            clients[sock] = username
        logging.info("Login: %s", username)
        broadcast(f"INFO|{username} joined", exclude=sock)
        return f"OK|Welcome {username}", False

    if command == "HELP":
        return ("HELP|LOGIN,MSG,PRIVATE,USERS,LIST_FILES,UPLOAD,DOWNLOAD,"
                "RUN,LOGOUT"), False

    username = get_username(sock)
    if not username:
        return "ERROR|Please LOGIN first", False

    if command == "MSG":
        if not args[0].strip():
            return "ERROR|Message cannot be empty", False
        broadcast(f"MSG|{username}|{args[0]}")
        return "OK|Message sent", False

    if command == "PRIVATE":
        target_name, text = args
        with clients_lock:
            target = next((s for s, n in clients.items() if n == target_name), None)
        if target is None:
            return "ERROR|User not found", False
        try:
            send_line(target, f"PRIVATE|{username}|{text}")
        except OSError:
            return "ERROR|User not reachable", False
        return "OK|Private message sent", False

    if command == "USERS":
        with clients_lock:
            names = sorted(clients.values())
        return "USERS|" + ",".join(names), False

    if command == "LIST_FILES":
        logging.info("File list requested by %s", username)
        return "FILES|" + cmd_list_files(), False

    if command == "RUN":
        name = args[0].strip().upper()
        function = ALLOWED_COMMANDS.get(name)
        if function is None:
            logging.warning("Rejected command from %s: RUN %s", username, args[0])
            return f"ERROR|Command not allowed: {args[0]}", False
        output = function()
        logging.info("Command executed: %s ran %s", username, name)
        return f"RESULT|{name}|{output}", False

    if command == "FILE_OK":
        logging.info("Download verified by %s: %s (SHA-256 match)", username, args[0])
        return None, False

    if command == "FILE_ERROR":
        logging.error("Download INTEGRITY ERROR reported by %s: %s", username, args[0])
        return None, False

    if command == "LOGOUT":
        return "OK|Goodbye", True

    return "ERROR|Unhandled command", False

def remove_client(sock: socket.socket) -> None:
    with clients_lock:
        username = clients.pop(sock, None)
    send_locks.pop(sock, None)
    try:
        sock.close()
    except OSError:
        pass
    if username:
        logging.info("Logout/disconnect: %s", username)
        broadcast(f"INFO|{username} left")

def handle_client(sock: socket.socket, address) -> None:
    reader = LineReader(sock)
    try:
        while True:
            raw = reader.read_line()
            command, args = parse_message(raw)
            if not command:
                continue
            ok, error = validate_command(command, args)
            if not ok:
                logging.warning("Invalid request from %s: %r (%s)", address, raw, error)
                send_line(sock, error)
                continue
            if command == "UPLOAD":
                handle_upload(sock, reader, args)
                continue
            if command == "DOWNLOAD":
                handle_download(sock, args)
                continue
            reply, close_now = handle_command(sock, command, args)
            if reply is not None:
                send_line(sock, reply)
            if close_now:
                return
    except (OSError, UnicodeDecodeError) as error:
        logging.info("Connection lost from %s: %s", address, error)
    except Exception:
        logging.exception("Unexpected error with client %s", address)
    finally:
        remove_client(sock)
        logging.info("Disconnected: %s", address)

def main() -> None:
    setup_logging()
    os.makedirs(SERVER_FILES_DIR, exist_ok=True)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    logging.info("Server started on %s:%d (clients connect to %s:%d)",
                 HOST, PORT, get_local_ip(), PORT)
    print(f"Server listening on {HOST}:{PORT}...")
    print(f"Clients should connect to: {get_local_ip()}:{PORT}")
    try:
        while True:
            client_socket, address = server.accept()
            logging.info("Connected: %s", address)
            send_locks[client_socket] = threading.Lock()
            threading.Thread(
                target=handle_client,
                args=(client_socket, address),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        logging.info("Server stopped")
    finally:
        server.close()

if __name__ == "__main__":
    main()
