import hashlib
import hmac
import logging
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from config import (
    ALLOWED_COMMANDS,
    ALLOWED_EXTENSIONS,
    HASH_CHUNK_SIZE,
    MAX_FILENAME_LENGTH,
    MAX_FILE_SIZE,
    MAX_MESSAGE_LENGTH,
    SECURITY_LOG_FILE,
    SERVER_FILES_DIR,
    USERNAME_MAX_LENGTH,
    USERNAME_MIN_LENGTH,
)

_USERNAME_RE = re.compile(r"[A-Za-z0-9_]+")
_FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ ()\-]*")
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)

security_logger = logging.getLogger("security")
security_logger.addHandler(logging.NullHandler())


class SecurityError(Exception):
    pass


def setup_security_logging(log_file=None, level: int = logging.INFO) -> logging.Logger:
    path = Path(log_file or SECURITY_LOG_FILE).resolve()
    if any(isinstance(h, logging.FileHandler) and Path(h.baseFilename) == path for h in security_logger.handlers):
        return security_logger
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] [%(name)s] %(message)s"))
    security_logger.addHandler(handler)
    security_logger.setLevel(level)
    return security_logger


def _reject(kind: str, reason: str, value=None) -> str:
    security_logger.warning("REJECTED [%s] %s (input=%s)", kind, reason, repr(value)[:80])
    return reason


def validate_username(username) -> str | None:
    if not isinstance(username, str) or not username:
        return _reject("USERNAME", "Username cannot be empty", username)
    if not (USERNAME_MIN_LENGTH <= len(username) <= USERNAME_MAX_LENGTH):
        return _reject("USERNAME", f"Username must be {USERNAME_MIN_LENGTH}-{USERNAME_MAX_LENGTH} characters", username)
    if not _USERNAME_RE.fullmatch(username):
        return _reject("USERNAME", "Username may only contain English letters, numbers and underscores", username)
    return None


def validate_message(text) -> str | None:
    if not isinstance(text, str) or not text.strip():
        return _reject("MESSAGE", "Message cannot be empty", text)
    if len(text) > MAX_MESSAGE_LENGTH:
        return _reject("MESSAGE", f"Message is too long (max {MAX_MESSAGE_LENGTH} characters)", text)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return _reject("MESSAGE", "Message contains control characters", text)
    return None


def normalize_command(command) -> str:
    return command.strip().upper() if isinstance(command, str) else ""


def validate_run_command(command) -> str | None:
    if not isinstance(command, str) or normalize_command(command) not in ALLOWED_COMMANDS:
        return _reject("COMMAND", f"Command not allowed. Allowed: {', '.join(sorted(ALLOWED_COMMANDS))}", command)
    return None


def validate_filename(filename) -> str | None:
    if not isinstance(filename, str) or not filename.strip():
        return _reject("FILENAME", "Filename cannot be empty", filename)
    if len(filename) > MAX_FILENAME_LENGTH:
        return _reject("FILENAME", f"Filename is too long (max {MAX_FILENAME_LENGTH} characters)", filename)
    if "/" in filename or "\\" in filename or ".." in filename:
        return _reject("PATH", "Invalid filename: folders and '..' are not allowed", filename)
    if filename != filename.strip() or filename.endswith(".") or not _FILENAME_RE.fullmatch(filename):
        return _reject("FILENAME", "Filename contains invalid characters or spacing", filename)
    if filename.split(".")[0].strip().upper() in _WINDOWS_RESERVED:
        return _reject("FILENAME", "Reserved filename", filename)
    if Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        return _reject("FILENAME", f"File type not allowed. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}", filename)
    return None


def validate_file_size(size, max_size: int | None = None) -> str | None:
    if max_size is None:
        limit = MAX_FILE_SIZE
    else:
        if isinstance(max_size, bool) or not isinstance(max_size, int):
            return _reject("SIZE", "Maximum file size must be an integer", max_size)

        if max_size <= 0:
            return _reject("SIZE", "Maximum file size must be positive", max_size)

        if max_size > MAX_FILE_SIZE:
            return _reject("SIZE", "Maximum file size exceeds the server limit", max_size)

        limit = max_size

    if isinstance(size, bool) or not isinstance(size, int):
        return _reject("SIZE", "File size must be an integer", size)

    if size <= 0:
        return _reject("SIZE", "File is empty or size is invalid", size)

    if size > limit:
        return _reject("SIZE", f"File too large (max {limit} bytes)", size)

    return None


def validate_hash_format(file_hash) -> str | None:
    if not isinstance(file_hash, str) or not _SHA256_RE.fullmatch(file_hash.strip()):
        return _reject("HASH", "Invalid SHA-256 hash (expected 64 hex characters)", file_hash)
    return None


def validate_upload(filename, size, expected_hash, max_size: int | None = None) -> str | None:
    return validate_filename(filename) or validate_file_size(size, max_size) or validate_hash_format(expected_hash)


def resolve_safe_path(filename: str, base_dir=SERVER_FILES_DIR) -> Path:
    error = validate_filename(filename)
    if error:
        raise SecurityError(error)
    base = Path(base_dir).resolve()
    try:
        resolved = (base / filename).resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        _reject("PATH", "Path could not be resolved", filename)
        raise SecurityError("Invalid file path") from exc
    if resolved.parent != base:
        _reject("PATH", "Path escapes the storage directory", filename)
        raise SecurityError("Invalid file path")
    return resolved


def get_upload_paths(filename: str, base_dir=SERVER_FILES_DIR) -> tuple[Path, Path]:
    final = resolve_safe_path(filename, base_dir)
    candidate = Path(base_dir).resolve() / filename
    if candidate.is_symlink() or (final.exists() and not final.is_file()):
        _reject("PATH", "Target is not a regular file", filename)
        raise SecurityError("Invalid file path")
    return final, final.with_name(f"{final.name}.{uuid.uuid4().hex[:8]}.part")


class ReceiveLimiter:
    def __init__(self, declared_size: int, max_size: int | None = None) -> None:
        error = validate_file_size(declared_size, max_size)
        if error:
            raise SecurityError(error)
        self.declared_size = declared_size
        self.max_size = MAX_FILE_SIZE if max_size is None else max_size
        self.received = 0

    def add(self, nbytes: int) -> None:
        self.received += nbytes
        if self.received > self.declared_size or self.received > self.max_size:
            _reject("SIZE", f"Received {self.received} bytes, declared {self.declared_size}")
            raise SecurityError("Received more data than declared")

    @property
    def complete(self) -> bool:
        return self.received == self.declared_size

    def finish(self) -> None:
        if not self.complete:
            _reject("SIZE", f"Incomplete transfer: {self.received}/{self.declared_size}")
            raise SecurityError("Incomplete transfer")


def calculate_hash(file_path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    sha = hashlib.sha256()
    with open(file_path, "rb") as file:
        while chunk := file.read(chunk_size):
            sha.update(chunk)
    return sha.hexdigest()


@dataclass(frozen=True)
class IntegrityResult:
    ok: bool
    expected_hash: str | None
    actual_hash: str | None
    error: str | None = None

    def __bool__(self) -> bool:
        return self.ok


def verify_file_integrity(file_path, expected_hash: str,
                          expected_size: int | None = None) -> IntegrityResult:

    if not isinstance(expected_hash, str) or not _SHA256_RE.fullmatch(expected_hash.strip()):
        return IntegrityResult(False, None, None, "Invalid expected SHA-256 format")

    expected = expected_hash.strip().lower()

    # Validate expected file size
    if expected_size is not None:
        if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0:
            return IntegrityResult(False, expected, None, "Invalid expected file size")

    try:
        path = Path(file_path)

        if not path.is_file():
            return IntegrityResult(False, expected, None, "File not found")

        if expected_size is not None and path.stat().st_size != expected_size:
            return IntegrityResult(False, expected, None, "File size does not match declared size")

        actual = calculate_hash(path)

    except (OSError, TypeError):
        return IntegrityResult(False, expected, None, "File could not be read")

    if not hmac.compare_digest(actual, expected):
        security_logger.error(
            "INTEGRITY FAILED: %s (expected=%s actual=%s)",
            repr(str(path))[:80], expected, actual
        )
        return IntegrityResult(False, expected, actual, "Integrity error: SHA-256 mismatch")

    security_logger.info(
        "INTEGRITY OK: %s (sha256=%s)",
        repr(str(path))[:80], actual
    )

    return IntegrityResult(True, expected, actual)
