"""
security.py - Validation & Security module (owner: Mazen)

Used by server.py (and optionally client.py) to validate everything that
comes from the network before it is used.

Conventions
-----------
* validate_*() functions return ``None`` when the input is valid, or a short
  human-readable error ``str`` when it must be rejected. This matches the
  stubs already present in server.py, e.g.::

      error = validate_filename(name)
      if error:
          send_line(sock, build_message("ERROR", error))

* Error messages never echo client input, so they are safe to send back.
* Functions that build file-system paths or hash files raise ``SecurityError``
  (or a standard exception, documented per function).
* Every rejection is written to the "security" logger (security.log).

Standard library only. Python 3.10+.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Union

try:  # Limits live in config.py, but this module also works on its own.
    import config as _config
except ImportError:  # pragma: no cover
    _config = None

PathLike = Union[str, Path]


def _cfg(name: str, default):
    """Read a setting from config.py, falling back to a safe default."""
    return getattr(_config, name, default)


# --------------------------------------------------------------------------
# Settings (override any of them in config.py)
# --------------------------------------------------------------------------
_BASE_DIR = Path(__file__).resolve().parent

MAX_FILE_SIZE: int = _cfg("MAX_FILE_SIZE", 50 * 1024 * 1024)      # 50 MB
USERNAME_MIN_LENGTH: int = _cfg("USERNAME_MIN_LENGTH", 3)
USERNAME_MAX_LENGTH: int = _cfg("USERNAME_MAX_LENGTH", 20)
MAX_FILENAME_LENGTH: int = _cfg("MAX_FILENAME_LENGTH", 100)
MAX_MESSAGE_LENGTH: int = _cfg("MAX_MESSAGE_LENGTH", 500)
HASH_CHUNK_SIZE: int = _cfg("HASH_CHUNK_SIZE", 64 * 1024)
SERVER_FILES_DIR: Path = Path(_cfg("SERVER_FILES_DIR", _BASE_DIR / "server_files"))
SECURITY_LOG_FILE: Path = Path(_cfg("SECURITY_LOG_FILE", _BASE_DIR / "security.log"))

ALLOWED_EXTENSIONS: frozenset[str] = frozenset(_cfg("ALLOWED_EXTENSIONS", {
    ".txt", ".md", ".csv", ".json",
    ".pdf", ".png", ".jpg", ".jpeg", ".gif",
    ".docx", ".xlsx", ".pptx", ".zip",
}))

# The only commands RUN may execute (allow-list). server.py maps each name to
# a predefined Python function; nothing else is ever executed.
ALLOWED_COMMANDS: frozenset[str] = frozenset(
    {"TIME", "HOSTNAME", "SERVER_INFO", "LIST_FILES"}
)

# Strict patterns. fullmatch() is used everywhere: unlike "$", it does not
# accept a trailing newline ("abc\n").
_USERNAME_RE = re.compile(r"[A-Za-z0-9_]+")
_FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ ()\-]*")
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)

__all__ = [
    "SecurityError", "PathSecurityError", "TransferLimitExceeded",
    "ALLOWED_COMMANDS", "ALLOWED_EXTENSIONS", "MAX_FILE_SIZE",
    "validate_username", "validate_message", "validate_filename",
    "validate_file_size", "validate_hash_format", "validate_upload",
    "validate_run_command", "normalize_command",
    "resolve_safe_path", "get_upload_paths", "ReceiveLimiter",
    "calculate_hash", "verify_file_integrity", "IntegrityResult",
    "setup_security_logging", "security_logger",
]


# --------------------------------------------------------------------------
# Exceptions
# --------------------------------------------------------------------------
class SecurityError(Exception):
    """Base class. ``str(exc)`` is a safe message to send to the client."""


class PathSecurityError(SecurityError):
    """A path would leave the storage directory or is otherwise unsafe."""


class TransferLimitExceeded(SecurityError):
    """More bytes were received than were declared / allowed."""


# --------------------------------------------------------------------------
# Security logging
# --------------------------------------------------------------------------
security_logger = logging.getLogger("security")
security_logger.addHandler(logging.NullHandler())  # silent until configured


def setup_security_logging(log_file: PathLike | None = None,
                           level: int = logging.INFO) -> logging.Logger:
    """Attach a file handler writing to security.log (safe to call twice).

    Records still propagate to the root logger, so with server.py's
    ``logging.basicConfig`` they also appear in server.log and on the console.
    """
    path = Path(log_file or SECURITY_LOG_FILE).resolve()
    for handler in security_logger.handlers:
        if isinstance(handler, logging.FileHandler) and \
                Path(handler.baseFilename) == path:
            return security_logger
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] [%(name)s] %(message)s"))
    security_logger.addHandler(handler)
    security_logger.setLevel(level)
    return security_logger


def _short(value) -> str:
    """repr() escapes newlines/control chars (prevents log injection)."""
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _reject(kind: str, reason: str, value=None) -> str:
    """Log a rejected input and return the reason for the caller."""
    security_logger.warning("REJECTED [%s] %s (input=%s)", kind, reason, _short(value))
    return reason


# --------------------------------------------------------------------------
# A. Username / message validation
# --------------------------------------------------------------------------
def validate_username(username) -> str | None:
    """Rules: str, 3-20 chars, only A-Z a-z 0-9 and underscore."""
    if not isinstance(username, str):
        return _reject("USERNAME", "Username must be a string", username)
    if not username:
        return _reject("USERNAME", "Username cannot be empty", username)
    if len(username) < USERNAME_MIN_LENGTH:
        return _reject("USERNAME",
                       f"Username must be at least {USERNAME_MIN_LENGTH} characters", username)
    if len(username) > USERNAME_MAX_LENGTH:
        return _reject("USERNAME",
                       f"Username must be at most {USERNAME_MAX_LENGTH} characters", username)
    if not _USERNAME_RE.fullmatch(username):
        return _reject("USERNAME",
                       "Username may only contain English letters, numbers and underscores",
                       username)
    return None


def validate_message(text) -> str | None:
    """Rules for MSG / PRIVATE text: str, not blank, <= MAX_MESSAGE_LENGTH,
    no control characters."""
    if not isinstance(text, str):
        return _reject("MESSAGE", "Message must be a string", text)
    if not text.strip():
        return _reject("MESSAGE", "Message cannot be empty", text)
    if len(text) > MAX_MESSAGE_LENGTH:
        return _reject("MESSAGE",
                       f"Message is too long (max {MAX_MESSAGE_LENGTH} characters)", text)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return _reject("MESSAGE", "Message contains control characters", text)
    return None


# --------------------------------------------------------------------------
# B. Command validation (RUN allow-list)
# --------------------------------------------------------------------------
def normalize_command(command) -> str:
    """Strip + upper-case a RUN argument. Returns "" for non-strings."""
    return command.strip().upper() if isinstance(command, str) else ""


def validate_run_command(command) -> str | None:
    """Accept only an exact allow-listed name ("time" is accepted, because
    server.py upper-cases it). Extra arguments, separators, or anything not in
    ALLOWED_COMMANDS is rejected: "TIME now", "TIME;ls", "rm -rf /"."""
    if not isinstance(command, str):
        return _reject("COMMAND", "Command must be a string", command)
    if normalize_command(command) not in ALLOWED_COMMANDS:
        return _reject(
            "COMMAND",
            "Command not allowed. Allowed commands: " + ", ".join(sorted(ALLOWED_COMMANDS)),
            command)
    return None


# --------------------------------------------------------------------------
# C. Filename validation
# --------------------------------------------------------------------------
def validate_filename(filename) -> str | None:
    """A bare file name only: strict character whitelist, allowed extension,
    no path parts, no '..', no Windows reserved names. Never trusts the client:
    this is checked again by resolve_safe_path()."""
    if not isinstance(filename, str):
        return _reject("FILENAME", "Filename must be a string", filename)
    if not filename.strip():
        return _reject("FILENAME", "Filename cannot be empty", filename)
    if len(filename) > MAX_FILENAME_LENGTH:
        return _reject("FILENAME",
                       f"Filename is too long (max {MAX_FILENAME_LENGTH} characters)", filename)
    if "/" in filename or "\\" in filename or ".." in filename:
        return _reject("PATH",
                       "Invalid filename: folders and '..' are not allowed", filename)
    if filename != filename.strip() or filename.endswith("."):
        return _reject("FILENAME",
                       "Filename cannot start/end with a space or end with a dot", filename)
    if not _FILENAME_RE.fullmatch(filename):
        return _reject("FILENAME",
                       "Filename may only contain letters, numbers, spaces and . _ - ( ), "
                       "and must start with a letter or number", filename)
    if filename.split(".")[0].strip().upper() in _WINDOWS_RESERVED:
        return _reject("FILENAME", "Reserved filename", filename)
    if Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        return _reject("FILENAME",
                       "File type not allowed. Allowed types: "
                       + ", ".join(sorted(ALLOWED_EXTENSIONS)), filename)
    return None


# --------------------------------------------------------------------------
# D. File size / hash-format validation
# --------------------------------------------------------------------------
def _format_size(nbytes: int) -> str:
    mb = 1024 * 1024
    return f"{nbytes / mb:g} MB" if nbytes >= mb else f"{nbytes} bytes"


def validate_file_size(size, max_size: int | None = None) -> str | None:
    """Declared size must be an int (not bool), 1 <= size <= max_size.
    Empty (0-byte) uploads are rejected by design."""
    limit = MAX_FILE_SIZE if max_size is None else max_size
    if isinstance(size, bool) or not isinstance(size, int):
        return _reject("SIZE", "File size must be an integer", size)
    if size <= 0:
        return _reject("SIZE", "File is empty or size is invalid", size)
    if size > limit:
        return _reject("SIZE", f"File too large (max {_format_size(limit)})", size)
    return None


def validate_hash_format(file_hash) -> str | None:
    """A SHA-256 hex digest is exactly 64 hex characters."""
    if not isinstance(file_hash, str) or not _SHA256_RE.fullmatch(file_hash.strip()):
        return _reject("HASH", "Invalid SHA-256 hash (expected 64 hex characters)", file_hash)
    return None


def validate_upload(filename, size, expected_hash,
                    max_size: int | None = None) -> str | None:
    """Validate the full UPLOAD metadata (name, size, hash) before READY is sent."""
    return (validate_filename(filename)
            or validate_file_size(size, max_size)
            or validate_hash_format(expected_hash))


# --------------------------------------------------------------------------
# F. Safe file storage
# --------------------------------------------------------------------------
def _base_dir(base_dir: PathLike | None) -> Path:
    return Path(base_dir if base_dir is not None else SERVER_FILES_DIR).resolve()


def resolve_safe_path(filename: str, base_dir: PathLike | None = None) -> Path:
    """Return the absolute path of ``filename`` inside the storage directory.

    Raises:
        SecurityError: the filename fails validate_filename().
        PathSecurityError: the resolved path is not directly inside base_dir
            (traversal, absolute path, or a symlink pointing elsewhere).
    """
    error = validate_filename(filename)
    if error:
        raise SecurityError(error)
    base = _base_dir(base_dir)
    try:
        resolved = (base / filename).resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        _reject("PATH", "Path could not be resolved", filename)
        raise PathSecurityError("Invalid file path") from exc
    if resolved.parent != base:
        _reject("PATH", "Path escapes the storage directory", filename)
        raise PathSecurityError("Invalid file path")
    return resolved


def get_upload_paths(filename: str, base_dir: PathLike | None = None,
                     overwrite: bool = True) -> tuple[Path, Path]:
    """Return ``(final_path, temp_path)`` for an upload.

    The temp path ends in ``.part`` and contains a random id, so two clients
    uploading the same name never write to the same temp file. The caller
    writes to temp_path, verifies the hash, then ``os.replace(temp, final)``.

    Raises:
        SecurityError / PathSecurityError: unsafe name or path.
        FileExistsError: file exists and ``overwrite`` is False.
    """
    final = resolve_safe_path(filename, base_dir)
    candidate = _base_dir(base_dir) / filename
    if candidate.is_symlink() or (final.exists() and not final.is_file()):
        _reject("PATH", "Target is not a regular file", filename)
        raise PathSecurityError("Invalid file path")
    if final.exists() and not overwrite:
        _reject("PATH", "File already exists (overwrite disabled)", filename)
        raise FileExistsError("File already exists")
    temp = final.with_name(f"{final.name}.{uuid.uuid4().hex[:8]}.part")
    return final, temp


# --------------------------------------------------------------------------
# D (cont.). Enforce limits on bytes actually received
# --------------------------------------------------------------------------
class ReceiveLimiter:
    """Counts received bytes and stops a transfer that exceeds what was declared
    (or MAX_FILE_SIZE). The client's declared size is never trusted blindly.

        limiter = ReceiveLimiter(size)          # SecurityError if size invalid
        for chunk in reader.read_chunks(size):
            limiter.add(len(chunk))             # TransferLimitExceeded if too much
            file.write(chunk)
        limiter.finish()                        # SecurityError if incomplete
    """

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
            _reject("SIZE", f"Received {self.received} bytes, declared "
                            f"{self.declared_size}, limit {self.max_size}")
            raise TransferLimitExceeded("Received more data than declared")

    @property
    def complete(self) -> bool:
        return self.received == self.declared_size

    def finish(self) -> None:
        if not self.complete:
            _reject("SIZE", f"Incomplete transfer: {self.received}/{self.declared_size}")
            raise SecurityError("Incomplete transfer")


# --------------------------------------------------------------------------
# E. SHA-256
# --------------------------------------------------------------------------
def calculate_hash(file_path: PathLike, chunk_size: int | None = None) -> str:
    """SHA-256 hex digest (lower-case) of a file, read in chunks.

    Raises:
        TypeError: file_path is not str/Path.
        ValueError: chunk_size is not a positive int.
        OSError (FileNotFoundError, IsADirectoryError, PermissionError...).
    """
    if not isinstance(file_path, (str, Path)):
        raise TypeError("file_path must be a str or Path")
    size = HASH_CHUNK_SIZE if chunk_size is None else chunk_size
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise ValueError("chunk_size must be a positive integer")
    sha = hashlib.sha256()
    with open(file_path, "rb") as file:
        while chunk := file.read(size):
            sha.update(chunk)
    return sha.hexdigest()


@dataclass(frozen=True)
class IntegrityResult:
    """Outcome of verify_file_integrity(). ``bool(result)`` is ``result.ok``."""
    ok: bool
    expected_hash: str | None
    actual_hash: str | None
    error: str | None = None

    def __bool__(self) -> bool:
        return self.ok


def _integrity_failed(expected, actual, error: str, path) -> IntegrityResult:
    security_logger.error("INTEGRITY FAILED: %s (file=%s expected=%s actual=%s)",
                          error, _short(str(path)), expected, actual)
    return IntegrityResult(False, expected, actual, error)


def verify_file_integrity(file_path: PathLike, expected_hash: str,
                          expected_size: int | None = None) -> IntegrityResult:
    """Hash the file on disk and compare with the hash the client declared.

    Never raises for expected problems (missing file, bad hash text, wrong
    size, unreadable file): it returns ``IntegrityResult(ok=False, error=...)``.
    The transfer is verified only when ``result.ok`` is True.
    """
    if not isinstance(expected_hash, str) or not _SHA256_RE.fullmatch(expected_hash.strip()):
        return _integrity_failed(None, None, "Invalid expected SHA-256 format", file_path)
    expected = expected_hash.strip().lower()
    try:
        path = Path(file_path)
        if not path.is_file():
            return _integrity_failed(expected, None, "File not found", file_path)
        if expected_size is not None and path.stat().st_size != expected_size:
            return _integrity_failed(expected, None,
                                     "File size does not match declared size", file_path)
        actual = calculate_hash(path)
    except (OSError, TypeError):
        return _integrity_failed(expected, None, "File could not be read", file_path)
    if not hmac.compare_digest(actual, expected):
        return _integrity_failed(expected, actual, "Integrity error: SHA-256 mismatch", file_path)
    security_logger.info("INTEGRITY OK: %s (sha256=%s)", _short(str(file_path)), actual)
    return IntegrityResult(True, expected, actual)
