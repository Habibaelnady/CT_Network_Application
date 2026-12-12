
import tempfile
import unittest
from pathlib import Path

from security import (
    validate_username,
    validate_message,
    validate_run_command,
    validate_filename,
    validate_file_size,
    validate_hash_format,
    validate_upload,
    resolve_safe_path,
    SecurityError,
    ReceiveLimiter,
    calculate_hash,
    verify_file_integrity,
    MAX_FILE_SIZE
)


class TestSecurity(unittest.TestCase):

    # 1. Username validation
    def test_username(self):
        self.assertIsNone(validate_username("Mazen"))
        self.assertIsNone(validate_username("user123"))
        self.assertIsNotNone(validate_username("a@b"))
        self.assertIsNotNone(validate_username("ab"))

    # 2. Message validation
    def test_message(self):
        self.assertIsNone(validate_message("Hello everyone"))
        self.assertIsNone(validate_message("How are you?"))
        self.assertIsNotNone(validate_message(""))
        self.assertIsNotNone(validate_message("   "))

    # 3. Server command validation
    def test_server_commands(self):
        self.assertIsNone(validate_run_command("TIME"))
        self.assertIsNone(validate_run_command("HOSTNAME"))
        self.assertIsNotNone(validate_run_command("rm -rf /"))
        self.assertIsNotNone(validate_run_command("DELETE"))

    # 4. Filename validation
    def test_filename(self):
        self.assertIsNone(validate_filename("report.txt"))
        self.assertIsNone(validate_filename("photo.jpg"))
        self.assertIsNotNone(validate_filename("../secret.txt"))
        self.assertIsNotNone(validate_filename("program.exe"))

    # 5. File size validation
    def test_file_size(self):
        self.assertIsNone(validate_file_size(100))
        self.assertIsNone(validate_file_size(1024))
        self.assertIsNotNone(validate_file_size(0))
        self.assertIsNotNone(validate_file_size(MAX_FILE_SIZE + 1))

    # 6. SHA-256 hash format
    def test_hash_format(self):
        valid_hash = "a" * 64

        self.assertIsNone(validate_hash_format(valid_hash))
        self.assertIsNotNone(validate_hash_format("abc"))
        self.assertIsNotNone(validate_hash_format("invalid"))

    # 7. Upload validation
    def test_upload(self):
        valid_hash = "a" * 64

        self.assertIsNone(
            validate_upload("report.txt", 100, valid_hash)
        )

        self.assertIsNotNone(
            validate_upload("../secret.txt", 100, valid_hash)
        )

        self.assertIsNotNone(
            validate_upload("report.txt", 0, valid_hash)
        )

        self.assertIsNotNone(
            validate_upload("report.txt", 100, "wrong")
        )

    # 8. Safe file paths
    def test_safe_path(self):
        with tempfile.TemporaryDirectory() as folder:
            safe_path = resolve_safe_path("report.txt", folder)

            self.assertEqual(
                safe_path,
                Path(folder).resolve() / "report.txt"
            )

            with self.assertRaises(SecurityError):
                resolve_safe_path("../secret.txt", folder)

    # 9. File transfer size limiter
    def test_receive_limiter(self):
        limiter = ReceiveLimiter(10)

        limiter.add(5)
        limiter.add(5)

        self.assertTrue(limiter.complete)
        limiter.finish()

    # 10. File integrity
    def test_file_integrity(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.txt"

            path.write_text("Hello")

            original_hash = calculate_hash(path)

            self.assertTrue(
                verify_file_integrity(path, original_hash)
            )

            path.write_text("Changed")

            self.assertFalse(
                verify_file_integrity(path, original_hash)
            )


if __name__ == "__main__":
    unittest.main()
