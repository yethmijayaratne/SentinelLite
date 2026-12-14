import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import key_store
from src.key_store import (
    KEY_LENGTH,
    KeyAlreadyExistsError,
    KeyFormatError,
    KeyNotFoundError,
    KeyPermissionError,
    KeyProtectionError,
    initialize_key,
    load_key,
)


class TestKeyStore(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = Path(self.temp_dir.name) / "key-store"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_windows_default_key_location_uses_local_appdata(self):
        if os.name != "nt":
            self.skipTest("Windows-specific default key location")
        fake_local_app_data = Path(self.temp_dir.name) / "local-app-data"
        with patch.dict(os.environ, {"LOCALAPPDATA": str(fake_local_app_data)}):
            self.assertEqual(
                key_store.get_key_path(),
                fake_local_app_data / "SentinelLite" / "baseline-key.dpapi",
            )
        self.assertFalse(fake_local_app_data.exists())

    def test_key_generation_uses_secrets_and_exactly_32_bytes(self):
        expected = b"k" * 32
        with patch("src.key_store.secrets.token_bytes", return_value=expected) as generate:
            self.assertEqual(key_store._generate_key(), expected)
        generate.assert_called_once_with(32)

    def test_initialize_then_load_returns_original_key(self):
        key = initialize_key(self.storage)
        self.assertEqual(len(key), KEY_LENGTH)
        self.assertEqual(load_key(self.storage), key)
        path = key_store.get_key_path(self.storage)
        self.assertTrue(path.is_file())
        if os.name != "nt":
            self.assertEqual(self.storage.stat().st_mode & 0o777, 0o700)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        else:
            self.assertNotEqual(path.read_bytes(), key)

    def test_initialization_refuses_to_replace_existing_key(self):
        key = initialize_key(self.storage)
        path = key_store.get_key_path(self.storage)
        previous = path.read_bytes()
        with patch("src.key_store.secrets.token_bytes") as generate:
            with self.assertRaises(KeyAlreadyExistsError):
                initialize_key(self.storage)
        generate.assert_not_called()
        self.assertEqual(path.read_bytes(), previous)
        self.assertEqual(load_key(self.storage), key)

    def test_missing_key_fails_without_generating_a_replacement(self):
        with patch("src.key_store.secrets.token_bytes") as generate:
            with self.assertRaises(KeyNotFoundError):
                load_key(self.storage)
        generate.assert_not_called()

    def test_malformed_key_is_rejected(self):
        initialize_key(self.storage)
        path = key_store.get_key_path(self.storage)
        if os.name == "nt":
            with patch("src.key_store._read_protected_file", return_value=b"bad"):
                with patch("src.key_store._unprotect_dpapi", return_value=b"short"):
                    with self.assertRaises(KeyFormatError):
                        load_key(self.storage)
        else:
            path.write_bytes(b"short")
            with self.assertRaises(KeyFormatError):
                load_key(self.storage)

    def test_posix_rejects_permissive_directory(self):
        if os.name == "nt":
            self.skipTest("POSIX permission modes are not enforced on Windows")
        initialize_key(self.storage)
        os.chmod(self.storage, 0o755)
        with self.assertRaises(KeyPermissionError):
            load_key(self.storage)

    def test_posix_rejects_permissive_key_file(self):
        if os.name == "nt":
            self.skipTest("POSIX permission modes are not enforced on Windows")
        initialize_key(self.storage)
        os.chmod(key_store.get_key_path(self.storage), 0o644)
        with self.assertRaises(KeyPermissionError):
            load_key(self.storage)

    def test_posix_exclusive_create_race_does_not_replace_key(self):
        if os.name == "nt":
            self.skipTest("POSIX O_EXCL behavior test")
        self.storage.mkdir(mode=0o700)
        path = key_store.get_key_path(self.storage)
        path.write_bytes(b"existing")
        os.chmod(path, 0o600)
        with self.assertRaises(KeyAlreadyExistsError):
            key_store._initialize_posix(path, b"n" * KEY_LENGTH)
        self.assertEqual(path.read_bytes(), b"existing")

    def test_symlink_storage_is_rejected_when_supported(self):
        if os.name == "nt":
            self.skipTest("Windows symlink creation may require elevated privileges")
        target = Path(self.temp_dir.name) / "target"
        target.mkdir()
        link = Path(self.temp_dir.name) / "linked"
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlinks unavailable: {error}")
        with self.assertRaises(KeyPermissionError):
            initialize_key(link)

    def test_existing_symlink_key_is_rejected_when_supported(self):
        if os.name == "nt":
            self.skipTest("Windows symlink creation may require elevated privileges")
        self.storage.mkdir(mode=0o700)
        target = Path(self.temp_dir.name) / "existing-key"
        target.write_bytes(b"do not replace")
        os.chmod(target, 0o600)
        key_path = key_store.get_key_path(self.storage)
        try:
            key_path.symlink_to(target)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlinks unavailable: {error}")
        with self.assertRaises(KeyPermissionError):
            initialize_key(self.storage)
        self.assertEqual(target.read_bytes(), b"do not replace")

    def test_windows_initialization_uses_dpapi_acl_and_exclusive_file_creation(self):
        path = self.storage / "baseline-key.dpapi"
        self.storage.mkdir(mode=0o700)
        key = b"w" * KEY_LENGTH
        with patch("src.key_store._protect_dpapi", return_value=b"protected") as protect, \
             patch("src.key_store._secure_windows_acl") as secure, \
             patch("src.key_store._verify_windows_acl") as verify:
            key_store._initialize_windows(path, key)
        protect.assert_called_once_with(key)
        secure.assert_called_once_with(path, directory=False)
        verify.assert_called_once_with(path, directory=False)
        self.assertEqual(path.read_bytes(), b"protected")

    def test_windows_loading_verifies_permissions_and_decrypts(self):
        path = self.storage / "baseline-key.dpapi"
        self.storage.mkdir(mode=0o700)
        path.write_bytes(b"protected")
        key = b"d" * KEY_LENGTH
        with patch("src.key_store._verify_windows_acl") as verify, \
             patch("src.key_store._read_protected_file", return_value=b"protected"), \
             patch("src.key_store._unprotect_dpapi", return_value=key) as unprotect:
            result = key_store._load_windows_path(path)
        self.assertEqual(result, key)
        self.assertEqual(verify.call_count, 2)
        unprotect.assert_called_once_with(b"protected")

    def test_windows_acl_failure_cleans_up_incomplete_file(self):
        path = self.storage / "baseline-key.dpapi"
        self.storage.mkdir(mode=0o700)
        with patch("src.key_store._protect_dpapi", return_value=b"protected"), \
             patch("src.key_store._secure_windows_acl", side_effect=KeyPermissionError("denied")):
            with self.assertRaises(KeyPermissionError):
                key_store._initialize_windows(path, b"w" * KEY_LENGTH)
        self.assertFalse(path.exists())

    def test_windows_dpapi_failure_does_not_create_file(self):
        path = self.storage / "baseline-key.dpapi"
        self.storage.mkdir(mode=0o700)
        with patch("src.key_store._protect_dpapi", side_effect=KeyProtectionError("DPAPI failed")):
            with self.assertRaises(KeyProtectionError):
                key_store._initialize_windows(path, b"w" * KEY_LENGTH)
        self.assertFalse(path.exists())

    def test_windows_corrupt_dpapi_blob_fails_closed(self):
        path = self.storage / "baseline-key.dpapi"
        self.storage.mkdir(mode=0o700)
        path.write_bytes(b"corrupt-protected-data")
        with patch("src.key_store._verify_windows_acl"):
            with patch("src.key_store._read_protected_file", return_value=b"corrupt"):
                with patch("src.key_store._unprotect_dpapi", side_effect=KeyProtectionError("DPAPI rejected blob")):
                    with self.assertRaises(KeyProtectionError):
                        key_store._load_windows_path(path)

    def test_windows_permission_failure_during_load_fails_closed(self):
        path = self.storage / "baseline-key.dpapi"
        self.storage.mkdir(mode=0o700)
        path.write_bytes(b"protected")
        with patch("src.key_store._verify_windows_acl", side_effect=KeyPermissionError("unsafe ACL")):
            with self.assertRaises(KeyPermissionError):
                key_store._load_windows_path(path)


if __name__ == "__main__":
    unittest.main()
