import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.baseline import (
    AtomicWriteError,
    _atomic_write_posix,
    create_baseline,
)
from src.baseline_format import BaselineFormatError, load_authenticated_baseline
from src.integrity import calculate_hash
from src.key_store import KeyFormatError, KeyNotFoundError
from src.monitor import verify_integrity


def mocked_atomic_write_for_portable_tests(destination, serialized_baseline):
    """Test double for scanning/authentication tests where production writing is unavailable."""
    destination = Path(destination)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".tmp",
        dir=destination.parent,
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as temporary_file:
            descriptor = None
            temporary_file.write(serialized_baseline)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.replace(temporary_path, destination)
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        if temporary_path.exists():
            temporary_path.unlink()
        raise


class TestBaselineCreation(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "monitored"
        self.root.mkdir()
        self.output = self.root / "baseline.json"
        self.key = bytes(range(32))
        key_loader = patch("src.baseline.load_key", return_value=self.key)
        key_loader.start()
        self.addCleanup(key_loader.stop)
        if os.name == "nt":
            atomic_writer = patch(
                "src.baseline._atomic_write_baseline",
                side_effect=mocked_atomic_write_for_portable_tests,
            )
            atomic_writer.start()
            self.addCleanup(atomic_writer.stop)
        self.addCleanup(self.temp_dir.cleanup)

    def run_baseline(self, output=None):
        return create_baseline(self.root, self.output if output is None else output)

    def read_baseline(self, output=None):
        baseline_path = self.output if output is None else output
        return load_authenticated_baseline(
            baseline_path.read_text(encoding="utf-8"), self.key
        )

    def test_successful_baseline_creation(self):
        (self.root / "one.txt").write_text("hello", encoding="utf-8")

        result = self.run_baseline()

        self.assertTrue(result.success)
        self.assertEqual(result.file_count, 1)
        self.assertEqual(result.output_path, self.output.resolve())
        self.assertEqual(result.errors, [])
        self.assertEqual(self.read_baseline(), {
            "one.txt": calculate_hash(self.root / "one.txt")
        })

    def test_nested_directory_scanning_and_posix_paths(self):
        nested = self.root / "documents" / "reports"
        nested.mkdir(parents=True)
        (nested / "report.txt").write_text("report", encoding="utf-8")

        result = self.run_baseline()
        baseline = self.read_baseline()

        self.assertTrue(result.success)
        self.assertIn("documents/reports/report.txt", baseline)
        self.assertTrue(all("\\" not in name for name in baseline))

    def test_existing_baseline_is_excluded(self):
        (self.root / "kept.txt").write_text("content", encoding="utf-8")
        self.output.write_text("old baseline", encoding="utf-8")

        result = self.run_baseline()
        baseline = self.read_baseline()

        self.assertTrue(result.success)
        self.assertEqual(result.file_count, 1)
        self.assertNotIn("baseline.json", baseline)
        self.assertIn("kept.txt", baseline)

    def test_new_baseline_is_excluded(self):
        (self.root / "kept.txt").write_text("content", encoding="utf-8")

        result = self.run_baseline()

        self.assertTrue(result.success)
        self.assertEqual(result.file_count, 1)
        self.assertNotIn("baseline.json", self.read_baseline())

    def test_output_outside_monitored_directory(self):
        outside = Path(self.temp_dir.name) / "outside.json"
        (self.root / "inside.txt").write_text("content", encoding="utf-8")

        result = self.run_baseline(outside)

        self.assertTrue(result.success)
        self.assertEqual(result.output_path, outside.resolve())
        self.assertEqual(result.file_count, 1)
        self.assertTrue(outside.is_file())
        self.assertEqual(self.read_baseline(outside), {
            "inside.txt": calculate_hash(self.root / "inside.txt")
        })

    def test_missing_key_fails_without_replacing_existing_baseline(self):
        original = "preserve this baseline"
        self.output.write_text(original, encoding="utf-8")
        with patch("src.baseline.load_key", side_effect=KeyNotFoundError("missing")):
            result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertTrue(any("authentication key" in error.lower() for error in result.errors))
        self.assertEqual(self.output.read_text(encoding="utf-8"), original)
        self.assertNotIn(self.key.hex(), "\n".join(result.errors))

    def test_corrupt_key_fails_without_replacing_existing_baseline(self):
        original = "preserve this baseline"
        self.output.write_text(original, encoding="utf-8")
        with patch("src.baseline.load_key", side_effect=KeyFormatError("corrupt key")):
            result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertTrue(result.errors)
        self.assertEqual(self.output.read_text(encoding="utf-8"), original)

    def test_invalid_portable_path_fails_without_replacing_existing_baseline(self):
        original = "preserve this baseline"
        self.output.write_text(original, encoding="utf-8")
        invalid_name = "bad:name.txt"
        original_resolve = Path.resolve

        def resolve_fake_entry(path, *args, **kwargs):
            if path.name == invalid_name:
                return path.absolute()
            return original_resolve(path, *args, **kwargs)

        with patch(
            "src.baseline.os.walk",
            return_value=[(str(self.root), [], [invalid_name])],
        ):
            with patch("src.baseline.calculate_hash", return_value="0" * 64):
                with patch.object(
                    Path, "resolve", autospec=True, side_effect=resolve_fake_entry
                ):
                    result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertTrue(any("serialize" in error.lower() for error in result.errors))
        self.assertEqual(self.output.read_text(encoding="utf-8"), original)

    def test_hashing_permission_error_makes_scan_incomplete(self):
        file_path = self.root / "locked.txt"
        file_path.write_text("content", encoding="utf-8")
        self.output.write_text("preserve me", encoding="utf-8")

        with patch("src.baseline.calculate_hash", side_effect=PermissionError("denied")):
            result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertEqual(result.file_count, 0)
        self.assertIn("Could not scan locked.txt", " ".join(result.errors))
        self.assertEqual(self.output.read_text(encoding="utf-8"), "preserve me")

    def test_directory_traversal_error_makes_scan_incomplete(self):
        file_path = self.root / "visible.txt"
        file_path.write_text("content", encoding="utf-8")
        inaccessible = self.root / "private"
        self.output.write_text("preserve me", encoding="utf-8")

        def walk_with_error(path, topdown, onerror, followlinks):
            onerror(PermissionError("denied", None, str(inaccessible)))
            yield str(self.root), [], [file_path.name]

        with patch("src.baseline.os.walk", side_effect=walk_with_error):
            result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertTrue(any("Could not traverse private" in error for error in result.errors))
        self.assertEqual(self.output.read_text(encoding="utf-8"), "preserve me")

    def test_incomplete_scan_preserves_existing_baseline(self):
        (self.root / "locked.txt").write_text("content", encoding="utf-8")
        original = '{"trusted": "old"}'
        self.output.write_text(original, encoding="utf-8")

        with patch("src.baseline.calculate_hash", side_effect=OSError("read failed")):
            result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertEqual(self.output.read_text(encoding="utf-8"), original)

    @unittest.skipUnless(os.name == "posix", "POSIX production-writer test")
    def test_production_posix_writer_replaces_atomically_relative_to_parent_fd(self):
        destination = self.root / "baseline.json"
        destination.write_text("old baseline", encoding="utf-8")
        original_replace = os.replace

        with patch("src.baseline.os.replace", wraps=original_replace) as replace:
            from src.baseline import _atomic_write_posix
            _atomic_write_posix(destination, '{"new":"baseline"}')

        replace.assert_called_once()
        source_name, destination_name = replace.call_args.args
        self.assertTrue(source_name.endswith(".tmp"))
        self.assertEqual(destination_name, destination.name)
        self.assertEqual(
            replace.call_args.kwargs["src_dir_fd"],
            replace.call_args.kwargs["dst_dir_fd"],
        )
        self.assertFalse(any(self.root.glob(".baseline.json.*.tmp")))
        self.assertEqual(destination.read_text(encoding="utf-8"), '{"new":"baseline"}')

    @unittest.skipUnless(os.name == "posix", "POSIX production-writer test")
    def test_production_posix_writer_write_failure_cleans_temp_and_preserves_baseline(self):
        original = "old contents"
        self.output.write_text(original, encoding="utf-8")

        with patch("src.baseline.os.fdopen", side_effect=OSError("write failed")):
            with self.assertRaises(AtomicWriteError):
                _atomic_write_posix(self.output, '{"new":"baseline"}')

        self.assertEqual(self.output.read_text(encoding="utf-8"), original)
        self.assertEqual(list(self.root.glob(".baseline.json.*.tmp")), [])

    def test_serialization_failure_preserves_existing_baseline(self):
        (self.root / "file.txt").write_text("content", encoding="utf-8")
        original = "old contents"
        self.output.write_text(original, encoding="utf-8")

        with patch(
            "src.baseline.serialize_authenticated_baseline",
            side_effect=BaselineFormatError("invalid path mapping"),
        ):
            result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertTrue(result.errors)
        self.assertEqual(self.output.read_text(encoding="utf-8"), original)

    @unittest.skipUnless(os.name == "posix", "POSIX production-writer test")
    def test_production_posix_writer_replace_failure_cleans_temp_and_preserves_baseline(self):
        original = "old contents"
        self.output.write_text(original, encoding="utf-8")

        with patch("src.baseline.os.replace", side_effect=OSError("replace failed")):
            with self.assertRaises(AtomicWriteError):
                _atomic_write_posix(self.output, '{"new":"baseline"}')

        self.assertEqual(self.output.read_text(encoding="utf-8"), original)
        self.assertEqual(list(self.root.glob(".baseline.json.*.tmp")), [])

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor-relative test")
    def test_parent_directory_symlink_is_rejected_by_descriptor_writer(self):
        target = Path(self.temp_dir.name) / "target"
        target.mkdir()
        linked_parent = Path(self.temp_dir.name) / "linked-parent"
        try:
            linked_parent.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlinks unavailable: {error}")

        destination = linked_parent / "baseline.json"
        with self.assertRaises(AtomicWriteError):
            _atomic_write_posix(destination, '{"authenticated":true}')
        self.assertFalse((target / "baseline.json").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor-relative test")
    def test_destination_symlink_is_rejected_by_descriptor_writer(self):
        target = Path(self.temp_dir.name) / "target.json"
        target.write_text("preserve", encoding="utf-8")
        linked_destination = self.root / "baseline.json"
        try:
            linked_destination.symlink_to(target)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlinks unavailable: {error}")

        with self.assertRaises(AtomicWriteError):
            _atomic_write_posix(linked_destination, '{"authenticated":true}')
        self.assertEqual(target.read_text(encoding="utf-8"), "preserve")

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor-relative test")
    def test_destination_symlink_substitution_does_not_modify_symlink_target(self):
        target = Path(self.temp_dir.name) / "target.json"
        target.write_text("preserve", encoding="utf-8")
        original_replace = os.replace

        def substitute_before_replace(source, destination, **kwargs):
            self.output.symlink_to(target)
            return original_replace(source, destination, **kwargs)

        with patch("src.baseline.os.replace", side_effect=substitute_before_replace):
            _atomic_write_posix(self.output, '{"authenticated":true}')

        self.assertEqual(target.read_text(encoding="utf-8"), "preserve")
        self.assertFalse(self.output.is_symlink())
        self.assertEqual(self.output.read_text(encoding="utf-8"), '{"authenticated":true}')

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor-relative test")
    def test_parent_substitution_keeps_operations_in_opened_directory(self):
        moved_parent = Path(self.temp_dir.name) / "moved-parent"
        substitute_parent = Path(self.temp_dir.name) / "substitute-parent"
        substitute_parent.mkdir()
        original_open = os.open
        substituted = False

        def open_then_substitute(path, flags, *args, **kwargs):
            nonlocal substituted
            descriptor = original_open(path, flags, *args, **kwargs)
            if (
                not substituted
                and kwargs.get("dir_fd") is not None
                and path == self.root.name
                and flags & getattr(os, "O_DIRECTORY", 0)
            ):
                os.rename(self.root, moved_parent)
                self.root.symlink_to(substitute_parent, target_is_directory=True)
                substituted = True
            return descriptor

        with patch("src.baseline.os.open", side_effect=open_then_substitute):
            _atomic_write_posix(self.output, '{"retained":"directory"}')

        self.assertTrue(substituted)
        self.assertEqual(
            (moved_parent / "baseline.json").read_text(encoding="utf-8"),
            '{"retained":"directory"}',
        )
        self.assertFalse((substitute_parent / "baseline.json").exists())

    def test_windows_descriptor_writer_is_fail_closed(self):
        if os.name != "nt":
            self.skipTest("Windows-specific fail-closed behavior")
        with patch("src.baseline._reject_windows_reparse_components"):
            with self.assertRaises(AtomicWriteError):
                from src.baseline import _atomic_write_windows
                _atomic_write_windows(self.output, '{"authenticated":true}')
        self.assertEqual(list(self.root.glob(".baseline.json.*.tmp")), [])

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor-relative test")
    def test_missing_posix_descriptor_relative_features_fail_closed(self):
        with patch.object(os, "supports_dir_fd", set()):
            with self.assertRaises(AtomicWriteError):
                _atomic_write_posix(self.output, '{"authenticated":true}')

    def test_invalid_input_paths_return_failure(self):
        missing = self.root / "missing"
        result = create_baseline(missing, self.output)
        self.assertFalse(result.success)
        self.assertTrue(result.errors)

        file_path = self.root / "not-a-directory.txt"
        file_path.write_text("file", encoding="utf-8")
        result = create_baseline(file_path, self.output)
        self.assertFalse(result.success)
        self.assertTrue(result.errors)

        result = create_baseline(None, self.output)
        self.assertFalse(result.success)
        self.assertTrue(result.errors)

    def test_symbolic_link_entries_are_reported_when_supported(self):
        target = self.root / "target.txt"
        target.write_text("target", encoding="utf-8")
        linked_file = self.root / "linked.txt"
        linked_directory = self.root / "linked-directory"
        try:
            linked_file.symlink_to(target)
            linked_directory.symlink_to(self.root, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symbolic links are unavailable: {error}")

        result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertTrue(any("Unsupported symbolic link" in error for error in result.errors))
        self.assertFalse(self.output.exists())

    def test_symbolic_link_output_path_is_rejected_when_supported(self):
        target = Path(self.temp_dir.name) / "target.json"
        target.write_text("keep", encoding="utf-8")
        linked_output = Path(self.temp_dir.name) / "linked-baseline.json"
        try:
            linked_output.symlink_to(target)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symbolic links are unavailable: {error}")

        result = create_baseline(self.root, linked_output)

        self.assertFalse(result.success)
        self.assertTrue(any("symbolic link" in error.lower() for error in result.errors))
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_baseline_inside_monitored_directory_is_not_reported_as_new(self):
        (self.root / "existing.txt").write_text("content", encoding="utf-8")
        result = self.run_baseline()
        self.assertTrue(result.success)

        with patch("src.monitor.load_key", return_value=self.key):
            with patch("builtins.print") as mocked_print:
                verify_integrity(self.root, self.output)

        output = "\n".join(str(call.args[0]) for call in mocked_print.call_args_list)
        self.assertNotIn("[NEW] baseline.json", output)
        self.assertIn("No changes detected. Folder integrity verified.", output)


if __name__ == "__main__":
    unittest.main()
