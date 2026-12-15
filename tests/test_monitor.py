
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.baseline_format import (
    load_authenticated_baseline,
    serialize_authenticated_baseline,
)
from src.integrity import calculate_hash
from src.key_store import KeyFormatError, KeyNotFoundError
from src.monitor import verify_integrity


class TestFileIntegrityMonitor(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.test_folder = Path(self.temp_dir.name) / "test_folder"
        self.test_folder.mkdir()

        self.baseline_file = Path(self.temp_dir.name) / "baseline.json"
        self.key = bytes(range(32))
        key_loader = patch("src.monitor.load_key", return_value=self.key)
        key_loader.start()
        self.addCleanup(key_loader.stop)
        self.addCleanup(self.temp_dir.cleanup)

    def create_baseline(self):
        baseline = {}

        for file_path in self.test_folder.rglob("*"):
            if file_path.is_file():
                relative_path = file_path.relative_to(
                    self.test_folder
                ).as_posix()

                baseline[relative_path] = calculate_hash(file_path)

        self.baseline_file.write_text(
            serialize_authenticated_baseline(baseline, self.key), encoding="utf-8"
        )

    def run_monitor(self):
        with patch("builtins.print") as mocked_print:
            verify_integrity(
                self.test_folder,
                self.baseline_file
            )

        output = "\n".join(
            " ".join(str(arg) for arg in call.args)
            for call in mocked_print.call_args_list
        )

        return output

    # --------------------------------------------------
    # BASIC FILE MONITORING TESTS
    # --------------------------------------------------

    def test_modified_file_detection(self):
        test_file = self.test_folder / "test.txt"
        test_file.write_text("Original content")

        self.create_baseline()

        test_file.write_text("Modified content")

        output = self.run_monitor()

        self.assertIn("[MODIFIED] test.txt", output)

    def test_new_file_detection(self):
        existing_file = self.test_folder / "existing.txt"
        existing_file.write_text("Existing content")

        self.create_baseline()

        new_file = self.test_folder / "new.txt"
        new_file.write_text("New content")

        output = self.run_monitor()

        self.assertIn("[NEW] new.txt", output)

    def test_deleted_file_detection(self):
        test_file = self.test_folder / "deleted.txt"
        test_file.write_text("This file will be deleted")

        self.create_baseline()

        test_file.unlink()

        output = self.run_monitor()

        self.assertIn("[DELETED] deleted.txt", output)

    def test_unchanged_file_detection(self):
        test_file = self.test_folder / "unchanged.txt"
        test_file.write_text("Original content")

        self.create_baseline()

        output = self.run_monitor()

        self.assertIn(
            "No changes detected. Folder integrity verified.",
            output
        )

    def test_path_resolution_errors_are_reported_without_marking_file_deleted(self):
        test_file = self.test_folder / "unresolved.txt"
        test_file.write_text("Original content")
        self.create_baseline()
        original_resolve = Path.resolve

        for error in (OSError("resolve failed"), RuntimeError("resolve failed")):
            with self.subTest(error=type(error).__name__):

                def resolve_with_error(path, *args, **kwargs):
                    if path == test_file:
                        raise error
                    return original_resolve(path, *args, **kwargs)

                with patch.object(
                    Path, "resolve", autospec=True, side_effect=resolve_with_error
                ):
                    output = self.run_monitor()

                self.assertIn("Scan errors: 1", output)
                self.assertIn("[ERROR] unresolved.txt: resolve failed", output)
                self.assertNotIn("[DELETED] unresolved.txt", output)

    # --------------------------------------------------
    # BASELINE VALIDATION TESTS
    # --------------------------------------------------

    def test_missing_baseline(self):
        output = self.run_monitor()

        self.assertIn("Baseline file not found", output)

    def test_invalid_folder(self):
        invalid_folder = self.test_folder / "does_not_exist"

        with patch("builtins.print") as mocked_print:
            verify_integrity(
                invalid_folder,
                self.baseline_file
            )

        output = "\n".join(
            " ".join(str(arg) for arg in call.args)
            for call in mocked_print.call_args_list
        )

        self.assertIn("Invalid folder path", output)

    def test_corrupted_baseline(self):
        self.baseline_file.write_text(
            "{ invalid json content",
            encoding="utf-8"
        )

        output = self.run_monitor()

        self.assertIn("Error loading or authenticating baseline", output)

    def test_invalid_baseline_structure(self):
        with open(self.baseline_file, "w", encoding="utf-8") as file:
            json.dump(["invalid", "baseline", "structure"], file)

        output = self.run_monitor()

        self.assertIn("Error loading or authenticating baseline", output)
        self.assertNotIn("No changes detected", output)

    def test_empty_baseline(self):
        self.baseline_file.write_text(
            serialize_authenticated_baseline({}, self.key), encoding="utf-8"
        )

        output = self.run_monitor()

        self.assertIn("New files: 0", output)
        self.assertIn("Deleted files: 0", output)

    # --------------------------------------------------
    # RECURSIVE DIRECTORY MONITORING TESTS
    # --------------------------------------------------

    def test_nested_modified_file_detection(self):
        nested_folder = self.test_folder / "documents" / "reports"
        nested_folder.mkdir(parents=True)

        nested_file = nested_folder / "report.txt"
        nested_file.write_text("Original report")

        self.create_baseline()

        nested_file.write_text("Modified report")

        relative_path = nested_file.relative_to(
            self.test_folder
        ).as_posix()

        output = self.run_monitor()

        self.assertIn(
            f"[MODIFIED] {relative_path}",
            output
        )

    def test_nested_new_file_detection(self):
        nested_folder = self.test_folder / "documents" / "reports"
        nested_folder.mkdir(parents=True)

        baseline_file = nested_folder / "old_report.txt"
        baseline_file.write_text("Original report")

        self.create_baseline()

        new_file = nested_folder / "new_report.txt"
        new_file.write_text("New report")

        relative_path = new_file.relative_to(
            self.test_folder
        ).as_posix()

        output = self.run_monitor()

        self.assertIn(
            f"[NEW] {relative_path}",
            output
        )

    def test_nested_deleted_file_detection(self):
        nested_folder = self.test_folder / "documents" / "reports"
        nested_folder.mkdir(parents=True)

        nested_file = nested_folder / "old_report.txt"
        nested_file.write_text("Report to be deleted")

        self.create_baseline()

        nested_file.unlink()

        relative_path = nested_file.relative_to(
            self.test_folder
        ).as_posix()

        output = self.run_monitor()

        self.assertIn(
            f"[DELETED] {relative_path}",
            output
        )

    # --------------------------------------------------
    # CROSS-PLATFORM PATH NORMALIZATION TESTS
    # --------------------------------------------------

    def test_baseline_uses_forward_slashes(self):
        nested_folder = self.test_folder / "documents" / "reports"
        nested_folder.mkdir(parents=True)

        nested_file = nested_folder / "report.txt"
        nested_file.write_text("Test report")

        self.create_baseline()

        with open(self.baseline_file, "r", encoding="utf-8") as file:
            baseline = load_authenticated_baseline(file.read(), self.key)

        self.assertIn("documents/reports/report.txt", baseline)

        for filename in baseline:
            self.assertNotIn("\\", filename)

    def test_missing_key_fails_without_success_message(self):
        test_file = self.test_folder / "test.txt"
        test_file.write_text("unchanged")
        self.create_baseline()

        with patch("src.monitor.load_key", side_effect=KeyNotFoundError("missing")):
            output = self.run_monitor()

        self.assertIn("authentication key", output.lower())
        self.assertNotIn("No changes detected", output)

    def test_corrupt_key_fails_without_success_message(self):
        test_file = self.test_folder / "test.txt"
        test_file.write_text("unchanged")
        self.create_baseline()

        with patch("src.monitor.load_key", side_effect=KeyFormatError("corrupt key")):
            output = self.run_monitor()

        self.assertIn("authentication key", output.lower())
        self.assertNotIn("No changes detected", output)

    def test_tampered_baseline_is_rejected_without_success_message(self):
        test_file = self.test_folder / "test.txt"
        test_file.write_text("unchanged")
        self.create_baseline()
        document = json.loads(self.baseline_file.read_text(encoding="utf-8"))
        document["files"]["test.txt"] = "0" * 64
        self.baseline_file.write_text(json.dumps(document), encoding="utf-8")

        output = self.run_monitor()

        self.assertIn("authentication", output.lower())
        self.assertNotIn("No changes detected", output)

    def test_wrong_key_is_rejected_without_success_message(self):
        test_file = self.test_folder / "test.txt"
        test_file.write_text("unchanged")
        self.create_baseline()

        with patch("src.monitor.load_key", return_value=b"x" * 32):
            output = self.run_monitor()

        self.assertIn("authentication", output.lower())
        self.assertNotIn("No changes detected", output)

    def test_legacy_plain_dictionary_baseline_is_rejected(self):
        self.baseline_file.write_text(
            json.dumps({"test.txt": "0" * 64}),
            encoding="utf-8",
        )

        output = self.run_monitor()

        self.assertIn("Error loading or authenticating baseline", output)
        self.assertNotIn("No changes detected", output)

    def test_unsupported_version_is_rejected(self):
        self.baseline_file.write_text(
            serialize_authenticated_baseline({}, self.key), encoding="utf-8"
        )
        document = json.loads(self.baseline_file.read_text(encoding="utf-8"))
        document["version"] = 2
        self.baseline_file.write_text(json.dumps(document), encoding="utf-8")

        output = self.run_monitor()

        self.assertIn("Unsupported baseline version", output)
        self.assertNotIn("No changes detected", output)

    def test_scan_error_does_not_report_inaccessible_file_as_deleted(self):
        private_file = self.test_folder / "private" / "hidden.txt"
        private_file.parent.mkdir()
        private_file.write_text("secret")
        self.create_baseline()

        def walk_with_error(path, onerror):
            onerror(PermissionError("denied", None, str(private_file.parent)))
            yield str(self.test_folder), [], []

        with patch("src.monitor.os.walk", side_effect=walk_with_error):
            output = self.run_monitor()

        self.assertIn("Scan errors:", output)
        self.assertNotIn("[DELETED] private/hidden.txt", output)
        self.assertNotIn("No changes detected", output)


if __name__ == "__main__":
    unittest.main()
