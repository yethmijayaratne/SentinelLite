import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.baseline import create_baseline
from src.integrity import calculate_hash
from src.monitor import verify_integrity


class TestBaselineCreation(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "monitored"
        self.root.mkdir()
        self.output = self.root / "baseline.json"

    def tearDown(self):
        self.temp_dir.cleanup()

    def run_baseline(self, output=None):
        return create_baseline(self.root, self.output if output is None else output)

    def test_successful_baseline_creation(self):
        (self.root / "one.txt").write_text("hello", encoding="utf-8")

        result = self.run_baseline()

        self.assertTrue(result.success)
        self.assertEqual(result.file_count, 1)
        self.assertEqual(result.output_path, self.output.resolve())
        self.assertEqual(result.errors, [])
        self.assertEqual(json.loads(self.output.read_text(encoding="utf-8")), {
            "one.txt": calculate_hash(self.root / "one.txt")
        })

    def test_nested_directory_scanning_and_posix_paths(self):
        nested = self.root / "documents" / "reports"
        nested.mkdir(parents=True)
        (nested / "report.txt").write_text("report", encoding="utf-8")

        result = self.run_baseline()
        baseline = json.loads(self.output.read_text(encoding="utf-8"))

        self.assertTrue(result.success)
        self.assertIn("documents/reports/report.txt", baseline)
        self.assertTrue(all("\\" not in name for name in baseline))

    def test_existing_baseline_is_excluded(self):
        (self.root / "kept.txt").write_text("content", encoding="utf-8")
        self.output.write_text("old baseline", encoding="utf-8")

        result = self.run_baseline()
        baseline = json.loads(self.output.read_text(encoding="utf-8"))

        self.assertTrue(result.success)
        self.assertEqual(result.file_count, 1)
        self.assertNotIn("baseline.json", baseline)
        self.assertIn("kept.txt", baseline)

    def test_new_baseline_is_excluded(self):
        (self.root / "kept.txt").write_text("content", encoding="utf-8")

        result = self.run_baseline()

        self.assertTrue(result.success)
        self.assertEqual(result.file_count, 1)
        self.assertNotIn("baseline.json", json.loads(self.output.read_text()))

    def test_output_outside_monitored_directory(self):
        outside = Path(self.temp_dir.name) / "outside.json"
        (self.root / "inside.txt").write_text("content", encoding="utf-8")

        result = self.run_baseline(outside)

        self.assertTrue(result.success)
        self.assertEqual(result.output_path, outside.resolve())
        self.assertEqual(result.file_count, 1)
        self.assertTrue(outside.is_file())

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

    def test_replacement_is_atomic_and_uses_destination_directory(self):
        (self.root / "file.txt").write_text("content", encoding="utf-8")
        original_replace = __import__("os").replace

        with patch("src.baseline.os.replace", wraps=original_replace) as replace:
            result = self.run_baseline()

        self.assertTrue(result.success)
        replace.assert_called_once()
        temporary_path = Path(replace.call_args.args[0])
        destination_path = Path(replace.call_args.args[1])
        self.assertEqual(temporary_path.parent, self.output.parent)
        self.assertEqual(destination_path, self.output.resolve())
        self.assertFalse(temporary_path.exists())

    def test_json_write_failure_cleans_temp_and_preserves_baseline(self):
        (self.root / "file.txt").write_text("content", encoding="utf-8")
        original = "old contents"
        self.output.write_text(original, encoding="utf-8")

        with patch("src.baseline.json.dump", side_effect=OSError("write failed")):
            result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertIn("Could not write baseline", " ".join(result.errors))
        self.assertEqual(self.output.read_text(encoding="utf-8"), original)
        self.assertEqual(list(self.root.glob(".baseline.json.*.tmp")), [])

    def test_replace_failure_cleans_temp_and_preserves_baseline(self):
        (self.root / "file.txt").write_text("content", encoding="utf-8")
        original = "old contents"
        self.output.write_text(original, encoding="utf-8")

        with patch("src.baseline.os.replace", side_effect=OSError("replace failed")):
            result = self.run_baseline()

        self.assertFalse(result.success)
        self.assertIn("Could not write baseline", " ".join(result.errors))
        self.assertEqual(self.output.read_text(encoding="utf-8"), original)
        self.assertEqual(list(self.root.glob(".baseline.json.*.tmp")), [])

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

        with patch("builtins.print") as mocked_print:
            verify_integrity(self.root, self.output)

        output = "\n".join(str(call.args[0]) for call in mocked_print.call_args_list)
        self.assertNotIn("[NEW] baseline.json", output)
        self.assertIn("No changes detected. Folder integrity verified.", output)


if __name__ == "__main__":
    unittest.main()
