
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.monitor import verify_integrity


class TestFileIntegrityMonitor(unittest.TestCase):

    def setUp(self):
        # Create a temporary directory for each test
        self.temp_dir = tempfile.TemporaryDirectory()

        self.test_folder = Path(self.temp_dir.name) / "test_files"
        self.test_folder.mkdir()

        self.baseline_file = Path(self.temp_dir.name) / "baseline.json"

        # Create a sample file
        self.sample_file = self.test_folder / "sample.txt"
        self.sample_file.write_text(
            "Original content",
            encoding="utf-8"
        )

        # Create baseline using the original file hash
        baseline = {
            "sample.txt": self.calculate_test_hash(self.sample_file)
        }

        self.save_baseline(baseline)

    def tearDown(self):
        # Clean up temporary files after each test
        self.temp_dir.cleanup()

    def calculate_test_hash(self, file_path):
        import hashlib

        sha256 = hashlib.sha256()
        sha256.update(file_path.read_bytes())

        return sha256.hexdigest()

    def save_baseline(self, baseline):
        with open(self.baseline_file, "w", encoding="utf-8") as file:
            json.dump(baseline, file)

    def run_monitor(self):
        with patch("builtins.print") as mock_print:
            verify_integrity(
                self.test_folder,
                self.baseline_file
            )

        return "\n".join(
            str(call.args[0])
            for call in mock_print.call_args_list
            if call.args
        )

    # Test 1: Modified file detection
    def test_modified_file_detection(self):
        self.sample_file.write_text(
            "Modified content",
            encoding="utf-8"
        )

        output = self.run_monitor()

        self.assertIn("[MODIFIED] sample.txt", output)

    # Test 2: New file detection
    def test_new_file_detection(self):
        new_file = self.test_folder / "newfile.txt"
        new_file.write_text("New content", encoding="utf-8")

        output = self.run_monitor()

        self.assertIn("[NEW] newfile.txt", output)

    # Test 3: Deleted file detection
    def test_deleted_file_detection(self):
        self.sample_file.unlink()

        output = self.run_monitor()

        self.assertIn("[DELETED] sample.txt", output)

    # Test 4: Unchanged file detection
    def test_unchanged_file_detection(self):
        output = self.run_monitor()

        self.assertIn("No changes detected", output)

    # Test 5: Missing baseline handling
    def test_missing_baseline(self):
        self.baseline_file.unlink()

        output = self.run_monitor()

        self.assertIn("Baseline file not found", output)

    # Test 6: Invalid folder handling
    def test_invalid_folder(self):
        invalid_folder = self.test_folder / "missing"

        with patch("builtins.print") as mock_print:
            verify_integrity(invalid_folder, self.baseline_file)

        messages = " ".join(
            str(call.args[0])
            for call in mock_print.call_args_list
            if call.args
        )

        self.assertIn("Invalid folder path", messages)

    # Test 7: Corrupted baseline handling
    def test_corrupted_baseline(self):
        self.baseline_file.write_text(
            "{ invalid json",
            encoding="utf-8"
        )

        output = self.run_monitor()

        self.assertIn("Error loading baseline", output)

    # Test 8: Invalid baseline structure
    def test_invalid_baseline_structure(self):
        self.baseline_file.write_text(
            '["invalid", "baseline"]',
            encoding="utf-8"
        )

        output = self.run_monitor()

        self.assertIn("Invalid baseline format", output)

    # Test 9: Empty baseline handling
    def test_empty_baseline(self):
        self.save_baseline({})

        output = self.run_monitor()

        self.assertIn("[NEW] sample.txt", output)



    # Test 10: Modified file inside nested directory
    def test_nested_modified_file_detection(self):
        nested_folder = self.test_folder / "documents" / "reports"
        nested_folder.mkdir(parents=True)

        nested_file = nested_folder / "report.txt"
        nested_file.write_text("Original report", encoding="utf-8")

        relative_path = str(nested_file.relative_to(self.test_folder))

        baseline = {
            relative_path: self.calculate_test_hash(nested_file)
        }
        self.save_baseline(baseline)

        nested_file.write_text("Updated report", encoding="utf-8")

        output = self.run_monitor()

        self.assertIn(f"[MODIFIED] {relative_path}", output)

 

    # Test 11: New file inside nested directory
    def test_nested_new_file_detection(self):
        nested_folder = self.test_folder / "documents" / "reports"
        nested_folder.mkdir(parents=True)

        new_file = nested_folder / "new_report.txt"
        new_file.write_text("New report", encoding="utf-8")

        output = self.run_monitor()

        self.assertIn(
            "[NEW] documents\\reports\\new_report.txt",
            output
        )


    # Test 12: Deleted file inside nested directory
    def test_nested_deleted_file_detection(self):
        nested_folder = self.test_folder / "documents" / "reports"
        nested_folder.mkdir(parents=True)

        nested_file = nested_folder / "old_report.txt"
        nested_file.write_text("Old report", encoding="utf-8")

        relative_path = str(nested_file.relative_to(self.test_folder))

        baseline = {
            relative_path: self.calculate_test_hash(nested_file)
        }
        self.save_baseline(baseline)

        nested_file.unlink()

        output = self.run_monitor()

        self.assertIn(f"[DELETED] {relative_path}", output)




if __name__ == "__main__":
    unittest.main()