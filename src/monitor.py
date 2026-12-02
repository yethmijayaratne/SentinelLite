
import json
import os
from pathlib import Path, PurePosixPath

from src.integrity import calculate_hash


def verify_integrity(folder_path, baseline_file="baseline.json"):

    folder = Path(folder_path)
    baseline_path = Path(baseline_file)

    if not folder.exists() or not folder.is_dir():
        print("Error: Invalid folder path.")
        return

    if not baseline_path.exists():
        print("Error: Baseline file not found. Create a baseline first.")
        return

    try:
        with open(baseline_path, "r", encoding="utf-8") as file:
            baseline = json.load(file)

        if not isinstance(baseline, dict):
            print("Error: Invalid baseline format.")
            return

        # Support older baselines containing Windows-style paths
        baseline = {
            str(PurePosixPath(filename.replace("\\", "/"))): file_hash
            for filename, file_hash in baseline.items()
        }

    except (json.JSONDecodeError, OSError, RuntimeError) as error:
        print(f"Error loading baseline: {error}")
        return

    current_files = {}
    scan_errors = []
    scan_failed_files = set()
    scan_failed_directories = set()
    absolute_baseline_path = baseline_path.absolute()
    try:
        resolved_baseline_path = baseline_path.resolve()
    except (OSError, RuntimeError) as error:
        try:
            baseline_relative_path = absolute_baseline_path.relative_to(folder).as_posix()
        except ValueError:
            baseline_relative_path = absolute_baseline_path.as_posix()
        scan_errors.append(f"{baseline_relative_path}: {error}")
        scan_failed_files.add(baseline_relative_path)
        resolved_baseline_path = None

    # Handle directory traversal errors
    def handle_walk_error(error):

        if error.filename:
            failed_path = Path(error.filename)

            try:
                relative_path = failed_path.relative_to(folder).as_posix()
            except ValueError:
                relative_path = "."
        else:
            relative_path = "."

        scan_errors.append(f"{relative_path}: {error}")
        scan_failed_directories.add(relative_path)

    # Scan directory recursively
    for root, directories, filenames in os.walk(
        folder, onerror=handle_walk_error
    ):

        for filename in filenames:

            file_path = Path(root) / filename
            relative_path = file_path.relative_to(folder).as_posix()

            try:
                if resolved_baseline_path is None:
                    if file_path.absolute() == absolute_baseline_path:
                        continue
                elif file_path.resolve() == resolved_baseline_path:
                    continue
                current_hash = calculate_hash(file_path)
                current_files[relative_path] = current_hash

            except (PermissionError, OSError, RuntimeError) as error:
                scan_errors.append(f"{relative_path}: {error}")
                scan_failed_files.add(relative_path)

    modified = []
    new_files = []
    deleted = []

    # Detect modified and new files
    for filename, current_hash in current_files.items():

        if filename not in baseline:
            new_files.append(filename)

        elif baseline[filename] != current_hash:
            modified.append(filename)

    # Detect deleted files
    for filename in baseline:

        if filename in current_files or filename in scan_failed_files:
            continue

        file_path = PurePosixPath(filename)
        parent_path = file_path.parent.as_posix()

        # Do not report files inside inaccessible directories as deleted
        if any(
            directory == "."
            or parent_path == directory
            or parent_path.startswith(directory + "/")
            for directory in scan_failed_directories
        ):
            continue

        deleted.append(filename)

    # Display scan report
    print("\n===== SENTINELLITE SCAN REPORT =====")

    print(f"\nModified files: {len(modified)}")
    for filename in modified:
        print(f"[MODIFIED] {filename}")

    print(f"\nNew files: {len(new_files)}")
    for filename in new_files:
        print(f"[NEW] {filename}")

    print(f"\nDeleted files: {len(deleted)}")
    for filename in deleted:
        print(f"[DELETED] {filename}")

    print(f"\nScan errors: {len(scan_errors)}")
    for error in scan_errors:
        print(f"[ERROR] {error}")

    if not modified and not new_files and not deleted and not scan_errors:
        print("\nNo changes detected. Folder integrity verified.")

    elif scan_errors:
        print("\nWARNING: Scan incomplete. Some locations could not be accessed.")

    print("\n===================================")
