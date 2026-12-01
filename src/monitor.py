import json
from pathlib import Path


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

    except (json.JSONDecodeError, OSError) as error:
        print(f"Error loading baseline: {error}")
        return

    current_files = {}
    scan_errors = []
    scan_failed_files = set()

    for file_path in folder.rglob("*"):

        if file_path.is_file():

            relative_path = str(file_path.relative_to(folder))

            try:
                current_hash = calculate_hash(file_path)
                current_files[relative_path] = current_hash

            except (PermissionError, OSError) as error:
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
        if filename not in current_files and filename not in scan_failed_files:
            deleted.append(filename)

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

    print("\n===================================")