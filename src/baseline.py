
import json
from pathlib import Path

from src.integrity import calculate_hash


def create_baseline(folder_path, output_file="baseline.json"):
    folder = Path(folder_path)
    baseline = {}

    if not folder.exists():
        print("Error: Folder does not exist.")
        return

    if not folder.is_dir():
        print("Error: Please provide a directory.")
        return

    for file_path in folder.rglob("*"):

        if file_path.is_file():

            try:
                file_hash = calculate_hash(file_path)

                relative_path = file_path.relative_to(folder).as_posix()

                baseline[relative_path] = file_hash

            except (PermissionError, OSError) as error:
                print(f"Could not scan {file_path}: {error}")

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(baseline, file, indent=4)

    print("\nBaseline created successfully!")
    print(f"Files recorded: {len(baseline)}")
    print(f"Baseline saved to: {output_file}")
