import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from src.integrity import calculate_hash


@dataclass
class BaselineResult:
    success: bool
    file_count: int
    output_path: Path | None
    errors: list[str]


def create_baseline(folder_path, output_file="baseline.json"):
    errors = []

    try:
        output_argument = Path(output_file).expanduser()
        if output_argument.is_symlink():
            output_path = output_argument.absolute()
            errors.append(f"Output baseline path is a symbolic link: {output_path}")
            print(f"Baseline creation failed: {errors[-1]}")
            return BaselineResult(False, 0, output_path, errors)
        output_path = output_argument.resolve()
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        errors.append(f"Invalid output baseline path: {error}")
        print(f"Baseline creation failed: {errors[-1]}")
        return BaselineResult(False, 0, None, errors)

    try:
        folder_argument = Path(folder_path).expanduser()
        if folder_argument.is_symlink():
            errors.append(f"Monitored folder is a symbolic link: {folder_argument}")
            print(f"Baseline creation failed: {errors[-1]}")
            return BaselineResult(False, 0, output_path, errors)
        folder = folder_argument.resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        errors.append(f"Invalid monitored folder path: {error}")
        print(f"Baseline creation failed: {errors[-1]}")
        return BaselineResult(False, 0, output_path, errors)

    if not folder.is_dir():
        errors.append(f"Monitored path is not a directory: {folder}")
        print(f"Baseline creation failed: {errors[-1]}")
        return BaselineResult(False, 0, output_path, errors)

    baseline = {}

    def relative_name(path):
        try:
            return path.relative_to(folder).as_posix()
        except ValueError:
            return path.as_posix()

    def handle_walk_error(error):
        path = Path(error.filename) if error.filename else folder
        errors.append(f"Could not traverse {relative_name(path)}: {error}")

    for root, directories, filenames in os.walk(
        folder, topdown=True, onerror=handle_walk_error, followlinks=False
    ):
        root_path = Path(root)
        for directory in directories[:]:
            directory_path = root_path / directory
            try:
                if directory_path.is_symlink():
                    errors.append(
                        f"Unsupported symbolic link: {relative_name(directory_path)}"
                    )
                    directories.remove(directory)
            except OSError as error:
                errors.append(
                    f"Could not inspect {relative_name(directory_path)}: {error}"
                )
                directories.remove(directory)

        for filename in filenames:
            file_path = root_path / filename
            try:
                if file_path.is_symlink():
                    errors.append(
                        f"Unsupported symbolic link: {relative_name(file_path)}"
                    )
                    continue
                if file_path.resolve() == output_path:
                    continue
                baseline[relative_name(file_path)] = calculate_hash(file_path)
            except (OSError, RuntimeError, ValueError) as error:
                errors.append(f"Could not scan {relative_name(file_path)}: {error}")

    if errors:
        print("\nBaseline not created: scan incomplete.")
        for error in errors:
            print(f"[ERROR] {error}")
        return BaselineResult(False, len(baseline), output_path, errors)

    temporary_path = None
    file_descriptor = None
    try:
        file_descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            dir=output_path.parent,
        )
        temporary_path = Path(temporary_name)
        file_handle = os.fdopen(file_descriptor, "w", encoding="utf-8")
        file_descriptor = None
        with file_handle:
            json.dump(baseline, file_handle, indent=4)
            file_handle.flush()
            os.fsync(file_handle.fileno())
        os.replace(temporary_path, output_path)
        temporary_path = None
    except (OSError, TypeError, ValueError) as error:
        errors.append(f"Could not write baseline: {error}")
        if file_descriptor is not None:
            try:
                os.close(file_descriptor)
            except OSError as close_error:
                errors.append(f"Could not close temporary file: {close_error}")
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
            except OSError as cleanup_error:
                errors.append(f"Could not remove temporary file: {cleanup_error}")
        print("Baseline creation failed: write error.")
        for write_error in errors:
            print(f"[ERROR] {write_error}")
        return BaselineResult(False, len(baseline), output_path, errors)

    print("\nBaseline created successfully!")
    print(f"Files recorded: {len(baseline)}")
    print(f"Baseline saved to: {output_path}")
    return BaselineResult(True, len(baseline), output_path, [])
