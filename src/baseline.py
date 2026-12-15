import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path

from src.baseline_format import BaselineFormatError, serialize_authenticated_baseline
from src.integrity import calculate_hash
from src.key_store import KeyStoreError, load_key

_POSIX_DIR_FD_REQUIRED = (os.open, os.stat, os.unlink, os.rename)

@dataclass
class BaselineResult:
    success: bool
    file_count: int
    output_path: Path | None
    errors: list[str]


class AtomicWriteError(Exception):
    """Raised when a baseline destination cannot be handled safely."""


def _reject_windows_reparse_components(path: Path) -> None:
    """Reject symlinks and reparse points in every existing path component."""
    absolute = Path(os.path.abspath(path))
    if absolute.anchor:
        current = Path(absolute.anchor)
    else:
        current = Path.cwd()
    parts = absolute.parts[1:] if absolute.anchor else absolute.parts
    for component in parts:
        current = current / component
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise AtomicWriteError(f"Could not inspect destination path {current}: {error}") from error
        attributes = getattr(info, "st_file_attributes", 0)
        if stat.S_ISLNK(info.st_mode) or attributes & 0x400:
            raise AtomicWriteError(
                f"Symlink or reparse point is not allowed in destination path: {current}"
            )


def _open_posix_destination_parent(destination: Path):
    """Open every parent component with O_DIRECTORY|O_NOFOLLOW and retain it."""
    absolute = Path(os.path.abspath(destination))
    parent = absolute.parent
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise AtomicWriteError("POSIX descriptor-relative destination handling is unavailable.")
    required_dir_fd = _POSIX_DIR_FD_REQUIRED
    supported_dir_fd = getattr(os, "supports_dir_fd", set())
    if not all(function in supported_dir_fd for function in required_dir_fd):
        raise AtomicWriteError(
            "POSIX descriptor-relative filesystem operations are unavailable."
        )

    if absolute.is_absolute():
        current_fd = os.open("/", flags)
        components = parent.parts[1:] if parent.anchor else parent.parts
    else:
        current_fd = os.open(".", flags)
        components = parent.parts

    try:
        for component in components:
            if not component or component == absolute.anchor:
                continue
            try:
                info = os.stat(component, dir_fd=current_fd, follow_symlinks=False)
            except (OSError, FileNotFoundError) as error:
                raise AtomicWriteError(
                    f"Could not inspect destination parent component {component}: {error}"
                ) from error
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise AtomicWriteError(
                    f"Destination parent is not a real directory: {component}"
                )
            next_fd = os.open(component, flags, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except Exception:
        os.close(current_fd)
        raise


def _unlink_at(parent_fd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=parent_fd)
    except FileNotFoundError:
        pass


def _atomic_write_posix(destination: Path, serialized_baseline: str) -> None:
    """Create and atomically replace the destination relative to its parent fd."""
    absolute = Path(os.path.abspath(destination))
    parent_fd = _open_posix_destination_parent(absolute)
    temporary_name = None
    temporary_fd = None
    try:
        try:
            destination_info = os.stat(
                absolute.name, dir_fd=parent_fd, follow_symlinks=False
            )
        except FileNotFoundError:
            destination_info = None
        except OSError as error:
            raise AtomicWriteError(
                f"Could not inspect destination baseline: {error}"
            ) from error
        if destination_info is not None and stat.S_ISLNK(destination_info.st_mode):
            raise AtomicWriteError(
                f"Destination baseline is a symbolic link: {absolute}"
            )

        for _ in range(128):
            candidate = f".{absolute.name}.{secrets.token_hex(16)}.tmp"
            flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                temporary_fd = os.open(
                    candidate, flags, 0o600, dir_fd=parent_fd
                )
                temporary_name = candidate
                break
            except FileExistsError:
                continue
        if temporary_name is None or temporary_fd is None:
            raise AtomicWriteError("Could not allocate a unique temporary baseline file.")

        with os.fdopen(temporary_fd, "w", encoding="utf-8", closefd=True) as temporary_file:
            temporary_fd = None
            temporary_file.write(serialized_baseline)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        os.replace(
            temporary_name,
            absolute.name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
        )
        temporary_name = None
    except AtomicWriteError:
        raise
    except (OSError, TypeError, ValueError, NotImplementedError) as error:
        raise AtomicWriteError(f"Could not write baseline: {error}") from error
    finally:
        if temporary_fd is not None:
            try:
                os.close(temporary_fd)
            except OSError:
                pass
        cleanup_error = None
        if temporary_name is not None:
            try:
                _unlink_at(parent_fd, temporary_name)
            except OSError as error:
                cleanup_error = error
        try:
            os.close(parent_fd)
        except OSError as error:
            cleanup_error = cleanup_error or error
        if cleanup_error is not None:
            raise AtomicWriteError(
                f"Could not clean up atomic baseline destination: {cleanup_error}"
            ) from cleanup_error


def _atomic_write_windows(destination: Path, serialized_baseline: str) -> None:
    """Fail closed until a verified Win32 handle-relative implementation exists."""
    _reject_windows_reparse_components(destination)
    raise AtomicWriteError(
        "Race-resistant Windows handle-relative baseline replacement is unavailable "
        "in this build; refusing to perform a path-based replacement."
    )


def _atomic_write_baseline(destination: Path, serialized_baseline: str) -> None:
    if os.name == "nt":
        _atomic_write_windows(destination, serialized_baseline)
        return
    if os.name == "posix":
        _atomic_write_posix(destination, serialized_baseline)
        return
    raise AtomicWriteError(
        f"Race-resistant atomic baseline writing is unsupported on platform {os.name}."
    )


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
            resolved_path = path.resolve(strict=False)
            return resolved_path.relative_to(folder).as_posix()
        except (OSError, RuntimeError, ValueError):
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

    try:
        key = load_key()
    except KeyStoreError as error:
        errors.append(f"Could not load authentication key: {error}")
        print("Baseline creation failed: authentication key unavailable.")
        for key_error in errors:
            print(f"[ERROR] {key_error}")
        return BaselineResult(False, len(baseline), output_path, errors)

    try:
        serialized_baseline = serialize_authenticated_baseline(baseline, key)
    except BaselineFormatError as error:
        errors.append(f"Could not serialize authenticated baseline: {error}")
        print("Baseline creation failed: baseline validation error.")
        for validation_error in errors:
            print(f"[ERROR] {validation_error}")
        return BaselineResult(False, len(baseline), output_path, errors)

    try:
        _atomic_write_baseline(output_argument.absolute(), serialized_baseline)
    except (OSError, TypeError, ValueError) as error:
        errors.append(f"Could not write baseline: {error}")
        print("Baseline creation failed: write error.")
        for write_error in errors:
            print(f"[ERROR] {write_error}")
        return BaselineResult(False, len(baseline), output_path, errors)
    except AtomicWriteError as error:
        errors.append(f"Could not write baseline: {error}")
        print("Baseline creation failed: write error.")
        for write_error in errors:
            print(f"[ERROR] {write_error}")
        return BaselineResult(False, len(baseline), output_path, errors)

    print("\nBaseline created successfully!")
    print(f"Files recorded: {len(baseline)}")
    print(f"Baseline saved to: {output_path}")
    return BaselineResult(True, len(baseline), output_path, [])
