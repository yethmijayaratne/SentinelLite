"""Per-user secure storage for the SentinelLite authentication key.

Call initialize_key explicitly; load_key never creates or replaces key material.
Windows uses DPAPI CurrentUser plus a protected current-user-only DACL. POSIX
uses a 0700 directory and 0600 key file; POSIX permissions do not encrypt data.
"""

import ctypes
import os
import secrets
import stat
from pathlib import Path
from typing import Optional, Union

PathLike = Union[str, os.PathLike]
KEY_LENGTH = 32


class KeyStoreError(Exception):
    """Base class for key-storage failures."""


class KeyAlreadyExistsError(KeyStoreError):
    """Initialization would replace an existing key."""


class KeyNotFoundError(KeyStoreError):
    """The requested key has not been initialized."""


class KeyFormatError(KeyStoreError):
    """Stored key material is corrupt or has an invalid length."""


class KeyPermissionError(KeyStoreError):
    """Key storage has unsafe permissions or filesystem paths."""


class KeyProtectionError(KeyStoreError):
    """Key generation or platform encryption/decryption failed."""


class KeyStoreConfigurationError(KeyStoreError):
    """A secure default per-user storage path cannot be determined."""


def get_key_path(storage_dir: Optional[PathLike] = None) -> Path:
    """Return the key path without creating storage."""
    if storage_dir is not None:
        directory = Path(storage_dir).expanduser()
    elif os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if not local_app_data:
            raise KeyStoreConfigurationError("LOCALAPPDATA is not set.")
        directory = Path(local_app_data) / "SentinelLite"
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg:
            directory = Path(xdg).expanduser()
            if not directory.is_absolute():
                raise KeyStoreConfigurationError("XDG_CONFIG_HOME must be absolute.")
        else:
            try:
                directory = Path.home() / ".config"
            except (OSError, RuntimeError) as error:
                raise KeyStoreConfigurationError(f"Cannot determine home directory: {error}") from error
        directory = directory / "sentinellite"
    return directory / ("baseline-key.dpapi" if os.name == "nt" else "baseline.key")


def initialize_key(storage_dir: Optional[PathLike] = None) -> bytes:
    """Explicitly generate and exclusively persist a new 32-byte key."""
    path = get_key_path(storage_dir)
    _reject_reparse_path(path.parent)
    _reject_reparse_path(path)
    if _exists(path):
        raise KeyAlreadyExistsError(f"Authentication key already exists: {path}")
    _prepare_directory(path.parent)
    key = _generate_key()
    if os.name == "nt":
        _initialize_windows(path, key)
    else:
        _initialize_posix(path, key)
    return key


def load_key(storage_dir: Optional[PathLike] = None) -> bytes:
    """Load a previously initialized key, verifying storage protections."""
    path = get_key_path(storage_dir)
    _reject_reparse_path(path.parent)
    _check_directory(path.parent)
    _reject_reparse_path(path)
    if not _exists(path):
        raise KeyNotFoundError(f"Authentication key is missing: {path}")
    if os.name == "nt":
        return _load_windows_path(path)
    else:
        key = _read_posix(path)
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
        raise KeyFormatError(f"Authentication key must be exactly {KEY_LENGTH} bytes.")
    return key


def _load_windows_path(path: Path) -> bytes:
    _verify_windows_acl(path.parent, directory=True)
    _verify_windows_acl(path, directory=False)
    key = _unprotect_dpapi(_read_protected_file(path))
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
        raise KeyFormatError(f"Authentication key must be exactly {KEY_LENGTH} bytes.")
    return key


def _generate_key() -> bytes:
    try:
        key = secrets.token_bytes(KEY_LENGTH)
    except Exception as error:
        raise KeyProtectionError(f"Cryptographic key generation failed: {error}") from error
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
        raise KeyFormatError("secrets.token_bytes did not return 32 bytes.")
    return key


def _exists(path: Path) -> bool:
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError as error:
        raise KeyPermissionError(f"Cannot inspect {path}: {error}") from error


def _reject_reparse_path(path: Path) -> None:
    """Reject symlinks and Windows reparse points in existing components."""
    current = Path(os.path.abspath(path)).anchor
    current = Path(current)
    for component in Path(os.path.abspath(path)).parts[1:]:
        current = current / component
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise KeyPermissionError(f"Cannot inspect {current}: {error}") from error
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise KeyPermissionError(f"Symlink or reparse point in key path: {current}")


def _prepare_directory(directory: Path) -> None:
    _reject_reparse_path(directory)
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise KeyPermissionError(f"Cannot create key directory {directory}: {error}") from error
    _reject_reparse_path(directory)
    if os.name == "nt":
        _secure_windows_acl(directory, directory=True)
    else:
        _secure_posix_directory(directory)


def _check_directory(directory: Path) -> None:
    try:
        info = directory.lstat()
    except FileNotFoundError as error:
        raise KeyNotFoundError(f"Key directory does not exist: {directory}") from error
    except OSError as error:
        raise KeyPermissionError(f"Cannot inspect key directory {directory}: {error}") from error
    if not stat.S_ISDIR(info.st_mode):
        raise KeyPermissionError(f"Key path is not a directory: {directory}")
    if os.name == "nt":
        _verify_windows_acl(directory, directory=True)
    else:
        _verify_posix_directory(directory, info)


def _secure_posix_directory(directory: Path) -> None:
    try:
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise KeyPermissionError(f"Key directory is not a user-owned directory: {directory}")
        if stat.S_IMODE(info.st_mode) != 0o700:
            os.chmod(directory, 0o700, follow_symlinks=False)
        _verify_posix_directory(directory)
    except KeyStoreError:
        raise
    except OSError as error:
        raise KeyPermissionError(f"Cannot secure key directory {directory}: {error}") from error


def _verify_posix_directory(directory: Path, info=None) -> None:
    try:
        info = info or directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise KeyPermissionError(f"Key directory must be user-owned with mode 0700: {directory}")
    except KeyStoreError:
        raise
    except OSError as error:
        raise KeyPermissionError(f"Cannot verify key directory {directory}: {error}") from error


def _verify_posix_file(path: Path, info=None) -> None:
    try:
        info = info or path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise KeyPermissionError(f"Key file must be user-owned with mode 0600: {path}")
    except KeyStoreError:
        raise
    except OSError as error:
        raise KeyPermissionError(f"Cannot verify key file {path}: {error}") from error

def _initialize_posix(path: Path, key: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = None
    created = False
    complete = False
    try:
        descriptor = os.open(path, flags, 0o600)
        created = True
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise KeyPermissionError(f"Unsafe key file created at {path}")
        os.fchmod(descriptor, 0o600)
        _verify_posix_file(path, os.fstat(descriptor))
        with os.fdopen(descriptor, "wb") as key_file:
            descriptor = None
            key_file.write(key)
            key_file.flush()
            os.fsync(key_file.fileno())
        complete = True
    except FileExistsError as error:
        raise KeyAlreadyExistsError(f"Authentication key already exists: {path}") from error
    except KeyStoreError:
        raise
    except OSError as error:
        raise KeyPermissionError(f"Cannot store authentication key: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if created and not complete:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError as error:
                raise KeyPermissionError(f"Cannot remove incomplete key file {path}: {error}") from error


def _read_posix(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            info = os.fstat(descriptor)
            _verify_posix_file(path, info)
            if info.st_size != KEY_LENGTH:
                raise KeyFormatError(f"Key file must contain exactly {KEY_LENGTH} bytes: {path}")
            with os.fdopen(descriptor, "rb") as key_file:
                descriptor = None
                key = key_file.read(KEY_LENGTH + 1)
        finally:
            if descriptor is not None:
                os.close(descriptor)
    except KeyStoreError:
        raise
    except OSError as error:
        raise KeyPermissionError(f"Cannot read authentication key {path}: {error}") from error
    if len(key) != KEY_LENGTH:
        raise KeyFormatError("Stored authentication key is truncated or oversized.")
    return key


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _make_blob(data: bytes):
    buffer = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))), buffer


def _protect_dpapi(key: bytes) -> bytes:
    """Encrypt key bytes with Windows DPAPI's default CurrentUser scope."""
    if os.name != "nt":
        raise KeyProtectionError("Windows DPAPI is available only on Windows.")
    try:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        crypt32.CryptProtectData.argtypes = [ctypes.POINTER(_DataBlob), ctypes.c_wchar_p,
            ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
            ctypes.POINTER(_DataBlob)]
        crypt32.CryptProtectData.restype = ctypes.c_int
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        source, keepalive = _make_blob(key)
        output = _DataBlob()
        if not crypt32.CryptProtectData(ctypes.byref(source), "SentinelLite key", None,
                                        None, None, 0x1, ctypes.byref(output)):
            raise KeyProtectionError(f"DPAPI protection failed (Windows error {ctypes.get_last_error()}).")
        try:
            return ctypes.string_at(output.pbData, output.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))
    except KeyStoreError:
        raise
    except Exception as error:
        raise KeyProtectionError(f"DPAPI protection failed: {error}") from error


def _unprotect_dpapi(protected: bytes) -> bytes:
    """Decrypt a DPAPI blob for the current Windows user."""
    if os.name != "nt":
        raise KeyProtectionError("Windows DPAPI is available only on Windows.")
    try:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(_DataBlob), ctypes.c_void_p,
            ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
            ctypes.POINTER(_DataBlob)]
        crypt32.CryptUnprotectData.restype = ctypes.c_int
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        source, keepalive = _make_blob(protected)
        output = _DataBlob()
        if not crypt32.CryptUnprotectData(ctypes.byref(source), None, None, None, None,
                                          0x1, ctypes.byref(output)):
            raise KeyProtectionError(f"DPAPI decryption failed (Windows error {ctypes.get_last_error()}).")
        try:
            return ctypes.string_at(output.pbData, output.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))
    except KeyStoreError:
        raise
    except Exception as error:
        raise KeyProtectionError(f"DPAPI decryption failed: {error}") from error


def _initialize_windows(path: Path, key: bytes) -> None:
    protected = _protect_dpapi(key)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = None
    created = False
    complete = False
    try:
        descriptor = os.open(path, flags, 0o600)
        created = True
        _secure_windows_acl(path, directory=False)
        with os.fdopen(descriptor, "wb") as key_file:
            descriptor = None
            key_file.write(protected)
            key_file.flush()
            os.fsync(key_file.fileno())
        _verify_windows_acl(path, directory=False)
        complete = True
    except FileExistsError as error:
        raise KeyAlreadyExistsError(f"Authentication key already exists: {path}") from error
    except KeyStoreError:
        raise
    except OSError as error:
        raise KeyPermissionError(f"Cannot store protected authentication key: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if created and not complete:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError as error:
                raise KeyPermissionError(f"Cannot remove incomplete key file {path}: {error}") from error


def _read_protected_file(path: Path) -> bytes:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > 65536:
            raise KeyFormatError("Protected key file is not a regular file or has invalid size.")
        with open(path, "rb") as key_file:
            data = key_file.read(65537)
    except KeyStoreError:
        raise
    except OSError as error:
        raise KeyPermissionError(f"Cannot read protected key file {path}: {error}") from error
    if not data or len(data) > 65536:
        raise KeyFormatError("Protected key data has invalid size.")
    return data

class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_ulong)]


class _TokenUser(ctypes.Structure):
    _fields_ = [("User", _SidAndAttributes)]


class _Trustee(ctypes.Structure):
    _fields_ = [("pMultipleTrustee", ctypes.c_void_p),
                ("MultipleTrusteeOperation", ctypes.c_int),
                ("TrusteeForm", ctypes.c_int), ("TrusteeType", ctypes.c_int),
                ("ptstrName", ctypes.c_void_p)]


class _ExplicitAccess(ctypes.Structure):
    _fields_ = [("grfAccessPermissions", ctypes.c_ulong),
                ("grfAccessMode", ctypes.c_int), ("grfInheritance", ctypes.c_ulong),
                ("Trustee", _Trustee)]


class _AclSizeInformation(ctypes.Structure):
    _fields_ = [("AceCount", ctypes.c_ulong), ("AclBytesInUse", ctypes.c_ulong),
                ("AclBytesFree", ctypes.c_ulong)]


class _AceHeader(ctypes.Structure):
    _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte),
                ("AceSize", ctypes.c_ushort)]


class _AllowedAce(ctypes.Structure):
    _fields_ = [("Header", _AceHeader), ("Mask", ctypes.c_ulong),
                ("SidStart", ctypes.c_ulong)]


def _windows_libraries():
    if os.name != "nt":
        raise KeyPermissionError("Windows ACL APIs are available only on Windows.")
    return ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)


def _user_sid(advapi, kernel):
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    advapi.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                        ctypes.POINTER(ctypes.c_void_p)]
    advapi.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int,
        ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    token = ctypes.c_void_p()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise KeyPermissionError(f"Cannot open user token (Windows error {ctypes.get_last_error()}).")
    try:
        size = ctypes.c_ulong()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        if not size.value:
            raise KeyPermissionError("Cannot determine current Windows user SID size.")
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(token, 1, buffer, size.value, ctypes.byref(size)):
            raise KeyPermissionError(f"Cannot read user SID (Windows error {ctypes.get_last_error()}).")
        return buffer, ctypes.cast(buffer, ctypes.POINTER(_TokenUser)).contents.User.Sid
    finally:
        kernel.CloseHandle(token)


def _secure_windows_acl(path: Path, directory: bool) -> None:
    """Set a protected DACL granting full access only to the current user."""
    advapi, kernel = _windows_libraries()
    sid_buffer, sid = _user_sid(advapi, kernel)
    trustee = _Trustee(None, 0, 0, 1, sid)
    entry = _ExplicitAccess(0x001F01FF, 1, 0x3 if directory else 0, trustee)
    acl = ctypes.c_void_p()
    advapi.SetEntriesInAclW.argtypes = [ctypes.c_ulong, ctypes.POINTER(_ExplicitAccess),
                                        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi.SetEntriesInAclW.restype = ctypes.c_ulong
    result = advapi.SetEntriesInAclW(1, ctypes.byref(entry), None, ctypes.byref(acl))
    if result:
        raise KeyPermissionError(f"Cannot construct restricted DACL (Windows error {result}).")
    try:
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        kernel.LocalFree.restype = ctypes.c_void_p
        advapi.SetNamedSecurityInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_int,
            ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        advapi.SetNamedSecurityInfoW.restype = ctypes.c_ulong
        result = advapi.SetNamedSecurityInfoW(
            str(path),
            1,
            0x80000005,
            sid,
            None,
            acl,
            None,
        )
        if result:
            raise KeyPermissionError(f"Cannot secure ACL for {path} (Windows error {result}).")
    finally:
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        kernel.LocalFree(acl)
    _verify_windows_acl(path, directory)


def _verify_windows_acl(path: Path, directory: bool) -> None:
    """Reject inherited, broad, or unexpected Windows access-control entries."""
    advapi, kernel = _windows_libraries()
    sid_buffer, sid = _user_sid(advapi, kernel)
    owner, group, dacl, sacl, descriptor = (ctypes.c_void_p() for _ in range(5))
    advapi.GetNamedSecurityInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_int,
        ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p)]
    advapi.GetNamedSecurityInfoW.restype = ctypes.c_ulong
    result = advapi.GetNamedSecurityInfoW(str(path), 1, 0x00000005,
        ctypes.byref(owner), ctypes.byref(group), ctypes.byref(dacl), ctypes.byref(sacl),
        ctypes.byref(descriptor))
    if result:
        raise KeyPermissionError(f"Cannot inspect ACL for {path} (Windows error {result}).")
    advapi.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    try:
        if not owner.value or not advapi.EqualSid(owner, ctypes.c_void_p(sid)):
            raise KeyPermissionError(f"Key storage is not owned by the current user: {path}")
        if not dacl.value:
            raise KeyPermissionError(f"Missing DACL for {path}.")
        control, revision = ctypes.c_ushort(), ctypes.c_ubyte()
        advapi.GetSecurityDescriptorControl.argtypes = [ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ushort), ctypes.POINTER(ctypes.c_ubyte)]
        if not advapi.GetSecurityDescriptorControl(descriptor, ctypes.byref(control),
                                                   ctypes.byref(revision)) or not control.value & 0x1000:
            raise KeyPermissionError(f"DACL inheritance is not disabled for {path}.")
        info = _AclSizeInformation()
        advapi.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                              ctypes.c_ulong, ctypes.c_int]
        if not advapi.GetAclInformation(dacl, ctypes.byref(info), ctypes.sizeof(info), 2):
            raise KeyPermissionError(f"Cannot inspect DACL entries for {path}.")
        ace_pointer = ctypes.c_void_p()
        advapi.GetAce.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                  ctypes.POINTER(ctypes.c_void_p)]
        advapi.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        if info.AceCount != 1 or not advapi.GetAce(dacl, 0, ctypes.byref(ace_pointer)):
            raise KeyPermissionError(f"Unexpected DACL entries for {path}.")
        ace = ctypes.cast(ace_pointer, ctypes.POINTER(_AllowedAce)).contents
        ace_sid = ctypes.c_void_p(ace_pointer.value + 8)
        flags = 0x3 if directory else 0
        if (ace.Header.AceType != 0 or ace.Header.AceFlags != flags
                or ace.Mask != 0x001F01FF or not advapi.EqualSid(ace_sid, sid)):
            raise KeyPermissionError(f"ACL for {path} is not current-user-only.")
    finally:
        if descriptor.value:
            kernel.LocalFree.argtypes = [ctypes.c_void_p]
            kernel.LocalFree(descriptor)
