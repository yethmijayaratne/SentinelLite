"""Windows-only handle-relative primitives for secure baseline destinations.

Temporary-file creation assumes the selected parent and its ancestors are
trusted; this module does not audit their ACLs. It deliberately does not
replace a destination or integrate with baseline creation.
"""

from __future__ import annotations

import ctypes
import os
import re
import secrets
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum, auto
from typing import Callable


_DWORD = ctypes.c_uint32
_HANDLE = ctypes.c_void_p
_NTSTATUS = ctypes.c_int32
_ULONG_PTR = ctypes.c_size_t
_WCHAR = ctypes.c_uint16
_BOOL = ctypes.c_int

_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_PERSISTENT_ACLS = 0x00000008

_DRIVE_FIXED = 3
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004

_FILE_TRAVERSE = 0x00000020
_FILE_READ_ATTRIBUTES = 0x00000080
_FILE_ADD_FILE = 0x00000002
_FILE_DELETE_CHILD = 0x00000040
_READ_CONTROL = 0x00020000
_SYNCHRONIZE = 0x00100000
_DELETE = 0x00010000
_FILE_WRITE_DATA = 0x00000002
_WRITE_DAC = 0x00040000

_FILE_OPEN = 0x00000001
_FILE_CREATE = 0x00000002
_FILE_DIRECTORY_FILE = 0x00000001
_FILE_NON_DIRECTORY_FILE = 0x00000040
_FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
_FILE_OPEN_REPARSE_POINT = 0x00200000
_OBJ_CASE_INSENSITIVE = 0x00000040
_STATUS_PENDING = 0x00000103

_FILE_ATTRIBUTE_TAG_INFO_CLASS = 9
_FILE_RENAME_INFO_CLASS = 3
_FILE_DISPOSITION_INFO_CLASS = 4
_FILE_RENAME_INFO_EX_CLASS = 22
_FILE_RENAME_INFORMATION_CLASS = 10
_FILE_RENAME_REPLACE_IF_EXISTS = 0x00000001
_FILE_ID_INFO_CLASS = 0x12
_FILE_ID_EXTD_DIRECTORY_INFO_CLASS = 0x13
_FILE_ID_EXTD_DIRECTORY_RESTART_INFO_CLASS = 0x14
_FILE_CREATED = 2

_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_OPEN_EXISTING = 3
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_TOKEN_QUERY = 0x0008
_TOKEN_USER_CLASS = 1
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_NO_TOKEN = 1008
_SECURITY_DESCRIPTOR_REVISION = 1
_ACL_REVISION = 2
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_SE_DACL_PROTECTED = 0x1000
_ACCESS_ALLOWED_ACE_TYPE = 0
_ACL_SIZE_INFORMATION_CLASS = 2
_FILE_ALL_ACCESS = 0x001F01FF
_MAX_WRITE_CHUNK = 1024 * 1024
_TEMP_NAME_ATTEMPTS = 16
_STATUS_OBJECT_NAME_COLLISION = 0xC0000035
_WELL_KNOWN_LOCAL_SYSTEM_SID = 22
_WELL_KNOWN_BUILTIN_ADMINISTRATORS_SID = 26

_RESERVED_DEVICE_STEMS = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        "conin$",
        "conout$",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
        *(f"com{digit}" for digit in "Â¹Â²Â³"),
        *(f"lpt{digit}" for digit in "Â¹Â²Â³"),
    }
)
_WINDOWS_FORBIDDEN = frozenset('<>:"|?*')
_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:\\$")
_DRIVE_ABSOLUTE_RE = re.compile(r"^([A-Za-z]):\\")


class UnsupportedPlatformError(RuntimeError):
    """Raised when a requested Windows-native operation is unavailable."""


class WindowsAtomicError(OSError):
    """Native failure carrying both NTSTATUS and translated Win32 error."""

    def __init__(
        self,
        operation: str,
        *,
        ntstatus: int | None = None,
        winerror: int | None = None,
    ) -> None:
        details = []
        if ntstatus is not None:
            details.append(f"NTSTATUS 0x{ntstatus & 0xFFFFFFFF:08X}")
        if winerror is not None:
            details.append(f"Win32 error {winerror}")
        message = operation
        if details:
            message = f"{operation} failed ({', '.join(details)})"
        super().__init__(message)
        self.ntstatus = ntstatus
        self.winerror = winerror


@dataclass(frozen=True)
class _UnresolvedNativeResource:
    """Strong ownership record for a native resource whose release failed."""

    resource_type: str
    resource_value: int
    cleanup_error: BaseException
    owner: object | None
    api: object


_UNRESOLVED_RESOURCES_LOCK = threading.Lock()
_UNRESOLVED_RESOURCES: dict[int, _UnresolvedNativeResource] = {}


def _retain_unresolved_resource(
    resource_type: str,
    resource_value: int,
    cleanup_error: BaseException,
    api: object,
    *,
    owner: object | None = None,
) -> _UnresolvedNativeResource:
    record = _UnresolvedNativeResource(
        resource_type=resource_type,
        resource_value=resource_value,
        cleanup_error=cleanup_error,
        owner=owner,
        api=api,
    )
    with _UNRESOLVED_RESOURCES_LOCK:
        _UNRESOLVED_RESOURCES[id(record)] = record
    cleanup_error.add_note(
        f"Unresolved {resource_type} ownership was retained; automatic retry is disabled."
    )
    return record


def _unresolved_native_resource_snapshot() -> tuple[_UnresolvedNativeResource, ...]:
    """Return process-local records for resources with unresolved cleanup."""
    with _UNRESOLVED_RESOURCES_LOCK:
        return tuple(_UNRESOLVED_RESOURCES.values())


@dataclass(frozen=True)
class _ParsedDestination:
    drive_root: str
    components: tuple[str, ...]

    @property
    def parent_components(self) -> tuple[str, ...]:
        return self.components[:-1]

    @property
    def basename(self) -> str:
        return self.components[-1]

    @property
    def normalized_path(self) -> str:
        return self.drive_root + "\\".join(self.components)


@dataclass(frozen=True)
class _VolumeIdentity:
    serial_number: int
    file_system: str
    max_component_length: int


class _IOStatusUnion(ctypes.Union):
    _fields_ = [
        ("status", _NTSTATUS),
        ("pointer", _HANDLE),
    ]


class _IO_STATUS_BLOCK(ctypes.Structure):
    _anonymous_ = ("value",)
    _fields_ = [
        ("value", _IOStatusUnion),
        ("information", _ULONG_PTR),
    ]


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("length", ctypes.c_uint16),
        ("maximum_length", ctypes.c_uint16),
        ("buffer", ctypes.POINTER(_WCHAR)),
    ]


class _OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("length", _DWORD),
        ("root_directory", _HANDLE),
        ("object_name", ctypes.POINTER(_UNICODE_STRING)),
        ("attributes", _DWORD),
        ("security_descriptor", _HANDLE),
        ("security_quality_of_service", _HANDLE),
    ]


class _FILE_ID_INFO(ctypes.Structure):
    _fields_ = [
        ("volume_serial_number", ctypes.c_uint64),
        ("file_id", ctypes.c_ubyte * 16),
    ]


class _FILE_ATTRIBUTE_TAG_INFO(ctypes.Structure):
    _fields_ = [
        ("file_attributes", _DWORD),
        ("reparse_tag", _DWORD),
    ]


class _FILE_RENAME_FLAGS(ctypes.Union):
    _fields_ = [
        ("replace_if_exists", ctypes.c_ubyte),
        ("flags", _DWORD),
    ]


class _FILE_RENAME_INFO(ctypes.Structure):
    _anonymous_ = ("rename_flags",)
    _fields_ = [
        ("rename_flags", _FILE_RENAME_FLAGS),
        ("root_directory", _HANDLE),
        ("file_name_length", _DWORD),
        ("file_name", _WCHAR * 1),
    ]


class _FILE_DISPOSITION_INFO(ctypes.Structure):
    _fields_ = [("delete_file", ctypes.c_ubyte)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [
        ("user_sid", _HANDLE),
        ("attributes", _DWORD),
    ]


class _SECURITY_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("revision", ctypes.c_ubyte),
        ("sbz1", ctypes.c_ubyte),
        ("control", ctypes.c_uint16),
        ("owner", _HANDLE),
        ("group", _HANDLE),
        ("sacl", _HANDLE),
        ("dacl", _HANDLE),
    ]


class _ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("ace_type", ctypes.c_ubyte),
        ("ace_flags", ctypes.c_ubyte),
        ("ace_size", ctypes.c_uint16),
    ]


class _ACCESS_ALLOWED_ACE(ctypes.Structure):
    _fields_ = [
        ("header", _ACE_HEADER),
        ("mask", _DWORD),
        ("sid_start", _DWORD),
    ]


class _ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ace_count", _DWORD),
        ("acl_bytes_in_use", _DWORD),
        ("acl_bytes_free", _DWORD),
    ]


@dataclass
class _SecurityDescriptorBundle:
    descriptor: _SECURITY_DESCRIPTOR
    acl: ctypes.Array[ctypes.c_char]
    user_sid: ctypes.Array[ctypes.c_char]
    system_sid: ctypes.Array[ctypes.c_char]
    administrators_sid: ctypes.Array[ctypes.c_char]


def _assert_abi_layout() -> None:
    """Fail closed if ctypes layout differs from the Windows SDK ABI."""
    pointer_size = ctypes.sizeof(_HANDLE)
    if pointer_size == 4:
        expected = {
            _UNICODE_STRING: (8, 4),
            _OBJECT_ATTRIBUTES: (24, 4),
            _IO_STATUS_BLOCK: (8, 4),
            _FILE_ATTRIBUTE_TAG_INFO: (8, 4),
            _FILE_RENAME_INFO: (16, 4),
            _FILE_DISPOSITION_INFO: (1, 1),
            _TOKEN_USER: (8, 4),
            _SECURITY_DESCRIPTOR: (20, 4),
            _ACE_HEADER: (4, 2),
            _ACCESS_ALLOWED_ACE: (12, 4),
            _ACL_SIZE_INFORMATION: (12, 4),
        }
        offsets = {
            (_UNICODE_STRING, "buffer"): 4,
            (_OBJECT_ATTRIBUTES, "root_directory"): 4,
            (_OBJECT_ATTRIBUTES, "object_name"): 8,
            (_OBJECT_ATTRIBUTES, "attributes"): 12,
            (_OBJECT_ATTRIBUTES, "security_descriptor"): 16,
            (_OBJECT_ATTRIBUTES, "security_quality_of_service"): 20,
            (_IO_STATUS_BLOCK, "information"): 4,
            (_FILE_ATTRIBUTE_TAG_INFO, "reparse_tag"): 4,
            (_FILE_RENAME_INFO, "root_directory"): 4,
            (_FILE_RENAME_INFO, "file_name_length"): 8,
            (_FILE_RENAME_INFO, "file_name"): 12,
        }
    elif pointer_size == 8:
        expected = {
            _UNICODE_STRING: (16, 8),
            _OBJECT_ATTRIBUTES: (48, 8),
            _IO_STATUS_BLOCK: (16, 8),
            _FILE_ID_INFO: (24, 8),
            _FILE_ATTRIBUTE_TAG_INFO: (8, 4),
            _FILE_RENAME_INFO: (24, 8),
            _FILE_DISPOSITION_INFO: (1, 1),
            _TOKEN_USER: (16, 8),
            _SECURITY_DESCRIPTOR: (40, 8),
            _ACE_HEADER: (4, 2),
            _ACCESS_ALLOWED_ACE: (12, 4),
            _ACL_SIZE_INFORMATION: (12, 4),
        }
        offsets = {
            (_UNICODE_STRING, "buffer"): 8,
            (_OBJECT_ATTRIBUTES, "root_directory"): 8,
            (_OBJECT_ATTRIBUTES, "object_name"): 16,
            (_OBJECT_ATTRIBUTES, "attributes"): 24,
            (_OBJECT_ATTRIBUTES, "security_descriptor"): 32,
            (_OBJECT_ATTRIBUTES, "security_quality_of_service"): 40,
            (_IO_STATUS_BLOCK, "information"): 8,
            (_FILE_ID_INFO, "volume_serial_number"): 0,
            (_FILE_ID_INFO, "file_id"): 8,
            (_FILE_ATTRIBUTE_TAG_INFO, "reparse_tag"): 4,
            (_FILE_RENAME_INFO, "root_directory"): 8,
            (_FILE_RENAME_INFO, "file_name_length"): 16,
            (_FILE_RENAME_INFO, "file_name"): 20,
        }
    else:
        raise UnsupportedPlatformError(
            f"Unsupported pointer size for Windows ABI: {pointer_size}"
        )

    for structure, (size, alignment) in expected.items():
        if ctypes.sizeof(structure) != size or ctypes.alignment(structure) != alignment:
            raise UnsupportedPlatformError(
                f"Unexpected {structure.__name__} ABI layout"
            )
    for (structure, field), offset in offsets.items():
        if getattr(structure, field).offset != offset:
            raise UnsupportedPlatformError(
                f"Unexpected {structure.__name__}.{field} ABI offset"
            )


def _validate_component(component: str, *, max_length: int = 255) -> None:
    if not isinstance(component, str) or not component:
        raise ValueError("Path components must be non-empty strings")
    if component in {".", ".."}:
        raise ValueError("Dot components are not valid destination names")
    if any(ord(character) < 0x20 for character in component):
        raise ValueError("Windows path components cannot contain control characters")
    if any(character in _WINDOWS_FORBIDDEN or character in "\\/" for character in component):
        raise ValueError("Windows path component contains a forbidden character")
    if component.endswith((".", " ")):
        raise ValueError("Windows path components cannot end in a dot or space")

    stem = component.split(".", 1)[0].rstrip(" .").casefold()
    if stem in _RESERVED_DEVICE_STEMS:
        raise ValueError(f"Reserved Windows device name: {component}")

    try:
        encoded = component.encode("utf-16-le", "strict")
    except UnicodeEncodeError as error:
        raise ValueError("Path components must be valid Unicode") from error
    if len(encoded) // 2 > max_length:
        raise ValueError("Windows path component exceeds the volume limit")


def _absolute_parts(path: str) -> tuple[str, list[str]]:
    normalized = path.replace("/", "\\")
    lowered = normalized.casefold()
    if (
        normalized.startswith("\\\\")
        or lowered.startswith("\\??\\")
        or lowered.startswith("\\device\\")
    ):
        raise ValueError("UNC, device, and extended-length paths are unsupported")

    match = _DRIVE_ABSOLUTE_RE.match(normalized)
    if match is None:
        if re.match(r"^[A-Za-z]:", normalized):
            raise ValueError("Drive-relative paths are unsupported")
        raise ValueError("Expected an absolute drive-letter path")

    drive_root = f"{match.group(1).upper()}:\\"
    remainder = normalized[3:]
    if not remainder:
        return drive_root, []
    raw_components = remainder.split("\\")
    if any(not component for component in raw_components):
        raise ValueError("Empty path components are unsupported")
    components = _normalize_components(raw_components, [])
    return drive_root, components


def _normalize_components(
    raw_components: list[str], initial: list[str]
) -> list[str]:
    components = list(initial)
    for component in raw_components:
        if component == ".":
            continue
        if component == "..":
            if not components:
                raise ValueError("Path escapes its drive root")
            components.pop()
            continue
        _validate_component(component)
        components.append(component)
    return components


def _parse_destination(path: os.PathLike[str] | str, *, cwd: str | None = None) -> _ParsedDestination:
    try:
        value = os.fspath(path)
    except TypeError as error:
        raise ValueError("Destination path must be a string or path-like value") from error
    if not isinstance(value, str):
        raise ValueError("Destination path must be text")
    if not value or "\x00" in value:
        raise ValueError("Destination path is empty or contains NUL")

    normalized = value.replace("/", "\\")
    lowered = normalized.casefold()
    if (
        normalized.startswith("\\\\")
        or lowered.startswith("\\??\\")
        or lowered.startswith("\\device\\")
    ):
        raise ValueError("UNC, device, and extended-length paths are unsupported")

    if _DRIVE_ABSOLUTE_RE.match(normalized):
        if normalized.endswith("\\") or normalized.endswith("\\.") or normalized.endswith("\\.."):
            raise ValueError("A destination file name is required")
        drive_root, components = _absolute_parts(normalized)
    else:
        if re.match(r"^[A-Za-z]:", normalized):
            raise ValueError("Drive-relative paths are unsupported")
        if normalized.startswith("\\"):
            raise ValueError("Drive-less rooted paths are unsupported")
        if ":" in normalized:
            raise ValueError("Colons and alternate data streams are unsupported")
        base = os.getcwd() if cwd is None and os.name == "nt" else cwd
        if base is None:
            raise ValueError("A Windows working directory is required for relative paths")
        drive_root, base_components = _absolute_parts(base)
        if not base_components:
            base_components = []
        raw_components = normalized.split("\\")
        if any(not component for component in raw_components):
            raise ValueError("Empty path components are unsupported")
        if raw_components[-1] in {".", ".."}:
            raise ValueError("A destination file name is required")
        components = _normalize_components(raw_components, base_components)

    if not components:
        raise ValueError("A destination file name is required")
    _validate_component(components[-1])
    return _ParsedDestination(drive_root, tuple(components))


def _signed_ntstatus(status: int) -> int:
    return ctypes.c_int32(int(status) & 0xFFFFFFFF).value


def _ntstatus_error(
    operation: str,
    status: int,
    translate: Callable[[int], int],
) -> WindowsAtomicError:
    signed_status = _signed_ntstatus(status)
    winerror = int(translate(signed_status))
    return WindowsAtomicError(
        operation,
        ntstatus=signed_status,
        winerror=winerror,
    )


def _attempt_raw_handle_close(
    handle: int,
    api: _NativeApi,
    resource_type: str,
    *,
    native_close: bool,
) -> BaseException | None:
    """Attempt a raw-handle close once; quarantine the handle on any failure."""
    try:
        if native_close:
            status = _signed_ntstatus(api.nt_close(handle))
            if status < 0 or status == _STATUS_PENDING:
                error = _ntstatus_error(
                    f"NtClose({resource_type})",
                    status,
                    api.rtl_nt_status_to_dos_error,
                )
            else:
                return None
        elif not api.close_handle(handle):
            code = int(api.last_error())
            error = WindowsAtomicError(
                f"CloseHandle({resource_type})",
                winerror=code,
            )
        else:
            return None
    except Exception as error:
        _retain_unresolved_resource(
            resource_type,
            int(handle),
            error,
            api,
        )
        return error
    except BaseException as control_error:
        _retain_unresolved_resource(
            resource_type,
            int(handle),
            control_error,
            api,
        )
        raise

    _retain_unresolved_resource(resource_type, int(handle), error, api)
    return error


class _NativeApi:
    """Private ctypes bindings; instantiated only for Windows operations."""

    def __init__(self) -> None:
        if os.name != "nt" or not hasattr(ctypes, "WinDLL"):
            raise UnsupportedPlatformError("Windows native APIs are unavailable")
        _assert_abi_layout()
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        self.create_file_w = self._kernel32.CreateFileW
        self.create_file_w.argtypes = [
            ctypes.c_wchar_p,
            _DWORD,
            _DWORD,
            _HANDLE,
            _DWORD,
            _DWORD,
            _HANDLE,
        ]
        self.create_file_w.restype = _HANDLE

        self.get_drive_type_w = self._kernel32.GetDriveTypeW
        self.get_drive_type_w.argtypes = [ctypes.c_wchar_p]
        self.get_drive_type_w.restype = _DWORD

        self.get_file_information_by_handle_ex = (
            self._kernel32.GetFileInformationByHandleEx
        )
        self.get_file_information_by_handle_ex.argtypes = [
            _HANDLE,
            ctypes.c_int,
            _HANDLE,
            _DWORD,
        ]
        self.get_file_information_by_handle_ex.restype = _BOOL

        self.get_final_path_name_by_handle_w = (
            self._kernel32.GetFinalPathNameByHandleW
        )
        self.get_final_path_name_by_handle_w.argtypes = [
            _HANDLE,
            ctypes.c_wchar_p,
            _DWORD,
            _DWORD,
        ]
        self.get_final_path_name_by_handle_w.restype = _DWORD

        self.get_volume_information_by_handle_w = (
            self._kernel32.GetVolumeInformationByHandleW
        )
        self.get_volume_information_by_handle_w.argtypes = [
            _HANDLE,
            ctypes.c_wchar_p,
            _DWORD,
            ctypes.POINTER(_DWORD),
            ctypes.POINTER(_DWORD),
            ctypes.POINTER(_DWORD),
            ctypes.c_wchar_p,
            _DWORD,
        ]
        self.get_volume_information_by_handle_w.restype = _BOOL

        self.write_file = self._kernel32.WriteFile
        self.write_file.argtypes = [
            _HANDLE,
            _HANDLE,
            _DWORD,
            ctypes.POINTER(_DWORD),
            _HANDLE,
        ]
        self.write_file.restype = _BOOL

        self.flush_file_buffers = self._kernel32.FlushFileBuffers
        self.flush_file_buffers.argtypes = [_HANDLE]
        self.flush_file_buffers.restype = _BOOL

        self.set_file_information_by_handle = (
            self._kernel32.SetFileInformationByHandle
        )
        self.set_file_information_by_handle.argtypes = [
            _HANDLE,
            ctypes.c_int,
            _HANDLE,
            _DWORD,
        ]
        self.set_file_information_by_handle.restype = _BOOL

        self.close_handle = self._kernel32.CloseHandle
        self.close_handle.argtypes = [_HANDLE]
        self.close_handle.restype = _BOOL

        self.get_current_process = self._kernel32.GetCurrentProcess
        self.get_current_process.argtypes = []
        self.get_current_process.restype = _HANDLE

        self.get_current_thread = self._kernel32.GetCurrentThread
        self.get_current_thread.argtypes = []
        self.get_current_thread.restype = _HANDLE

        self.local_free = self._kernel32.LocalFree
        self.local_free.argtypes = [_HANDLE]
        self.local_free.restype = _HANDLE

        self.open_process_token = self._advapi32.OpenProcessToken
        self.open_process_token.argtypes = [
            _HANDLE,
            _DWORD,
            ctypes.POINTER(_HANDLE),
        ]
        self.open_process_token.restype = _BOOL

        self.open_thread_token = self._advapi32.OpenThreadToken
        self.open_thread_token.argtypes = [
            _HANDLE,
            _DWORD,
            _BOOL,
            ctypes.POINTER(_HANDLE),
        ]
        self.open_thread_token.restype = _BOOL

        self.get_token_information = self._advapi32.GetTokenInformation
        self.get_token_information.argtypes = [
            _HANDLE,
            ctypes.c_int,
            _HANDLE,
            _DWORD,
            ctypes.POINTER(_DWORD),
        ]
        self.get_token_information.restype = _BOOL

        self.get_length_sid = self._advapi32.GetLengthSid
        self.get_length_sid.argtypes = [_HANDLE]
        self.get_length_sid.restype = _DWORD

        self.create_well_known_sid = self._advapi32.CreateWellKnownSid
        self.create_well_known_sid.argtypes = [
            ctypes.c_int,
            _HANDLE,
            _HANDLE,
            ctypes.POINTER(_DWORD),
        ]
        self.create_well_known_sid.restype = _BOOL

        self.initialize_acl = self._advapi32.InitializeAcl
        self.initialize_acl.argtypes = [_HANDLE, _DWORD, _DWORD]
        self.initialize_acl.restype = _BOOL

        self.add_access_allowed_ace_ex = self._advapi32.AddAccessAllowedAceEx
        self.add_access_allowed_ace_ex.argtypes = [
            _HANDLE,
            _DWORD,
            _DWORD,
            _DWORD,
            _HANDLE,
        ]
        self.add_access_allowed_ace_ex.restype = _BOOL

        self.initialize_security_descriptor = (
            self._advapi32.InitializeSecurityDescriptor
        )
        self.initialize_security_descriptor.argtypes = [_HANDLE, _DWORD]
        self.initialize_security_descriptor.restype = _BOOL

        self.set_security_descriptor_owner = (
            self._advapi32.SetSecurityDescriptorOwner
        )
        self.set_security_descriptor_owner.argtypes = [_HANDLE, _HANDLE, _BOOL]
        self.set_security_descriptor_owner.restype = _BOOL

        self.set_security_descriptor_dacl = (
            self._advapi32.SetSecurityDescriptorDacl
        )
        self.set_security_descriptor_dacl.argtypes = [
            _HANDLE,
            _BOOL,
            _HANDLE,
            _BOOL,
        ]
        self.set_security_descriptor_dacl.restype = _BOOL

        self.set_security_descriptor_control = (
            self._advapi32.SetSecurityDescriptorControl
        )
        self.set_security_descriptor_control.argtypes = [
            _HANDLE,
            ctypes.c_uint16,
            ctypes.c_uint16,
        ]
        self.set_security_descriptor_control.restype = _BOOL

        self.is_valid_security_descriptor = (
            self._advapi32.IsValidSecurityDescriptor
        )
        self.is_valid_security_descriptor.argtypes = [_HANDLE]
        self.is_valid_security_descriptor.restype = _BOOL

        self.get_security_info = self._advapi32.GetSecurityInfo
        self.get_security_info.argtypes = [
            _HANDLE,
            ctypes.c_int,
            _DWORD,
            ctypes.POINTER(_HANDLE),
            ctypes.POINTER(_HANDLE),
            ctypes.POINTER(_HANDLE),
            ctypes.POINTER(_HANDLE),
            ctypes.POINTER(_HANDLE),
        ]
        self.get_security_info.restype = _DWORD

        self.get_security_descriptor_owner = (
            self._advapi32.GetSecurityDescriptorOwner
        )
        self.get_security_descriptor_owner.argtypes = [
            _HANDLE,
            ctypes.POINTER(_HANDLE),
            ctypes.POINTER(_BOOL),
        ]
        self.get_security_descriptor_owner.restype = _BOOL

        self.get_security_descriptor_dacl = (
            self._advapi32.GetSecurityDescriptorDacl
        )
        self.get_security_descriptor_dacl.argtypes = [
            _HANDLE,
            ctypes.POINTER(_BOOL),
            ctypes.POINTER(_HANDLE),
            ctypes.POINTER(_BOOL),
        ]
        self.get_security_descriptor_dacl.restype = _BOOL

        self.get_security_descriptor_control = (
            self._advapi32.GetSecurityDescriptorControl
        )
        self.get_security_descriptor_control.argtypes = [
            _HANDLE,
            ctypes.POINTER(ctypes.c_uint16),
            ctypes.POINTER(_DWORD),
        ]
        self.get_security_descriptor_control.restype = _BOOL

        self.get_acl_information = self._advapi32.GetAclInformation
        self.get_acl_information.argtypes = [
            _HANDLE,
            _HANDLE,
            _DWORD,
            ctypes.c_int,
        ]
        self.get_acl_information.restype = _BOOL

        self.get_ace = self._advapi32.GetAce
        self.get_ace.argtypes = [
            _HANDLE,
            _DWORD,
            ctypes.POINTER(_HANDLE),
        ]
        self.get_ace.restype = _BOOL

        self.equal_sid = self._advapi32.EqualSid
        self.equal_sid.argtypes = [_HANDLE, _HANDLE]
        self.equal_sid.restype = _BOOL

        self.nt_create_file = self._ntdll.NtCreateFile
        self.nt_create_file.argtypes = [
            ctypes.POINTER(_HANDLE),
            _DWORD,
            ctypes.POINTER(_OBJECT_ATTRIBUTES),
            ctypes.POINTER(_IO_STATUS_BLOCK),
            _HANDLE,
            _DWORD,
            _DWORD,
            _DWORD,
            _DWORD,
            _HANDLE,
            _DWORD,
        ]
        self.nt_create_file.restype = _NTSTATUS

        self.nt_set_information_file = self._ntdll.NtSetInformationFile
        self.nt_set_information_file.argtypes = [
            _HANDLE,
            ctypes.POINTER(_IO_STATUS_BLOCK),
            _HANDLE,
            _DWORD,
            _DWORD,
        ]
        self.nt_set_information_file.restype = _NTSTATUS

        self.nt_close = self._ntdll.NtClose
        self.nt_close.argtypes = [_HANDLE]
        self.nt_close.restype = _NTSTATUS

        self.rtl_nt_status_to_dos_error = self._ntdll.RtlNtStatusToDosError
        self.rtl_nt_status_to_dos_error.argtypes = [_NTSTATUS]
        self.rtl_nt_status_to_dos_error.restype = _DWORD

    @staticmethod
    def last_error() -> int:
        return ctypes.get_last_error()


class _HandleState(Enum):
    OPEN = auto()
    PUBLISHED = auto()
    CLOSING = auto()
    CLOSED = auto()
    UNRESOLVED = auto()


@contextmanager
def _borrow_owned_handle(owner):
    with owner._state_lock:
        handle = owner._require_open_handle()
        thread_id = threading.get_ident()
        if (
            owner._active_operation_count
            and owner._active_operation_owner != thread_id
        ):
            raise WindowsAtomicError("Native handle is active on another thread")
        owner._active_operation_owner = thread_id
        owner._active_operation_count += 1
        try:
            yield handle
        finally:
            owner._active_operation_count -= 1
            if owner._active_operation_count == 0:
                owner._active_operation_owner = None


class _OwnedDirectoryHandle:
    __slots__ = (
        "_handle",
        "_api",
        "_native_close",
        "_close_error",
        "_state",
        "_state_lock",
        "_active_operation_owner",
        "_active_operation_count",
        "volume",
    )

    def __init__(
        self,
        handle: int,
        api: _NativeApi,
        *,
        native_close: bool,
        volume: _VolumeIdentity | None = None,
    ) -> None:
        self._handle = handle
        self._api = api
        self._native_close = native_close
        self._close_error: BaseException | None = None
        self._state = _HandleState.OPEN
        self._state_lock = threading.RLock()
        self._active_operation_owner: int | None = None
        self._active_operation_count = 0
        self.volume = volume

    @property
    def _value(self) -> int:
        with self._state_lock:
            return self._require_open_handle()

    def _require_open_handle(self) -> int:
        if self._state is _HandleState.UNRESOLVED:
            raise WindowsAtomicError(
                "Directory handle close is unresolved; native handle reuse is prohibited"
            ) from self._close_error
        if self._state is not _HandleState.OPEN or self._handle is None:
            raise WindowsAtomicError("Directory handle is already closed")
        return self._handle

    @contextmanager
    def _borrow(self):
        with _borrow_owned_handle(self) as handle:
            yield handle

    def close(self) -> None:
        with self._state_lock:
            if self._state is _HandleState.CLOSED:
                return
            if self._state is _HandleState.UNRESOLVED:
                raise self._close_error
            if self._state is _HandleState.CLOSING:
                raise WindowsAtomicError("Directory handle close is already in progress")
            if (
                self._active_operation_count
                and self._active_operation_owner == threading.get_ident()
            ):
                raise WindowsAtomicError(
                    "Cannot close directory handle during an active operation"
                )

            handle = self._require_open_handle()
            self._state = _HandleState.CLOSING
            try:
                if self._native_close:
                    status = _signed_ntstatus(self._api.nt_close(handle))
                    if status < 0 or status == _STATUS_PENDING:
                        raise _ntstatus_error(
                            "NtClose",
                            status,
                            self._api.rtl_nt_status_to_dos_error,
                        )
                elif not self._api.close_handle(handle):
                    code = self._api.last_error()
                    raise OSError(code, f"CloseHandle failed (Win32 error {code})")
            except BaseException as error:
                self._close_error = error
                self._state = _HandleState.UNRESOLVED
                _retain_unresolved_resource(
                    "directory",
                    int(handle),
                    error,
                    self._api,
                    owner=self,
                )
                raise
            self._handle = None
            self._state = _HandleState.CLOSED

    def __enter__(self) -> _OwnedDirectoryHandle:
        with self._borrow():
            pass
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


def _close_directory_preserving_primary(
    directory: _OwnedDirectoryHandle,
    primary_error: BaseException,
) -> None:
    try:
        directory.close()
    except Exception as cleanup_error:
        primary_error.add_note(
            "Directory-handle cleanup also failed: "
            + str(cleanup_error)
        )


def _native_api() -> _NativeApi:
    return _NativeApi()


def _raise_win32(operation: str, api: _NativeApi) -> None:
    code = int(api.last_error())
    raise WindowsAtomicError(operation, winerror=code)


def _query_attributes(handle: int, api: _NativeApi) -> int:
    information = _FILE_ATTRIBUTE_TAG_INFO()
    if not api.get_file_information_by_handle_ex(
        handle,
        _FILE_ATTRIBUTE_TAG_INFO_CLASS,
        ctypes.byref(information),
        ctypes.sizeof(information),
    ):
        _raise_win32("GetFileInformationByHandleEx", api)
    attributes = int(information.file_attributes)
    if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Reparse-point directories are unsupported")
    if not attributes & _FILE_ATTRIBUTE_DIRECTORY:
        raise ValueError("Path component is not a directory")
    return attributes


def _query_file_id(handle: int, api: _NativeApi) -> tuple[int, bytes]:
    information = _FILE_ID_INFO()
    if not api.get_file_information_by_handle_ex(
        handle,
        _FILE_ID_INFO_CLASS,
        ctypes.byref(information),
        ctypes.sizeof(information),
    ):
        _raise_win32("GetFileInformationByHandleEx(FILE_ID_INFO)", api)
    return int(information.volume_serial_number), bytes(information.file_id)

def _query_volume(handle: int, api: _NativeApi) -> _VolumeIdentity:
    serial = _DWORD()
    max_component = _DWORD()
    flags = _DWORD()
    file_system_name = ctypes.create_unicode_buffer(64)
    if not api.get_volume_information_by_handle_w(
        handle,
        None,
        0,
        ctypes.byref(serial),
        ctypes.byref(max_component),
        ctypes.byref(flags),
        file_system_name,
        len(file_system_name),
    ):
        _raise_win32("GetVolumeInformationByHandleW", api)
    if file_system_name.value.casefold() != "ntfs":
        raise UnsupportedPlatformError("Only local NTFS volumes are supported")
    if not flags.value & _FILE_PERSISTENT_ACLS:
        raise UnsupportedPlatformError("Volume does not support persistent ACLs")
    if not 0 < max_component.value <= 255:
        raise UnsupportedPlatformError("Unsupported volume component-length limit")
    return _VolumeIdentity(
        int(serial.value),
        file_system_name.value.casefold(),
        int(max_component.value),
    )


def _verify_handle_is_drive_root(
    handle: int,
    drive_root: str,
    api: _NativeApi,
) -> None:
    final_path = ctypes.create_unicode_buffer(32768)
    length = int(
        api.get_final_path_name_by_handle_w(
            handle,
            final_path,
            len(final_path),
            0,
        )
    )
    if length == 0 or length >= len(final_path):
        _raise_win32("GetFinalPathNameByHandleW", api)

    expected = "\\\\?\\" + drive_root
    if final_path.value.casefold() != expected.casefold():
        raise UnsupportedPlatformError(
            "Drive handle resolves to a non-local or non-root path"
        )


def _open_volume_root(
    drive_root: str,
    *,
    api: _NativeApi | None = None,
    extra_access: int = 0,
) -> _OwnedDirectoryHandle:
    if not isinstance(drive_root, str) or not _DRIVE_ROOT_RE.fullmatch(drive_root):
        raise ValueError("Expected a drive root such as 'C:\\'")
    api = api or _native_api()
    drive_type = int(api.get_drive_type_w(drive_root))
    if drive_type != _DRIVE_FIXED:
        raise UnsupportedPlatformError("Only fixed local drives are supported")

    desired_access = (
        _FILE_TRAVERSE
        | _FILE_READ_ATTRIBUTES
        | _READ_CONTROL
        | _SYNCHRONIZE
        | extra_access
    )
    handle = api.create_file_w(
        drive_root,
        desired_access,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle is None or handle == _INVALID_HANDLE_VALUE:
        _raise_win32("CreateFileW for drive root", api)

    owned = _OwnedDirectoryHandle(handle, api, native_close=False)
    try:
        with owned._borrow() as owned_handle:
            _query_attributes(owned_handle, api)
            _verify_handle_is_drive_root(owned_handle, drive_root, api)
            volume = _query_volume(owned_handle, api)
        owned.volume = volume
        return owned
    except BaseException as primary_error:
        _close_directory_preserving_primary(owned, primary_error)
        raise primary_error


def _make_unicode_string(
    value: str,
) -> tuple[_UNICODE_STRING, ctypes.Array[_WCHAR]]:
    encoded = value.encode("utf-16-le", "strict")
    code_units = len(encoded) // 2
    buffer = (_WCHAR * (code_units + 1))()
    if encoded:
        ctypes.memmove(buffer, encoded, len(encoded))
    result = _UNICODE_STRING()
    result.length = len(encoded)
    result.maximum_length = len(encoded) + ctypes.sizeof(_WCHAR)
    result.buffer = ctypes.cast(buffer, ctypes.POINTER(_WCHAR))
    return result, buffer


def _build_file_rename_info(
    parent_handle: int,
    basename: str,
) -> tuple[ctypes.Array[ctypes.c_char], int]:
    """Build a legacy FILE_RENAME_INFO buffer for handle-relative publication."""
    if not isinstance(basename, str) or not basename:
        raise ValueError("Destination basename must be a non-empty string")

    encoded_name = basename.encode("utf-16-le", "strict")
    if not encoded_name:
        raise ValueError("Destination basename must not be empty")
    if len(encoded_name) > 0xFFFFFFFF:
        raise ValueError("Destination basename is too long for FILE_RENAME_INFO")

    name_offset = _FILE_RENAME_INFO.file_name.offset
    total_size = name_offset + len(encoded_name)

    buffer = ctypes.create_string_buffer(total_size)
    information = ctypes.cast(
        buffer,
        ctypes.POINTER(_FILE_RENAME_INFO),
    ).contents

    information.replace_if_exists = 0
    information.root_directory = parent_handle
    information.file_name_length = len(encoded_name)
    ctypes.memmove(
        ctypes.addressof(buffer) + name_offset,
        encoded_name,
        len(encoded_name),
    )
    return buffer, total_size


def _checked_win32(result: int, operation: str, api: _NativeApi) -> None:
    if not result:
        _raise_win32(operation, api)


def _get_process_user_sid(api: _NativeApi) -> ctypes.Array[ctypes.c_char]:
    thread_token = _HANDLE()
    if api.open_thread_token(
        api.get_current_thread(),
        _TOKEN_QUERY,
        1,
        ctypes.byref(thread_token),
    ):
        try:
            raise UnsupportedPlatformError(
                "Impersonated threads are unsupported for secure temp creation"
            )
        except BaseException as error:
            cleanup_error = _attempt_raw_handle_close(
                thread_token.value,
                api,
                "thread token",
                native_close=False,
            )
            if cleanup_error is not None:
                error.add_note(
                    "Thread-token cleanup failed: "
                    + str(cleanup_error)
                )
            raise
    thread_error = api.last_error()
    if thread_error != _ERROR_NO_TOKEN:
        raise OSError(
            thread_error,
            f"OpenThreadToken failed (Win32 error {thread_error})",
        )

    token = _HANDLE()
    _checked_win32(
        api.open_process_token(
            api.get_current_process(),
            _TOKEN_QUERY,
            ctypes.byref(token),
        ),
        "OpenProcessToken",
        api,
    )
    primary_error: BaseException | None = None
    try:
        required = _DWORD()
        api.get_token_information(
            token,
            _TOKEN_USER_CLASS,
            None,
            0,
            ctypes.byref(required),
        )
        error = api.last_error()
        if error != _ERROR_INSUFFICIENT_BUFFER or required.value < ctypes.sizeof(
            _TOKEN_USER
        ):
            raise OSError(
                error,
                f"GetTokenInformation size query failed (Win32 error {error})",
            )
        token_user_buffer = ctypes.create_string_buffer(required.value)
        _checked_win32(
            api.get_token_information(
                token,
                _TOKEN_USER_CLASS,
                token_user_buffer,
                required.value,
                ctypes.byref(required),
            ),
            "GetTokenInformation(TokenUser)",
            api,
        )
        token_user = ctypes.cast(
            token_user_buffer,
            ctypes.POINTER(_TOKEN_USER),
        ).contents
        sid_length = int(api.get_length_sid(token_user.user_sid))
        if sid_length <= 0:
            _raise_win32("GetLengthSid", api)
        return ctypes.create_string_buffer(
            ctypes.string_at(token_user.user_sid, sid_length),
            sid_length,
        )
    except BaseException as error:
        primary_error = error
        raise
    finally:
        cleanup_error = _attempt_raw_handle_close(
            token.value,
            api,
            "process token",
            native_close=False,
        )
        if cleanup_error is not None:
            if primary_error is not None:
                primary_error.add_note(str(cleanup_error))
            else:
                raise cleanup_error


def _make_well_known_sid(
    api: _NativeApi,
    sid_type: int,
) -> ctypes.Array[ctypes.c_char]:
    sid_buffer = ctypes.create_string_buffer(68)
    sid_length = _DWORD(len(sid_buffer))
    _checked_win32(
        api.create_well_known_sid(
            sid_type,
            None,
            sid_buffer,
            ctypes.byref(sid_length),
        ),
        "CreateWellKnownSid",
        api,
    )
    if not 0 < sid_length.value <= len(sid_buffer):
        raise WindowsAtomicError("CreateWellKnownSid returned an invalid SID size")
    return sid_buffer


def _build_temp_security_descriptor(api: _NativeApi) -> _SecurityDescriptorBundle:
    user_sid = _get_process_user_sid(api)
    system_sid = _make_well_known_sid(api, _WELL_KNOWN_LOCAL_SYSTEM_SID)
    administrators_sid = _make_well_known_sid(
        api,
        _WELL_KNOWN_BUILTIN_ADMINISTRATORS_SID,
    )
    sid_buffers_list: list[ctypes.Array[ctypes.c_char]] = []
    for candidate in (user_sid, system_sid, administrators_sid):
        if not any(api.equal_sid(candidate, existing) for existing in sid_buffers_list):
            sid_buffers_list.append(candidate)
    sid_buffers = tuple(sid_buffers_list)
    sid_lengths = tuple(int(api.get_length_sid(sid)) for sid in sid_buffers)
    if any(length <= 0 or length > len(sid) for length, sid in zip(sid_lengths, sid_buffers)):
        raise WindowsAtomicError("Unable to validate a security identifier")

    acl_size = 8 + sum(8 + length for length in sid_lengths)
    acl = ctypes.create_string_buffer(acl_size)
    _checked_win32(
        api.initialize_acl(acl, acl_size, _ACL_REVISION),
        "InitializeAcl",
        api,
    )
    for sid in sid_buffers:
        _checked_win32(
            api.add_access_allowed_ace_ex(
                acl,
                _ACL_REVISION,
                0,
                _FILE_ALL_ACCESS,
                sid,
            ),
            "AddAccessAllowedAceEx",
            api,
        )

    descriptor = _SECURITY_DESCRIPTOR()
    descriptor_pointer = ctypes.byref(descriptor)
    _checked_win32(
        api.initialize_security_descriptor(
            descriptor_pointer,
            _SECURITY_DESCRIPTOR_REVISION,
        ),
        "InitializeSecurityDescriptor",
        api,
    )
    _checked_win32(
        api.set_security_descriptor_owner(
            descriptor_pointer,
            user_sid,
            0,
        ),
        "SetSecurityDescriptorOwner",
        api,
    )
    _checked_win32(
        api.set_security_descriptor_dacl(
            descriptor_pointer,
            1,
            acl,
            0,
        ),
        "SetSecurityDescriptorDacl",
        api,
    )
    _checked_win32(
        api.set_security_descriptor_control(
            descriptor_pointer,
            _SE_DACL_PROTECTED,
            _SE_DACL_PROTECTED,
        ),
        "SetSecurityDescriptorControl",
        api,
    )
    _checked_win32(
        api.is_valid_security_descriptor(descriptor_pointer),
        "IsValidSecurityDescriptor",
        api,
    )
    return _SecurityDescriptorBundle(
        descriptor,
        acl,
        user_sid,
        system_sid,
        administrators_sid,
    )


def _verify_temp_security(
    handle: int,
    security: _SecurityDescriptorBundle,
    api: _NativeApi,
) -> None:
    returned_descriptor = _HANDLE()
    error = int(
        api.get_security_info(
            handle,
            _SE_FILE_OBJECT,
            _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            ctypes.byref(returned_descriptor),
        )
    )
    if error:
        raise WindowsAtomicError("GetSecurityInfo", winerror=error)
    primary_error: BaseException | None = None
    try:
        descriptor = returned_descriptor
        _checked_win32(
            api.is_valid_security_descriptor(descriptor),
            "IsValidSecurityDescriptor(created temp)",
            api,
        )
        owner_sid = _HANDLE()
        owner_defaulted = _BOOL()
        _checked_win32(
            api.get_security_descriptor_owner(
                descriptor,
                ctypes.byref(owner_sid),
                ctypes.byref(owner_defaulted),
            ),
            "GetSecurityDescriptorOwner",
            api,
        )
        if not owner_sid.value or not api.equal_sid(owner_sid, security.user_sid):
            raise WindowsAtomicError("Temporary file owner does not match process user")
        if owner_defaulted.value:
            raise WindowsAtomicError("Temporary file owner was not explicitly set")

        control = ctypes.c_uint16()
        descriptor_revision = _DWORD()
        _checked_win32(
            api.get_security_descriptor_control(
                descriptor,
                ctypes.byref(control),
                ctypes.byref(descriptor_revision),
            ),
            "GetSecurityDescriptorControl",
            api,
        )
        if not control.value & _SE_DACL_PROTECTED:
            raise WindowsAtomicError("Temporary file DACL is not protected")

        dacl_present = _BOOL()
        dacl = _HANDLE()
        dacl_defaulted = _BOOL()
        _checked_win32(
            api.get_security_descriptor_dacl(
                descriptor,
                ctypes.byref(dacl_present),
                ctypes.byref(dacl),
                ctypes.byref(dacl_defaulted),
            ),
            "GetSecurityDescriptorDacl",
            api,
        )
        if not dacl_present.value or not dacl.value:
            raise WindowsAtomicError("Temporary file has a missing or null DACL")
        if dacl_defaulted.value:
            raise WindowsAtomicError("Temporary file DACL was not explicitly set")

        acl_information = _ACL_SIZE_INFORMATION()
        _checked_win32(
            api.get_acl_information(
                dacl,
                ctypes.byref(acl_information),
                ctypes.sizeof(acl_information),
                _ACL_SIZE_INFORMATION_CLASS,
            ),
            "GetAclInformation",
            api,
        )
        expected_sids_list: list[ctypes.Array[ctypes.c_char]] = []
        for candidate in (
            security.user_sid,
            security.system_sid,
            security.administrators_sid,
        ):
            if not any(api.equal_sid(candidate, existing) for existing in expected_sids_list):
                expected_sids_list.append(candidate)
        expected_sids = tuple(expected_sids_list)
        if acl_information.ace_count != len(expected_sids):
            raise WindowsAtomicError("Temporary file DACL contains unexpected ACEs")

        matched_sids: list[bool] = [False] * len(expected_sids)
        for ace_index in range(acl_information.ace_count):
            ace_pointer = _HANDLE()
            _checked_win32(
                api.get_ace(dacl, ace_index, ctypes.byref(ace_pointer)),
                "GetAce",
                api,
            )
            header = ctypes.cast(
                ace_pointer,
                ctypes.POINTER(_ACE_HEADER),
            ).contents
            if (
                header.ace_type != _ACCESS_ALLOWED_ACE_TYPE
                or header.ace_flags != 0
                or header.ace_size < ctypes.sizeof(_ACCESS_ALLOWED_ACE)
            ):
                raise WindowsAtomicError(
                    "Temporary file DACL contains a noncanonical ACE"
                )
            ace = ctypes.cast(
                ace_pointer,
                ctypes.POINTER(_ACCESS_ALLOWED_ACE),
            ).contents
            sid_pointer = _HANDLE(
                ace_pointer.value + _ACCESS_ALLOWED_ACE.sid_start.offset
            )
            if ace.mask != _FILE_ALL_ACCESS:
                raise WindowsAtomicError(
                    "Temporary file DACL grants unexpected access rights"
                )
            matches = [
                bool(api.equal_sid(sid_pointer, expected_sid))
                for expected_sid in expected_sids
            ]
            if matches.count(True) != 1:
                raise WindowsAtomicError(
                    "Temporary file DACL contains an unexpected trustee"
                )
            matched_sids[matches.index(True)] = True
        if not all(matched_sids):
            raise WindowsAtomicError("Temporary file DACL is missing a required trustee")
    except BaseException as error:
        primary_error = error
        raise
    finally:
        try:
            freed = api.local_free(returned_descriptor)
        except (KeyboardInterrupt, SystemExit) as control_error:
            _retain_unresolved_resource(
                "security descriptor allocation",
                int(returned_descriptor.value or 0),
                control_error,
                api,
            )
            raise
        except Exception as cleanup_error:
            _retain_unresolved_resource(
                "security descriptor allocation",
                int(returned_descriptor.value or 0),
                cleanup_error,
                api,
            )
            diagnostic = WindowsAtomicError(
                "LocalFree(security descriptor) raised during cleanup: "
                + str(cleanup_error),
                winerror=api.last_error(),
            )
            if primary_error is not None:
                primary_error.add_note(str(diagnostic))
            else:
                raise diagnostic
        else:
            if freed:
                cleanup_error = WindowsAtomicError(
                    "LocalFree(security descriptor)",
                    winerror=api.last_error(),
                )
                _retain_unresolved_resource(
                    "security descriptor allocation",
                    int(returned_descriptor.value or 0),
                    cleanup_error,
                    api,
                )
                if primary_error is not None:
                    primary_error.add_note(str(cleanup_error))
                else:
                    raise cleanup_error


class _OwnedTemporaryFile:
    """Private owner for a temp-file handle created through NtCreateFile."""

    __slots__ = (
        "_handle",
        "_api",
        "_close_error",
        "_deletion_marked",
        "_state",
        "_state_lock",
        "_active_operation_owner",
        "_active_operation_count",
        "name",
        "volume",
    )

    def __init__(
        self,
        handle: int,
        api: _NativeApi,
        name: str,
        volume: _VolumeIdentity,
    ) -> None:
        self._handle = handle
        self._api = api
        self._close_error: BaseException | None = None
        self._deletion_marked = False
        self._state = _HandleState.OPEN
        self._state_lock = threading.RLock()
        self._active_operation_owner: int | None = None
        self._active_operation_count = 0
        self.name = name
        self.volume = volume

    @property
    def _value(self) -> int:
        with self._state_lock:
            return self._require_open_handle()

    def _require_open_handle(self) -> int:
        if self._state is _HandleState.UNRESOLVED:
            raise WindowsAtomicError(
                "Temporary-file handle close is unresolved; native handle reuse is prohibited"
            ) from self._close_error
        if self._state is not _HandleState.OPEN or self._handle is None:
            raise WindowsAtomicError("Temporary-file handle is already closed")
        return self._handle

    @contextmanager
    def _borrow(self):
        with _borrow_owned_handle(self) as handle:
            yield handle

    def close(self) -> None:
        with self._state_lock:
            if self._state is _HandleState.CLOSED:
                return
            if self._state is _HandleState.UNRESOLVED:
                raise self._close_error
            if self._state is _HandleState.CLOSING:
                raise WindowsAtomicError(
                    "Temporary-file close is already in progress"
                )
            if (
                self._active_operation_count
                and self._active_operation_owner == threading.get_ident()
            ):
                raise WindowsAtomicError(
                    "Cannot close temporary file during an active operation"
                )

            if self._state not in (
                _HandleState.OPEN,
                _HandleState.PUBLISHED,
            ) or self._handle is None:
                raise WindowsAtomicError("Temporary-file handle is not available for closing")

            handle = self._handle
            self._state = _HandleState.CLOSING
            try:
                status = _signed_ntstatus(self._api.nt_close(handle))
                if status < 0 or status == _STATUS_PENDING:
                    raise _ntstatus_error(
                        "NtClose(temporary file)",
                        status,
                        self._api.rtl_nt_status_to_dos_error,
                    )
            except BaseException as error:
                self._close_error = error
                self._state = _HandleState.UNRESOLVED
                _retain_unresolved_resource(
                    "temporary file",
                    int(handle),
                    error,
                    self._api,
                    owner=self,
                )
                raise
            self._handle = None
            self._state = _HandleState.CLOSED

    def mark_for_deletion(self) -> None:
        with self._borrow() as handle:
            if self._state is _HandleState.UNRESOLVED:
                raise self._close_error
            if self._deletion_marked:
                return
            disposition = _FILE_DISPOSITION_INFO()
            disposition.delete_file = 1
            if not self._api.set_file_information_by_handle(
                handle,
                _FILE_DISPOSITION_INFO_CLASS,
                ctypes.byref(disposition),
                ctypes.sizeof(disposition),
            ):
                _raise_win32("SetFileInformationByHandle(FileDispositionInfo)", self._api)
            self._deletion_marked = True

    def discard(self) -> tuple[BaseException, ...]:
        with self._state_lock:
            errors: list[BaseException] = []
            if self._state is _HandleState.CLOSED:
                return ()
            if self._state is _HandleState.UNRESOLVED:
                return (self._close_error,)
            control_error: BaseException | None = None
            if self._state is not _HandleState.PUBLISHED:
                try:
                    self.mark_for_deletion()
                except (KeyboardInterrupt, SystemExit) as error:
                    control_error = error
                except Exception as error:
                    errors.append(error)
            try:
                self.close()
            except (KeyboardInterrupt, SystemExit) as error:
                if control_error is None:
                    control_error = error
                else:
                    control_error.add_note(
                        "Temporary-file close was interrupted during cleanup: "
                        + str(error)
                    )
            except Exception as error:
                errors.append(error)
            if control_error is not None:
                if errors:
                    control_error.add_note(
                        "Temporary-file ordinary cleanup failures: "
                        + "; ".join(str(error) for error in errors)
                    )
                raise control_error
            return tuple(errors)

    def write_all(self, data: bytes) -> None:
        with self._borrow() as handle:
            if not isinstance(data, bytes):
                raise TypeError("Temporary baseline payload must be bytes")
            offset = 0
            while offset < len(data):
                length = min(len(data) - offset, _MAX_WRITE_CHUNK)
                buffer = ctypes.create_string_buffer(data[offset : offset + length])
                written = _DWORD()
                if not self._api.write_file(
                    handle,
                    buffer,
                    length,
                    ctypes.byref(written),
                    None,
                ):
                    _raise_win32("WriteFile(temporary baseline)", self._api)
                if written.value == 0:
                    raise OSError("WriteFile made no progress writing temporary baseline")
                if written.value > length:
                    raise WindowsAtomicError("WriteFile reported an invalid byte count")
                offset += written.value

    def flush(self) -> None:
        with self._borrow() as handle:
            if not self._api.flush_file_buffers(handle):
                _raise_win32("FlushFileBuffers(temporary baseline)", self._api)

    def __enter__(self) -> _OwnedTemporaryFile:
        with self._borrow():
            pass
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if exc_type is None:
            self.close()
        else:
            cleanup_errors = self.discard()
            if cleanup_errors and exc_value is not None:
                exc_value.add_note(
                    "Temporary-file cleanup failed; a temporary directory entry "
                    "may remain."
                )


def _publish_temporary_file(
    temporary: _OwnedTemporaryFile,
    parent: _OwnedDirectoryHandle,
    basename: str,
) -> None:
    """Atomically publish a temporary file relative to its destination directory."""
    if temporary._api is not parent._api:
        raise WindowsAtomicError(
            "Temporary file and destination directory use different native APIs"
        )

    if temporary.volume != parent.volume:
        raise WindowsAtomicError(
            "Temporary file and destination directory are on different volumes"
        )

    if parent.volume is None:
        raise UnsupportedPlatformError(
            "Destination directory has no verified volume"
        )

    _validate_component(
        basename,
        max_length=parent.volume.max_component_length,
    )

    first, second = sorted((temporary, parent), key=id)

    with first._state_lock:
        with second._state_lock:
            temporary_handle = temporary._require_open_handle()
            parent_handle = parent._require_open_handle()

            if temporary._active_operation_count or parent._active_operation_count:
                raise WindowsAtomicError(
                    "Cannot publish while either handle has an active operation"
                )

            rename_info, rename_info_size = _build_file_rename_info(
                parent_handle,
                basename,
            )

            io_status = _IO_STATUS_BLOCK()

            status = _signed_ntstatus(
                temporary._api.nt_set_information_file(
                    temporary_handle,
                    ctypes.byref(io_status),
                    ctypes.byref(rename_info),
                    rename_info_size,
                    _FILE_RENAME_INFORMATION_CLASS,
                )
            )

            if status < 0 or status == _STATUS_PENDING:
                raise _ntstatus_error(
                    "NtSetInformationFile(FileRenameInformation)",
                    status,
                    temporary._api.rtl_nt_status_to_dos_error,
                )

            temporary._state = _HandleState.PUBLISHED


def _cleanup_after_failure(
    temporary: _OwnedTemporaryFile,
    operation_error: BaseException,
) -> None:
    cleanup_errors = temporary.discard()
    if cleanup_errors:
        operation_error.add_note(
            "Temporary-file cleanup was incomplete; an orphaned temporary file "
            "may remain. Cleanup errors: "
            + "; ".join(str(error) for error in cleanup_errors)
        )


def _create_temporary_file(
    parent: _OwnedDirectoryHandle,
    *,
    name_factory: Callable[[int], str] | None = None,
) -> _OwnedTemporaryFile:
    if parent.volume is None:
        raise UnsupportedPlatformError("Parent directory has no verified volume")
    if not parent._api:
        raise UnsupportedPlatformError("Parent directory handle is unavailable")
    api = parent._api
    security = _build_temp_security_descriptor(api)
    name_factory = name_factory or (lambda nbytes: secrets.token_hex(nbytes))
    desired_access = (
        _FILE_WRITE_DATA | _FILE_READ_ATTRIBUTES | _READ_CONTROL | _DELETE | _SYNCHRONIZE
    )
    options = (
        _FILE_NON_DIRECTORY_FILE
        | _FILE_OPEN_REPARSE_POINT
        | _FILE_SYNCHRONOUS_IO_NONALERT
    )

    for _attempt in range(_TEMP_NAME_ATTEMPTS):
        name = f".sentinellite-{name_factory(16)}.tmp"
        _validate_component(name, max_length=parent.volume.max_component_length)
        unicode_name, name_buffer = _make_unicode_string(name)
        object_attributes = _OBJECT_ATTRIBUTES()
        object_attributes.length = ctypes.sizeof(_OBJECT_ATTRIBUTES)
        object_attributes.object_name = ctypes.pointer(unicode_name)
        object_attributes.attributes = _OBJ_CASE_INSENSITIVE
        object_attributes.security_descriptor = ctypes.cast(
            ctypes.byref(security.descriptor),
            _HANDLE,
        )

        file_handle = _HANDLE()
        io_status = _IO_STATUS_BLOCK()
        with parent._borrow() as parent_handle:
            object_attributes.root_directory = parent_handle
            status = _signed_ntstatus(
                api.nt_create_file(
                    ctypes.byref(file_handle),
                    desired_access,
                    ctypes.byref(object_attributes),
                    ctypes.byref(io_status),
                    None,
                    _FILE_ATTRIBUTE_NORMAL,
                    0,
                    _FILE_CREATE,
                    options,
                    None,
                    0,
                )
            )
        del name_buffer
        unsigned_status = status & 0xFFFFFFFF
        if unsigned_status == _STATUS_OBJECT_NAME_COLLISION:
            if file_handle.value not in (None, _INVALID_HANDLE_VALUE):
                close_error = _attempt_raw_handle_close(
                    file_handle.value,
                    api,
                    "collision temp file",
                    native_close=True,
                )
                if close_error is not None:
                    raise close_error
            continue
        if status < 0 or status == _STATUS_PENDING:
            failure = _ntstatus_error(
                "NtCreateFile(temporary baseline)",
                status,
                api.rtl_nt_status_to_dos_error,
            )
            if file_handle.value not in (None, _INVALID_HANDLE_VALUE):
                cleanup_error = _attempt_raw_handle_close(
                    file_handle.value,
                    api,
                    "failed temp creation",
                    native_close=True,
                )
                if cleanup_error is not None:
                    failure.add_note(
                        "Could not close the unexpected handle returned on failed "
                        "temp creation; cleanup failed: "
                        + str(cleanup_error)
                        + "; a directory entry may remain."
                    )
            if status == _STATUS_PENDING:
                failure.add_note(
                    "NtCreateFile unexpectedly returned STATUS_PENDING despite "
                    "synchronous options; whether the temporary entry was created "
                    "is indeterminate."
                )
            raise failure
        if file_handle.value in (None, _INVALID_HANDLE_VALUE):
            raise WindowsAtomicError(
                "NtCreateFile succeeded without returning a temp-file handle",
                ntstatus=status,
            )

        temporary = _OwnedTemporaryFile(file_handle.value, api, name, parent.volume)
        if io_status.information != _FILE_CREATED:
            cleanup_errors: list[BaseException] = []
            try:
                temporary.close()
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as error:
                cleanup_errors.append(error)
            failure = WindowsAtomicError(
                "NtCreateFile did not confirm a newly created file; "
                "the returned entry was left untouched",
                ntstatus=status,
            )
            if cleanup_errors:
                failure.add_note(
                    "Closing the unexpected creation handle failed: "
                    + "; ".join(str(error) for error in cleanup_errors)
                )
            raise failure
        try:
            with temporary._borrow() as temporary_handle:
                _query_regular_file_attributes(temporary_handle, api)
                _verify_temp_security(temporary_handle, security, api)
            return temporary
        except BaseException as error:
            _cleanup_after_failure(temporary, error)
            raise

    raise WindowsAtomicError(
        f"Unable to create a unique temporary file after {_TEMP_NAME_ATTEMPTS} attempts"
    )


def _query_regular_file_attributes(handle: int, api: _NativeApi) -> int:
    information = _FILE_ATTRIBUTE_TAG_INFO()
    if not api.get_file_information_by_handle_ex(
        handle,
        _FILE_ATTRIBUTE_TAG_INFO_CLASS,
        ctypes.byref(information),
        ctypes.sizeof(information),
    ):
        _raise_win32("GetFileInformationByHandleEx(temp)", api)
    attributes = int(information.file_attributes)
    if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise WindowsAtomicError("Temporary file is unexpectedly a reparse point")
    if attributes & _FILE_ATTRIBUTE_DIRECTORY:
        raise WindowsAtomicError("Temporary file is unexpectedly a directory")
    return attributes


def _create_write_flush_temporary_file(
    parent: _OwnedDirectoryHandle,
    payload: bytes,
    *,
    name_factory: Callable[[int], str] | None = None,
) -> _OwnedTemporaryFile:
    if not isinstance(payload, bytes):
        raise TypeError("Temporary baseline payload must be bytes")
    temporary = _create_temporary_file(parent, name_factory=name_factory)
    try:
        temporary.write_all(payload)
        temporary.flush()
        return temporary
    except BaseException as error:
        _cleanup_after_failure(temporary, error)
        raise


def _open_directory_relative(
    parent: _OwnedDirectoryHandle,
    component: str,
    *,
    extra_access: int = 0,
) -> _OwnedDirectoryHandle:
    if parent.volume is None:
        raise UnsupportedPlatformError("Parent directory has no verified volume")
    _validate_component(component, max_length=parent.volume.max_component_length)
    api = parent._api
    name, name_buffer = _make_unicode_string(component)
    attributes = _OBJECT_ATTRIBUTES()
    attributes.length = ctypes.sizeof(_OBJECT_ATTRIBUTES)
    attributes.object_name = ctypes.pointer(name)
    attributes.attributes = _OBJ_CASE_INSENSITIVE

    directory_handle = _HANDLE()
    io_status = _IO_STATUS_BLOCK()
    desired_access = (
        _FILE_TRAVERSE
        | _FILE_READ_ATTRIBUTES
        | _READ_CONTROL
        | _SYNCHRONIZE
        | extra_access
    )
    options = (
        _FILE_DIRECTORY_FILE
        | _FILE_OPEN_REPARSE_POINT
        | _FILE_SYNCHRONOUS_IO_NONALERT
    )
    with parent._borrow() as parent_handle:
        attributes.root_directory = parent_handle
        status = _signed_ntstatus(
            api.nt_create_file(
                ctypes.byref(directory_handle),
                desired_access,
                ctypes.byref(attributes),
                ctypes.byref(io_status),
                None,
                0,
                _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
                _FILE_OPEN,
                options,
                None,
                0,
            )
        )
    del name_buffer
    if status < 0 or status == _STATUS_PENDING:
        if directory_handle.value not in (None, _INVALID_HANDLE_VALUE):
            primary_error = _ntstatus_error(
                "NtCreateFile",
                status,
                api.rtl_nt_status_to_dos_error,
            )
            cleanup_error = _attempt_raw_handle_close(
                directory_handle.value,
                api,
                "failed directory creation",
                native_close=True,
            )
            if cleanup_error is not None:
                primary_error.add_note(
                    "Directory-handle cleanup also failed: "
                    + str(cleanup_error)
                )
            raise primary_error
        raise _ntstatus_error("NtCreateFile", status, api.rtl_nt_status_to_dos_error)
    if directory_handle.value in (None, _INVALID_HANDLE_VALUE):
        raise WindowsAtomicError("NtCreateFile succeeded without returning a handle")

    opened = _OwnedDirectoryHandle(
        directory_handle.value,
        api,
        native_close=True,
    )
    try:
        with opened._borrow() as opened_handle:
            _query_attributes(opened_handle, api)
            volume = _query_volume(opened_handle, api)
        if parent.volume is None or volume != parent.volume:
            raise UnsupportedPlatformError(
                "Directory component is not on the retained NTFS volume"
            )
        opened.volume = volume
        return opened
    except BaseException as primary_error:
        _close_directory_preserving_primary(opened, primary_error)
        raise primary_error


def _open_destination_parent(
    destination: os.PathLike[str] | str,
) -> tuple[_ParsedDestination, _OwnedDirectoryHandle]:
    parsed = _parse_destination(destination)
    parent_components = parsed.parent_components
    parent = _open_volume_root(
        parsed.drive_root,
        extra_access=_FILE_ADD_FILE if not parent_components else 0,
    )
    try:
        if parent.volume is None:
            raise UnsupportedPlatformError("Drive root has no verified volume")
        _validate_component(
            parsed.basename,
            max_length=parent.volume.max_component_length,
        )
        for index, component in enumerate(parent_components):
            extra_access = (
                _FILE_ADD_FILE if index == len(parent_components) - 1 else 0
            )
            child = _open_directory_relative(
                parent,
                component,
                extra_access=extra_access,
            )
            try:
                parent.close()
            except BaseException as parent_close_error:
                try:
                    child.close()
                except (KeyboardInterrupt, SystemExit):
                    raise
                except Exception as child_cleanup_error:
                    parent_close_error.add_note(
                        "Child directory-handle cleanup also failed: "
                        + str(child_cleanup_error)
                    )
                except BaseException as control_error:
                    raise control_error
                raise parent_close_error
            parent = child
        return parsed, parent
    except BaseException as primary_error:
        _close_directory_preserving_primary(parent, primary_error)
        raise primary_error
