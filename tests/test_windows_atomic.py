import ctypes
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from src import windows_atomic as atomic


class InstrumentedRLock:
    def __init__(self):
        self._lock = threading.RLock()
        self._watched_thread_id = None
        self.contended = threading.Event()

    def watch_current_thread(self):
        self._watched_thread_id = threading.get_ident()

    def __enter__(self):
        if threading.get_ident() == self._watched_thread_id:
            if not self._lock.acquire(blocking=False):
                self.contended.set()
                self._lock.acquire()
                return self
            self._lock.release()
        self._lock.acquire()
        return self

    def __exit__(self, _exc_type, _exc_value, _traceback):
        self._lock.release()
        return False


class FakeNativeApi:
    def __init__(self):
        self.drive_type = atomic._DRIVE_FIXED
        self.file_system = "NTFS"
        self.volume_flags = atomic._FILE_PERSISTENT_ACLS
        self.max_component_length = 255
        self.serial_number = 1234
        self.final_path = "\\\\?\\C:\\"
        self.attributes = {}
        self.created_handle = 100
        self.created_directory_handle = 101
        self.created_file_handle = 202
        self.nt_create_status = 0
        self.nt_close_status = 0
        self.nt_close_exception = None
        self.failed_create_handle = None
        self.win32_error = 5
        self.last_error_code = 5
        self.create_statuses = []
        self.write_results = []
        self.write_calls = []
        self.temp_contents = bytearray()
        self.flush_result = 1
        self.disposition_result = 1
        self.rename_result = 1
        self.rename_error = 5
        self.rename_calls = []
        self.nt_rename_status = 0
        self.nt_rename_calls = []
        self.close_result = 1
        self.close_handle_exception = None
        self.io_status_information = atomic._FILE_CREATED
        self.file_create_calls = []
        self.disposition_calls = []
        self.flush_calls = []
        self.closed_handles = []
        self.close_calls = []
        self.nt_close_calls = []
        self.create_file_calls = []
        self.nt_create_calls = []

    def create_file_w(self, *args):
        self.create_file_calls.append(args)
        return self.created_handle

    def get_drive_type_w(self, _drive_root):
        return self.drive_type

    def get_file_information_by_handle_ex(self, handle, info_class, output, _size):
        if info_class == atomic._FILE_ID_INFO_CLASS:
            if getattr(self, "file_id_query_result", 1) == 0:
                self.last_error_code = getattr(
                    self, "file_id_query_error", 5
                )
                return 0

            info = ctypes.cast(
                output, ctypes.POINTER(atomic._FILE_ID_INFO)
            ).contents
            info.volume_serial_number = getattr(
                self, "file_id_volume_serial", 0x123456789ABCDEF0
            )
            file_id = getattr(
                self, "file_id_bytes", bytes(range(16))
            )
            for index, value in enumerate(file_id):
                info.file_id[index] = value
            return 1

        info = ctypes.cast(
            output, ctypes.POINTER(atomic._FILE_ATTRIBUTE_TAG_INFO)
        ).contents
        info.file_attributes = self.attributes.get(
            handle, atomic._FILE_ATTRIBUTE_DIRECTORY
        )
        info.reparse_tag = 0
        return 1


    def get_final_path_name_by_handle_w(self, _handle, output, _size, _flags):
        output.value = self.final_path
        return len(self.final_path)

    def get_volume_information_by_handle_w(
        self,
        _handle,
        _volume_name,
        _volume_name_size,
        serial,
        max_component,
        flags,
        file_system_name,
        _file_system_name_size,
    ):
        ctypes.cast(serial, ctypes.POINTER(atomic._DWORD)).contents.value = (
            self.serial_number
        )
        ctypes.cast(max_component, ctypes.POINTER(atomic._DWORD)).contents.value = (
            self.max_component_length
        )
        ctypes.cast(flags, ctypes.POINTER(atomic._DWORD)).contents.value = (
            self.volume_flags
        )
        file_system_name.value = self.file_system
        return 1

    def nt_create_file(self, *args):
        self.nt_create_calls.append(args)
        if args[8] & atomic._FILE_NON_DIRECTORY_FILE:
            self.file_create_calls.append(args)
            status = self.create_statuses.pop(0) if self.create_statuses else 0
            if status < 0:
                if self.failed_create_handle is not None:
                    ctypes.cast(args[0], ctypes.POINTER(atomic._HANDLE)).contents.value = (
                        self.failed_create_handle
                    )
                return status
            ctypes.cast(args[0], ctypes.POINTER(atomic._HANDLE)).contents.value = (
                self.created_file_handle
            )
            self.attributes[self.created_file_handle] = atomic._FILE_ATTRIBUTE_NORMAL
            io_status = ctypes.cast(
                args[3], ctypes.POINTER(atomic._IO_STATUS_BLOCK)
            ).contents
            io_status.information = self.io_status_information
            return status
        ctypes.cast(args[0], ctypes.POINTER(atomic._HANDLE)).contents.value = (
            self.created_directory_handle
        )
        return self.nt_create_status

    def nt_set_information_file(
        self, handle, io_status_block, information, length, info_class
    ):
        rename_info = ctypes.cast(
            information,
            ctypes.POINTER(atomic._FILE_RENAME_INFO),
        ).contents

        filename = ctypes.string_at(
            ctypes.addressof(rename_info)
            + atomic._FILE_RENAME_INFO.file_name.offset,
            rename_info.file_name_length,
        )

        io_status = ctypes.cast(
            io_status_block,
            ctypes.POINTER(atomic._IO_STATUS_BLOCK),
        ).contents
        io_status.status = self.nt_rename_status
        io_status.information = 0

        self.nt_rename_calls.append(
            (
                handle,
                info_class,
                length,
                rename_info.replace_if_exists,
                rename_info.root_directory,
                filename,
            )
        )

        return self.nt_rename_status

    def nt_close(self, handle):
        self.nt_close_calls.append(handle)
        self.closed_handles.append(handle)
        if self.nt_close_exception is not None:
            raise self.nt_close_exception
        return self.nt_close_status

    def close_handle(self, handle):
        self.close_calls.append(handle)
        self.closed_handles.append(handle)
        if self.close_handle_exception is not None:
            raise self.close_handle_exception
        return self.close_result

    def rtl_nt_status_to_dos_error(self, _status):
        return 5

    def last_error(self):
        return self.last_error_code

    def write_file(self, _handle, buffer, length, written, _overlapped):
        self.write_calls.append(length)
        result = self.write_results.pop(0) if self.write_results else length
        if isinstance(result, tuple) and result[0] == "error":
            self.last_error_code = result[1]
            return 0
        count = min(int(result), int(length))
        self.temp_contents.extend(ctypes.string_at(buffer, count))
        ctypes.cast(written, ctypes.POINTER(atomic._DWORD)).contents.value = count
        return 1

    def flush_file_buffers(self, _handle):
        self.flush_calls.append(_handle)
        if not self.flush_result:
            self.last_error_code = 29
        return self.flush_result

    def set_file_information_by_handle(self, handle, info_class, info, size):
        if info_class == atomic._FILE_RENAME_INFO_CLASS:
            rename_info = ctypes.cast(
                info,
                ctypes.POINTER(atomic._FILE_RENAME_INFO),
            ).contents
            filename = ctypes.string_at(
                ctypes.addressof(rename_info) + atomic._FILE_RENAME_INFO.file_name.offset,
                rename_info.file_name_length,
            )
            self.rename_calls.append(
                (
                    handle,
                    info_class,
                    size,
                    rename_info.replace_if_exists,
                    rename_info.root_directory,
                    filename,
                )
            )
            if not self.rename_result:
                self.last_error_code = self.rename_error
            return self.rename_result

        self.disposition_calls.append((handle, info_class, size))
        if not self.disposition_result:
            self.last_error_code = 5
        return self.disposition_result

    def local_free(self, _pointer):
        return None


class FakeTokenCleanupApi:
    def __init__(self):
        self.last_error_code = atomic._ERROR_NO_TOKEN
        self.thread_token_present = True
        self.close_exception = None
        self.close_result = 1
        self.thread_token_handle = 501
        self.process_token_handle = 502
        self.close_calls = []

    def get_current_thread(self):
        return 301

    def get_current_process(self):
        return 302

    def open_thread_token(self, _thread, _access, _open_as_self, output):
        if self.thread_token_present:
            ctypes.cast(output, ctypes.POINTER(atomic._HANDLE)).contents.value = (
                self.thread_token_handle
            )
            return 1
        return 0

    def open_process_token(self, _process, _access, output):
        ctypes.cast(output, ctypes.POINTER(atomic._HANDLE)).contents.value = (
            self.process_token_handle
        )
        return 1

    def get_token_information(
        self,
        _token,
        _class,
        _information,
        _length,
        required,
    ):
        if required is not None:
            ctypes.cast(required, ctypes.POINTER(atomic._DWORD)).contents.value = (
                ctypes.sizeof(atomic._TOKEN_USER) - 1
            )
        self.last_error_code = atomic._ERROR_INSUFFICIENT_BUFFER
        return 0

    def close_handle(self, handle):
        self.close_calls.append(handle)
        if self.close_exception is not None:
            raise self.close_exception
        return self.close_result

    def last_error(self):
        return self.last_error_code


def make_test_security_bundle(security_api=None):
    if security_api is not None:
        return atomic._SecurityDescriptorBundle(
            security_api.descriptor,
            security_api.dacl,
            security_api.sid_buffers["user"],
            security_api.sid_buffers["system"],
            security_api.sid_buffers["admin"],
        )
    return atomic._SecurityDescriptorBundle(
        atomic._SECURITY_DESCRIPTOR(),
        ctypes.create_string_buffer(8),
        ctypes.create_string_buffer(b"user-sid"),
        ctypes.create_string_buffer(b"system-sid"),
        ctypes.create_string_buffer(b"admin-sid"),
    )


class FakeSecurityApi:
    def __init__(
        self,
        *,
        owner="user",
        protected=True,
        dacl=None,
        owner_defaulted=False,
        dacl_defaulted=False,
    ):
        self.owner = owner
        self.protected = protected
        self.owner_defaulted = owner_defaulted
        self.dacl_defaulted = dacl_defaulted
        self.local_free_exception = None
        self.last_error_code = 5
        self.dacl_entries = dacl or [
            ("user", atomic._FILE_ALL_ACCESS, 0),
            ("system", atomic._FILE_ALL_ACCESS, 0),
            ("admin", atomic._FILE_ALL_ACCESS, 0),
        ]
        self.sid_buffers = {
            sid: ctypes.create_string_buffer(sid.encode("ascii"))
            for sid in ("user", "system", "admin", "other")
        }
        self.descriptor = atomic._SECURITY_DESCRIPTOR()
        self.dacl = ctypes.create_string_buffer(8)
        self.ace_buffers = []
        for sid, mask, flags in self.dacl_entries:
            sid_bytes = sid.encode("ascii")
            ace_buffer = ctypes.create_string_buffer(
                ctypes.sizeof(atomic._ACCESS_ALLOWED_ACE)
            )
            ace = ctypes.cast(
                ace_buffer,
                ctypes.POINTER(atomic._ACCESS_ALLOWED_ACE),
            ).contents
            ace.header.ace_type = atomic._ACCESS_ALLOWED_ACE_TYPE
            ace.header.ace_flags = flags
            ace.header.ace_size = ctypes.sizeof(atomic._ACCESS_ALLOWED_ACE)
            ace.mask = mask
            ace.sid_start = 0
            self.ace_buffers.append((ace_buffer, sid_bytes))
        self.local_free_calls = []

    def get_security_info(self, _handle, _object, _flags, *_outputs):
        out = _outputs[-1]
        ctypes.cast(out, ctypes.POINTER(atomic._HANDLE)).contents.value = (
            ctypes.addressof(self.descriptor)
        )
        return 0

    @staticmethod
    def is_valid_security_descriptor(_descriptor):
        return 1

    def get_security_descriptor_owner(self, _descriptor, owner, defaulted):
        ctypes.cast(owner, ctypes.POINTER(atomic._HANDLE)).contents.value = (
            ctypes.addressof(self.sid_buffers[self.owner])
        )
        ctypes.cast(defaulted, ctypes.POINTER(atomic._BOOL)).contents.value = (
            self.owner_defaulted
        )
        return 1

    def get_security_descriptor_control(self, _descriptor, control, revision):
        value = atomic._SE_DACL_PROTECTED if self.protected else 0
        ctypes.cast(control, ctypes.POINTER(ctypes.c_uint16)).contents.value = value
        ctypes.cast(revision, ctypes.POINTER(atomic._DWORD)).contents.value = 1
        return 1

    def get_security_descriptor_dacl(self, _descriptor, present, dacl, defaulted):
        ctypes.cast(present, ctypes.POINTER(atomic._BOOL)).contents.value = 1
        ctypes.cast(dacl, ctypes.POINTER(atomic._HANDLE)).contents.value = (
            ctypes.addressof(self.dacl)
        )
        ctypes.cast(defaulted, ctypes.POINTER(atomic._BOOL)).contents.value = (
            self.dacl_defaulted
        )
        return 1

    def get_acl_information(self, _dacl, information, _size, _info_class):
        result = ctypes.cast(
            information,
            ctypes.POINTER(atomic._ACL_SIZE_INFORMATION),
        ).contents
        result.ace_count = len(self.ace_buffers)
        result.acl_bytes_in_use = 8 + len(self.ace_buffers) * 12
        result.acl_bytes_free = 0
        return 1

    def get_ace(self, _dacl, index, output):
        ace_buffer, sid_bytes = self.ace_buffers[index]
        ace = ctypes.cast(
            ace_buffer,
            ctypes.POINTER(atomic._ACCESS_ALLOWED_ACE),
        ).contents
        ctypes.memmove(
            ctypes.addressof(ace_buffer)
            + atomic._ACCESS_ALLOWED_ACE.sid_start.offset,
            sid_bytes,
            min(len(sid_bytes), 4),
        )
        ctypes.cast(output, ctypes.POINTER(atomic._HANDLE)).contents.value = (
            ctypes.addressof(ace_buffer)
        )
        return 1

    def equal_sid(self, left, right):
        def sid_bytes(pointer):
            if isinstance(pointer, ctypes.c_void_p):
                address = pointer.value
            elif isinstance(pointer, ctypes.Array):
                address = ctypes.addressof(pointer)
            else:
                address = pointer
            for key, buffer in self.sid_buffers.items():
                if address == ctypes.addressof(buffer):
                    return key.encode("ascii")
            for ace_buffer, value in self.ace_buffers:
                if address == (
                    ctypes.addressof(ace_buffer)
                    + atomic._ACCESS_ALLOWED_ACE.sid_start.offset
                ):
                    return value
            return b""

        return sid_bytes(left) == sid_bytes(right)

    def local_free(self, pointer):
        self.local_free_calls.append(pointer)
        if self.local_free_exception is not None:
            raise self.local_free_exception
        return None

    def last_error(self):
        return self.last_error_code


def unresolved_record_ids():
    return {
        id(record)
        for record in atomic._unresolved_native_resource_snapshot()
    }


def unresolved_records_since(before_ids, resource_value):
    return [
        record
        for record in atomic._unresolved_native_resource_snapshot()
        if id(record) not in before_ids and record.resource_value == resource_value
    ]


def run_concurrent_close(owner, api, close_method):
    native_close_entered = threading.Event()
    release_native_close = threading.Event()
    observed_lock = InstrumentedRLock()
    owner._state_lock = observed_lock
    close_errors = []
    original_close = getattr(api, close_method)

    def blocked_close(handle):
        native_close_entered.set()
        if not release_native_close.wait(5):
            raise AssertionError("Timed out waiting to release native close")
        return original_close(handle)

    setattr(api, close_method, blocked_close)

    def close_and_capture():
        try:
            owner.close()
        except BaseException as error:
            close_errors.append(error)

    first = threading.Thread(target=close_and_capture)
    first.start()
    if not native_close_entered.wait(5):
        release_native_close.set()
        first.join(5)
        raise AssertionError("First close did not reach the native API")

    def second_close():
        observed_lock.watch_current_thread()
        close_and_capture()

    second = threading.Thread(target=second_close)
    second.start()
    if not observed_lock.contended.wait(5):
        release_native_close.set()
        first.join(5)
        second.join(5)
        raise AssertionError("Second close did not contend on the owner lock")
    release_native_close.set()
    first.join(5)
    second.join(5)
    if first.is_alive() or second.is_alive():
        raise AssertionError("Concurrent close threads did not finish")
    return close_errors


def run_operation_versus_close(owner, api, operation, blocking_api_method=None):
    operation_entered = threading.Event()
    release_operation = threading.Event()
    observed_lock = InstrumentedRLock()
    owner._state_lock = observed_lock
    operation_errors = []
    close_errors = []

    if blocking_api_method is not None:
        original_operation = getattr(api, blocking_api_method)

        def blocked_operation(*args):
            operation_entered.set()
            if not release_operation.wait(5):
                raise AssertionError("Timed out waiting to release native operation")
            return original_operation(*args)

        setattr(api, blocking_api_method, blocked_operation)

    def run_operation():
        try:
            if blocking_api_method is None:
                operation_entered.set()
                if not release_operation.wait(5):
                    raise AssertionError("Timed out waiting to release borrowed handle")
            operation()
        except BaseException as error:
            operation_errors.append(error)

    def run_close():
        observed_lock.watch_current_thread()
        try:
            owner.close()
        except BaseException as error:
            close_errors.append(error)

    operation_thread = threading.Thread(target=run_operation)
    operation_thread.start()
    if not operation_entered.wait(5):
        release_operation.set()
        operation_thread.join(5)
        raise AssertionError("Operation did not reach its synchronization point")

    close_thread = threading.Thread(target=run_close)
    close_thread.start()
    if not observed_lock.contended.wait(5):
        release_operation.set()
        operation_thread.join(5)
        close_thread.join(5)
        raise AssertionError("Close did not contend with the active operation")
    if api.nt_close_calls or api.close_calls:
        release_operation.set()
        operation_thread.join(5)
        close_thread.join(5)
        raise AssertionError("Native close ran before the active operation completed")
    release_operation.set()
    operation_thread.join(5)
    close_thread.join(5)
    if operation_thread.is_alive() or close_thread.is_alive():
        raise AssertionError("Operation/close threads did not finish")
    return operation_errors, close_errors

class TestWindowsFileIdentity(unittest.TestCase):
    def setUp(self):
        self.api = FakeNativeApi()

    def test_query_file_id_returns_volume_serial_and_all_16_bytes(self):
        expected_serial = 0x123456789ABCDEF0
        expected_file_id = bytes(range(16))

        self.api.file_id_volume_serial = expected_serial
        self.api.file_id_bytes = expected_file_id

        serial, file_id = atomic._query_file_id(100, self.api)

        self.assertEqual(serial, expected_serial)
        self.assertEqual(file_id, expected_file_id)
        self.assertEqual(len(file_id), 16)

    def test_query_file_id_preserves_native_error(self):
        self.api.file_id_query_result = 0
        self.api.file_id_query_error = 87

        with self.assertRaises(atomic.WindowsAtomicError) as context:
            atomic._query_file_id(100, self.api)

        self.assertEqual(context.exception.winerror, 87)

class TestWindowsTemporaryFile(unittest.TestCase):
    def setUp(self):
        self.api = FakeNativeApi()
        self.parent = atomic._OwnedDirectoryHandle(
            self.api.created_handle,
            self.api,
            native_close=False,
            volume=atomic._VolumeIdentity(1234, "ntfs", 255),
        )
        self.security = make_test_security_bundle()
        self.build_patch = patch(
            "src.windows_atomic._build_temp_security_descriptor",
            return_value=self.security,
        )
        self.verify_patch = patch("src.windows_atomic._verify_temp_security")
        self.build_patch.start()
        self.verify_mock = self.verify_patch.start()
        self.addCleanup(self.build_patch.stop)
        self.addCleanup(self.verify_patch.stop)

    def create(self, **kwargs):
        return atomic._create_temporary_file(
            self.parent,
            name_factory=lambda _size: "a" * 32,
            **kwargs,
        )

    def test_concurrent_temporary_closes_call_native_close_once(self):
        temporary = self.create()

        errors = run_concurrent_close(temporary, self.api, "nt_close")
        temporary.close()

        self.assertEqual(errors, [])
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        self.assertIs(temporary._state, atomic._HandleState.CLOSED)

    def test_concurrent_failed_temporary_close_is_retained_without_retry(self):
        before = unresolved_record_ids()
        temporary = self.create()
        self.api.nt_close_status = -1

        errors = run_concurrent_close(temporary, self.api, "nt_close")
        with self.assertRaises(atomic.WindowsAtomicError):
            temporary.close()

        self.assertEqual(len(errors), 2)
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        self.assertIs(temporary._state, atomic._HandleState.UNRESOLVED)
        records = unresolved_records_since(before, self.api.created_file_handle)
        self.assertEqual(len(records), 1)
        self.assertIs(records[0].owner, temporary)

    def test_write_borrow_blocks_concurrent_temporary_close(self):
        temporary = self.create()

        operation_errors, close_errors = run_operation_versus_close(
            temporary,
            self.api,
            lambda: temporary.write_all(b"payload"),
            blocking_api_method="write_file",
        )

        self.assertEqual(operation_errors, [])
        self.assertEqual(close_errors, [])
        self.assertEqual(self.api.temp_contents, b"payload")
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])

    def test_flush_borrow_blocks_concurrent_temporary_close(self):
        temporary = self.create()

        operation_errors, close_errors = run_operation_versus_close(
            temporary,
            self.api,
            temporary.flush,
            blocking_api_method="flush_file_buffers",
        )

        self.assertEqual(operation_errors, [])
        self.assertEqual(close_errors, [])
        self.assertEqual(self.api.flush_calls, [self.api.created_file_handle])
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])

    def test_reentrant_temporary_close_is_rejected_during_write(self):
        temporary = self.create()
        close_errors = []
        original_write = self.api.write_file

        def reentrant_write(*args):
            try:
                temporary.close()
            except atomic.WindowsAtomicError as error:
                close_errors.append(error)
            return original_write(*args)

        self.api.write_file = reentrant_write
        temporary.write_all(b"payload")

        self.assertEqual(len(close_errors), 1)
        self.assertIn("active operation", str(close_errors[0]))
        self.assertEqual(self.api.nt_close_calls, [])
        self.assertIs(temporary._state, atomic._HandleState.OPEN)
        temporary.close()
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])

    def test_publish_uses_handle_relative_no_replace_rename(self):
        temporary = self.create()

        atomic._publish_temporary_file(
            temporary,
            self.parent,
            "baseline.json",
        )

        self.assertIs(
            temporary._state,
            atomic._HandleState.PUBLISHED,
        )
        self.assertEqual(len(self.api.nt_rename_calls), 1)

        (
            handle,
            info_class,
            size,
            replace_if_exists,
            root_directory,
            filename,
        ) = self.api.nt_rename_calls[0]

        self.assertEqual(handle, self.api.created_file_handle)
        self.assertEqual(
            info_class,
            atomic._FILE_RENAME_INFORMATION_CLASS,
        )
        self.assertEqual(replace_if_exists, 0)
        self.assertEqual(root_directory, self.api.created_handle)
        self.assertEqual(filename, "baseline.json".encode("utf-16-le"))
        self.assertGreater(size, len(filename))
        self.assertEqual(self.api.disposition_calls, [])

        temporary.discard()

        self.assertEqual(
            self.api.nt_close_calls,
            [self.api.created_file_handle],
        )
        self.assertEqual(self.api.disposition_calls, [])

    def test_publish_failure_preserves_open_state_and_native_error(self):
        temporary = self.create()
        self.api.nt_rename_status = -1073741771

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            atomic._publish_temporary_file(
                temporary,
                self.parent,
                "baseline.json",
            )

        self.assertEqual(raised.exception.ntstatus, -1073741771)
        self.assertEqual(raised.exception.winerror, 5)
        self.assertIs(temporary._state, atomic._HandleState.OPEN)
        self.assertEqual(len(self.api.nt_rename_calls), 1)

        temporary.discard()

        self.assertEqual(len(self.api.disposition_calls), 1)
        self.assertEqual(
            self.api.nt_close_calls,
            [self.api.created_file_handle],
        )



    def test_create_uses_exclusive_relative_file_create_and_secure_descriptor(self):
        temporary = self.create()
        arguments = self.api.file_create_calls[0]
        attributes = ctypes.cast(
            arguments[2],
            ctypes.POINTER(atomic._OBJECT_ATTRIBUTES),
        ).contents
        self.assertEqual(attributes.root_directory, self.api.created_handle)
        self.assertTrue(attributes.security_descriptor)
        self.assertEqual(arguments[1], (
            atomic._FILE_WRITE_DATA
            | atomic._FILE_READ_ATTRIBUTES
            | atomic._READ_CONTROL
            | atomic._DELETE
            | atomic._SYNCHRONIZE
        ))
        self.assertEqual(arguments[6], 0)
        self.assertEqual(arguments[7], atomic._FILE_CREATE)
        self.assertEqual(
            arguments[8],
            atomic._FILE_NON_DIRECTORY_FILE
            | atomic._FILE_OPEN_REPARSE_POINT
            | atomic._FILE_SYNCHRONOUS_IO_NONALERT,
        )
        self.assertEqual(arguments[5], atomic._FILE_ATTRIBUTE_NORMAL)
        self.assertTrue(re.fullmatch(r"\.sentinellite-[0-9a-f]{32}\.tmp", temporary.name))
        self.assertEqual(temporary.volume, self.parent.volume)
        self.verify_mock.assert_called_once_with(
            self.api.created_file_handle,
            self.security,
            self.api,
        )
        temporary.discard()

    def test_io_status_cleanup_ordinary_exception_preserves_creation_status(self):
        before = unresolved_record_ids()
        self.api.io_status_information = 1
        self.api.nt_close_status = -1

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            self.create()

        self.assertEqual(raised.exception.ntstatus, 0)
        self.assertTrue(
            any(
                "Closing the unexpected creation handle failed" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        records = unresolved_records_since(before, self.api.created_file_handle)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].resource_type, "temporary file")
        self.assertIsInstance(records[0].owner, atomic._OwnedTemporaryFile)

    def test_io_status_cleanup_keyboard_interrupt_is_not_swallowed(self):
        self.api.io_status_information = 1
        self.api.nt_close_exception = KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            self.create()

        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])

    def test_collision_retries_boundedly_without_opening_existing_entry(self):
        self.api.create_statuses = [
            atomic._signed_ntstatus(atomic._STATUS_OBJECT_NAME_COLLISION),
            0,
        ]
        names = iter(("b" * 32, "c" * 32))
        temporary = atomic._create_temporary_file(
            self.parent,
            name_factory=lambda _size: next(names),
        )

        self.assertEqual(len(self.api.file_create_calls), 2)
        self.assertEqual(temporary.name, f".sentinellite-{'c' * 32}.tmp")
        self.assertEqual(self.api.nt_close_calls, [])
        temporary.discard()

    def test_collision_handle_close_failure_is_retained_without_retry(self):
        before = unresolved_record_ids()
        self.api.create_statuses = [
            atomic._signed_ntstatus(atomic._STATUS_OBJECT_NAME_COLLISION)
        ]
        self.api.failed_create_handle = self.api.created_file_handle
        self.api.nt_close_status = -1

        with self.assertRaises(atomic.WindowsAtomicError):
            self.create()

        records = unresolved_records_since(before, self.api.created_file_handle)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].resource_type, "collision temp file")
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])

    def test_directory_creation_right_does_not_request_delete_child(self):
        directory = atomic._open_directory_relative(
            self.parent,
            "final-parent",
            extra_access=atomic._FILE_ADD_FILE,
        )
        desired_access = self.api.nt_create_calls[-1][1]

        self.assertTrue(desired_access & atomic._FILE_ADD_FILE)
        self.assertFalse(desired_access & atomic._FILE_DELETE_CHILD)
        directory.close()

    def test_collision_retries_stop_after_bound(self):
        self.api.create_statuses = [
            atomic._signed_ntstatus(atomic._STATUS_OBJECT_NAME_COLLISION)
        ] * atomic._TEMP_NAME_ATTEMPTS

        with self.assertRaises(atomic.WindowsAtomicError):
            self.create()

        self.assertEqual(len(self.api.file_create_calls), atomic._TEMP_NAME_ATTEMPTS)
        self.assertEqual(self.api.nt_close_calls, [])

    def test_native_creation_failure_has_no_cleanup_path_fallback(self):
        self.api.create_statuses = [-1073741790]

        with self.assertRaises(atomic.WindowsAtomicError):
            self.create()

        self.assertEqual(len(self.api.file_create_calls), 1)
        self.assertEqual(self.api.disposition_calls, [])
        self.assertEqual(self.api.nt_close_calls, [])

    def test_failed_temp_creation_ntclose_exception_remains_secondary(self):
        before = unresolved_record_ids()
        self.api.failed_create_handle = self.api.created_file_handle
        self.api.create_statuses = [-1073741819]
        self.api.nt_close_exception = RuntimeError("NtClose raised during temp failure")

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            self.create()

        self.assertEqual(raised.exception.ntstatus, -1073741819)
        self.assertTrue(
            any(
                "NtClose raised during temp failure" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        records = unresolved_records_since(before, self.api.created_file_handle)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].resource_type, "failed temp creation")

    def test_failed_temp_creation_ntclose_status_remains_secondary(self):
        before = unresolved_record_ids()
        self.api.failed_create_handle = self.api.created_file_handle
        self.api.create_statuses = [-1073741819]
        self.api.nt_close_status = -1

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            self.create()

        self.assertEqual(raised.exception.ntstatus, -1073741819)
        self.assertTrue(
            any(
                "Could not close the unexpected handle" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        records = unresolved_records_since(before, self.api.created_file_handle)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].resource_type, "failed temp creation")

    def test_non_bytes_payload_is_rejected_before_temp_creation(self):
        with self.assertRaises(TypeError):
            atomic._create_write_flush_temporary_file(
                self.parent,
                "not bytes",
                name_factory=lambda _size: "5" * 32,
            )
        self.assertEqual(self.api.file_create_calls, [])

    def test_acl_verification_happens_before_any_payload_write(self):
        self.verify_mock.side_effect = PermissionError("ACL mismatch")

        with self.assertRaises(PermissionError):
            atomic._create_write_flush_temporary_file(
                self.parent,
                b"sensitive payload",
                name_factory=lambda _size: "d" * 32,
            )

        self.assertEqual(self.api.write_calls, [])
        self.assertEqual(len(self.api.disposition_calls), 1)
        self.assertIn(self.api.created_file_handle, self.api.nt_close_calls)

    def test_partial_writes_are_completed_before_flush(self):
        self.api.write_results = [2, 3]
        temporary = atomic._create_write_flush_temporary_file(
            self.parent,
            b"abcdefgh",
            name_factory=lambda _size: "e" * 32,
        )

        self.assertEqual(bytes(self.api.temp_contents), b"abcdefgh")
        self.assertEqual(self.api.write_calls, [8, 6, 3])
        self.assertEqual(self.api.flush_calls, [self.api.created_file_handle])
        temporary.discard()

    def test_zero_progress_write_fails_and_cleans_up(self):
        self.api.write_results = [0]

        with self.assertRaisesRegex(OSError, "no progress"):
            atomic._create_write_flush_temporary_file(
                self.parent,
                b"payload",
                name_factory=lambda _size: "f" * 32,
            )

        self.assertEqual(self.api.flush_calls, [])
        self.assertEqual(len(self.api.disposition_calls), 1)
        self.assertIn(self.api.created_file_handle, self.api.nt_close_calls)

    def test_write_error_cleans_up_without_masking_original_error(self):
        self.api.write_results = [("error", 112)]

        with self.assertRaises(OSError) as raised:
            atomic._create_write_flush_temporary_file(
                self.parent,
                b"payload",
                name_factory=lambda _size: "1" * 32,
            )

        self.assertEqual(raised.exception.winerror, 112)
        self.assertEqual(len(self.api.disposition_calls), 1)
        self.assertIn(self.api.created_file_handle, self.api.nt_close_calls)

    def test_flush_failure_cleans_up(self):
        self.api.flush_result = 0

        with self.assertRaises(OSError) as raised:
            atomic._create_write_flush_temporary_file(
                self.parent,
                b"payload",
                name_factory=lambda _size: "2" * 32,
            )

        self.assertEqual(raised.exception.winerror, 29)
        self.assertEqual(len(self.api.disposition_calls), 1)
        self.assertIn(self.api.created_file_handle, self.api.nt_close_calls)

    def test_cleanup_failure_preserves_primary_error_and_reports_possible_orphan(self):
        self.api.write_results = [("error", 112)]
        self.api.disposition_result = 0

        with self.assertRaises(OSError) as raised:
            atomic._create_write_flush_temporary_file(
                self.parent,
                b"payload",
                name_factory=lambda _size: "3" * 32,
            )

        self.assertEqual(raised.exception.winerror, 112)
        self.assertTrue(
            any("orphaned temporary file may remain" in note for note in raised.exception.__notes__)
        )
        self.assertIn(self.api.created_file_handle, self.api.nt_close_calls)

    def test_close_failure_is_reported_as_possible_orphan(self):
        before = unresolved_record_ids()
        self.api.write_results = [("error", 112)]
        self.api.nt_close_status = -1

        with self.assertRaises(OSError) as raised:
            atomic._create_write_flush_temporary_file(
                self.parent,
                b"payload",
                name_factory=lambda _size: "4" * 32,
            )

        self.assertEqual(raised.exception.winerror, 112)
        self.assertTrue(any("orphaned" in note for note in raised.exception.__notes__))
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        records = unresolved_records_since(before, self.api.created_file_handle)
        self.assertEqual(len(records), 1)
        self.assertIsInstance(records[0].owner, atomic._OwnedTemporaryFile)

    def test_temp_handle_disposition_and_close_are_single_owner_operations(self):
        temporary = self.create()

        temporary.mark_for_deletion()
        temporary.close()
        temporary.close()

        self.assertEqual(
            self.api.disposition_calls,
            [(self.api.created_file_handle, atomic._FILE_DISPOSITION_INFO_CLASS, 1)],
        )
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])

    def test_failed_ntclose_retains_handle_and_repeated_close_does_not_retry(self):
        temporary = self.create()
        self.api.nt_close_status = -1

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            temporary.close()

        self.assertEqual(raised.exception.ntstatus, -1)
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])

        with self.assertRaises(atomic.WindowsAtomicError) as repeated:
            temporary.close()
        self.assertEqual(repeated.exception, raised.exception)
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])

        with self.assertRaises(atomic.WindowsAtomicError):
            temporary._value
        repeated_discard_errors = temporary.discard()
        self.assertEqual(len(repeated_discard_errors), 1)
        self.assertEqual(repeated_discard_errors[0], raised.exception)
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])

    def test_successful_temp_close_clears_handle_and_repeated_close_is_noop(self):
        temporary = self.create()

        temporary.close()
        temporary.close()

        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        with self.assertRaisesRegex(atomic.WindowsAtomicError, "already closed"):
            temporary._value
        self.assertEqual(temporary.discard(), ())

    def test_temp_discard_keyboard_interrupt_is_not_swallowed(self):
        temporary = self.create()
        self.api.nt_close_exception = KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            temporary.discard()

        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        with self.assertRaisesRegex(atomic.WindowsAtomicError, "reuse is prohibited"):
            temporary._value

    def test_temp_discard_system_exit_is_not_swallowed(self):
        temporary = self.create()
        self.api.nt_close_exception = SystemExit(9)

        with self.assertRaises(SystemExit) as raised:
            temporary.discard()

        self.assertEqual(raised.exception.code, 9)
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        with self.assertRaisesRegex(atomic.WindowsAtomicError, "reuse is prohibited"):
            temporary._value

    def test_disposition_then_failed_close_preserves_error_and_marks_orphan_risk(self):
        temporary = self.create()
        temporary.mark_for_deletion()
        self.api.nt_close_status = -1

        cleanup_errors = temporary.discard()

        self.assertEqual(len(cleanup_errors), 1)
        self.assertLess(cleanup_errors[0].ntstatus, 0)
        self.assertEqual(
            self.api.disposition_calls,
            [(self.api.created_file_handle, atomic._FILE_DISPOSITION_INFO_CLASS, 1)],
        )
        self.assertEqual(self.api.nt_close_calls, [self.api.created_file_handle])
        self.assertEqual(temporary.discard(), (cleanup_errors[0],))

    def test_creation_errors_do_not_use_path_based_fallback(self):
        source = Path(atomic.__file__).read_text(encoding="utf-8")
        for forbidden in ("os.replace", "ReplaceFileW", "os.open", "os.remove", ".unlink("):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)


class TestWindowsTemporarySecurityVerification(unittest.TestCase):
    def test_verification_error_preserved_when_localfree_raises(self):
        before = unresolved_record_ids()
        api = FakeSecurityApi(owner="other")
        api.local_free_exception = RuntimeError("LocalFree raised")
        security = make_test_security_bundle(api)

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            atomic._verify_temp_security(123, security, api)

        self.assertIn("owner", str(raised.exception))
        self.assertTrue(
            any(
                "LocalFree(security descriptor) raised during cleanup" in note
                for note in raised.exception.__notes__
            )
        )
        records = [
            record
            for record in atomic._unresolved_native_resource_snapshot()
            if id(record) not in before
            and record.resource_type == "security descriptor allocation"
        ]
        self.assertEqual(len(records), 1)

    def test_verification_localfree_keyboard_interrupt_is_not_swallowed(self):
        before = unresolved_record_ids()
        api = FakeSecurityApi(owner="other")
        api.local_free_exception = KeyboardInterrupt()
        security = make_test_security_bundle(api)

        with self.assertRaises(KeyboardInterrupt):
            atomic._verify_temp_security(123, security, api)
        records = [
            record
            for record in atomic._unresolved_native_resource_snapshot()
            if id(record) not in before
            and record.resource_type == "security descriptor allocation"
        ]
        self.assertEqual(len(records), 1)

    def test_accepts_exact_protected_owner_and_dacl(self):
        api = FakeSecurityApi()
        security = make_test_security_bundle(api)

        atomic._verify_temp_security(123, security, api)

    def test_rejects_wrong_owner_before_write(self):
        api = FakeSecurityApi(owner="other")
        security = make_test_security_bundle(api)

        with self.assertRaisesRegex(atomic.WindowsAtomicError, "owner"):
            atomic._verify_temp_security(123, security, api)

    def test_rejects_unprotected_dacl(self):
        api = FakeSecurityApi(protected=False)
        security = make_test_security_bundle(api)

        with self.assertRaisesRegex(atomic.WindowsAtomicError, "not protected"):
            atomic._verify_temp_security(123, security, api)

    def test_rejects_defaulted_owner_or_dacl(self):
        for options, message in (
            ({"owner_defaulted": True}, "owner"),
            ({"dacl_defaulted": True}, "DACL"),
        ):
            with self.subTest(message=message):
                api = FakeSecurityApi(**options)
                security = make_test_security_bundle(api)
                with self.assertRaises(atomic.WindowsAtomicError):
                    atomic._verify_temp_security(123, security, api)

    def test_rejects_unexpected_dacl_trustee_or_rights(self):
        cases = (
            ([("user", atomic._FILE_ALL_ACCESS, 0), ("system", atomic._FILE_ALL_ACCESS, 0), ("other", atomic._FILE_ALL_ACCESS, 0)], "trustee"),
            ([("user", atomic._FILE_ALL_ACCESS, 0), ("system", atomic._FILE_ALL_ACCESS, 0), ("admin", 1, 0)], "rights"),
            ([("user", atomic._FILE_ALL_ACCESS, 0), ("system", atomic._FILE_ALL_ACCESS, 0), ("admin", atomic._FILE_ALL_ACCESS, 1)], "ACE"),
        )
        for entries, message in cases:
            with self.subTest(message=message):
                api = FakeSecurityApi(dacl=entries)
                security = make_test_security_bundle(api)
                with self.assertRaises(atomic.WindowsAtomicError):
                    atomic._verify_temp_security(123, security, api)

    def test_rejects_missing_dacl_ace(self):
        api = FakeSecurityApi(dacl=[("user", atomic._FILE_ALL_ACCESS, 0)])
        security = make_test_security_bundle(api)

        with self.assertRaisesRegex(atomic.WindowsAtomicError, "unexpected ACEs"):
            atomic._verify_temp_security(123, security, api)


@unittest.skipUnless(os.name == "nt", "Windows native handle APIs are required")
class TestWindowsTemporaryFileIntegration(unittest.TestCase):
    def test_restrictive_temp_creation_write_flush_and_handle_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            (directory / "held-parent").mkdir()
            _parsed, parent = atomic._open_destination_parent(
                directory / "held-parent" / "baseline.json"
            )
            temporary = None
            try:
                temporary = atomic._create_write_flush_temporary_file(
                    parent,
                    b"stage-two payload",
                )
                self.assertIn(
                    temporary.name,
                    {path.name for path in (directory / "held-parent").iterdir()},
                )
                temporary_name = temporary.name
                temporary.discard()
                temporary = None
                self.assertFalse((directory / "held-parent" / temporary_name).exists())
            finally:
                if temporary is not None:
                    temporary.discard()
                parent.close()

    def test_retained_parent_handle_survives_path_substitution(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            base = Path(temporary_directory)
            original = base / "parent"
            moved = base / "parent-retained"
            original.mkdir()
            _parsed, parent = atomic._open_destination_parent(
                original / "baseline.json"
            )
            temporary = None
            try:
                original.rename(moved)
                original.mkdir()
                temporary = atomic._create_write_flush_temporary_file(
                    parent,
                    b"confined to retained directory",
                )
                self.assertIn(temporary.name, {path.name for path in moved.iterdir()})
                self.assertNotIn(
                    temporary.name,
                    {path.name for path in original.iterdir()},
                )
                temporary_name = temporary.name
                temporary.discard()
                temporary = None
                self.assertFalse((moved / temporary_name).exists())
            finally:
                if temporary is not None:
                    temporary.discard()
                parent.close()


    def test_publish_temporary_file_atomically_on_ntfs(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            destination_directory = directory / "held-parent"
            destination_directory.mkdir()
            destination = destination_directory / "baseline.json"

            _parsed, parent = atomic._open_destination_parent(destination)
            temporary = None

            try:
                expected_payload = b"stage-three atomic publication"

                temporary = atomic._create_write_flush_temporary_file(
                    parent,
                    expected_payload,
                )

                temporary_name = temporary.name
                temporary_path = destination_directory / temporary_name

                self.assertTrue(temporary_path.exists())
                self.assertFalse(destination.exists())

                atomic._publish_temporary_file(
                    temporary,
                    parent,
                    destination.name,
                )

                self.assertIs(
                    temporary._state,
                    atomic._HandleState.PUBLISHED,
                )

                temporary.close()
                temporary = None

                self.assertTrue(destination.is_file())
                self.assertEqual(destination.read_bytes(), expected_payload)
                self.assertFalse(temporary_path.exists())

            finally:
                if temporary is not None:
                    temporary.discard()
                parent.close()




class TestWindowsPathValidation(unittest.TestCase):
    cwd = r"C:\Users\Alice\project"

    def parse(self, path):
        return atomic._parse_destination(path, cwd=self.cwd)

    def test_absolute_path_normalizes_dot_components(self):
        parsed = self.parse(r"c:\Sentinel\.\data\..\baseline.json")

        self.assertEqual(parsed.drive_root, "C:\\")
        self.assertEqual(parsed.components, ("Sentinel", "baseline.json"))
        self.assertEqual(parsed.parent_components, ("Sentinel",))
        self.assertEqual(parsed.basename, "baseline.json")

    def test_relative_path_is_anchored_and_normalized(self):
        parsed = self.parse(r"..\Sentinel\.\baseline.json")

        self.assertEqual(
            parsed.normalized_path,
            r"C:\Users\Alice\Sentinel\baseline.json",
        )

    def test_valid_non_ascii_component_is_preserved(self):
        name = "cafe\u0301.json"
        parsed = self.parse("C:\\data\\" + name)

        self.assertEqual(parsed.basename, name)

    def test_rejects_paths_outside_supported_namespace(self):
        paths = (
            r"C:relative.json",
            r"\rooted.json",
            r"\\server\share\baseline.json",
            r"\\?\C:\baseline.json",
            r"\\.\C:\baseline.json",
            r"\??\C:\baseline.json",
            r"\Device\HarddiskVolume1\baseline.json",
            r"C:\..\baseline.json",
            r"..\..\..\..\..\baseline.json",
            "C:\\",
            r"C:\data\.",
            r"C:\data\..",
            r"C:\data\\baseline.json",
        )
        for path in paths:
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    self.parse(path)

    def test_rejects_ads_and_forbidden_characters(self):
        invalid_names = ["base:stream.json"]
        invalid_names.extend(f"base{character}name.json" for character in '<>"|?*')
        for name in invalid_names:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.parse("C:\\data\\" + name)

    def test_rejects_reserved_device_names_even_with_extensions(self):
        names = (
            "CON",
            "con.txt",
            "PrN.archive.json",
            "aux.log",
            "NUL.json",
            "COM1.txt",
            "com9",
            "LPT1.data",
            "lpt9.txt",
            "COM¹.log",
            "LPT³.txt",
            "CONIN$.txt",
            "CONOUT$.log",
        )
        for name in names:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.parse("C:\\data\\" + name)

    def test_rejects_trailing_dots_spaces_and_control_characters(self):
        invalid_names = ("file.", "file ", "dir.\\file.json", "dir \\file.json")
        invalid_names += tuple(f"bad{chr(code)}name.json" for code in (1, 9, 31))
        for name in invalid_names:
            with self.subTest(name=repr(name)):
                with self.assertRaises(ValueError):
                    self.parse("C:\\data\\" + name)

    def test_rejects_nul_and_non_text_paths(self):
        for path in ("C:\\data\\bad\x00name.json", b"C:\\data\\bytes.json"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    self.parse(path)

    def test_rejects_components_over_ntfs_limit(self):
        with self.assertRaises(ValueError):
            self.parse("C:\\data\\" + ("x" * 256) + ".json")


class TestWindowsAbi(unittest.TestCase):
    def test_ctypes_layout_matches_windows_pointer_abi(self):
        atomic._assert_abi_layout()
        pointer_size = ctypes.sizeof(ctypes.c_void_p)

        if pointer_size == 8:
            self.assertEqual(ctypes.sizeof(atomic._UNICODE_STRING), 16)
            self.assertEqual(ctypes.alignment(atomic._UNICODE_STRING), 8)
            self.assertEqual(ctypes.sizeof(atomic._OBJECT_ATTRIBUTES), 48)
            self.assertEqual(ctypes.alignment(atomic._OBJECT_ATTRIBUTES), 8)
            self.assertEqual(atomic._OBJECT_ATTRIBUTES.root_directory.offset, 8)
            self.assertEqual(atomic._OBJECT_ATTRIBUTES.object_name.offset, 16)
            self.assertEqual(atomic._OBJECT_ATTRIBUTES.attributes.offset, 24)
            self.assertEqual(
                atomic._OBJECT_ATTRIBUTES.security_descriptor.offset, 32
            )
            self.assertEqual(
                atomic._OBJECT_ATTRIBUTES.security_quality_of_service.offset, 40
            )
            self.assertEqual(ctypes.sizeof(atomic._IO_STATUS_BLOCK), 16)
            self.assertEqual(atomic._IO_STATUS_BLOCK.information.offset, 8)
            self.assertEqual(ctypes.sizeof(atomic._FILE_RENAME_INFO), 24)
            self.assertEqual(atomic._FILE_RENAME_INFO.root_directory.offset, 8)
            self.assertEqual(atomic._FILE_RENAME_INFO.file_name_length.offset, 16)
            self.assertEqual(atomic._FILE_RENAME_INFO.file_name.offset, 20)
        else:
            self.assertEqual(ctypes.sizeof(atomic._UNICODE_STRING), 8)
            self.assertEqual(ctypes.sizeof(atomic._OBJECT_ATTRIBUTES), 24)
            self.assertEqual(atomic._OBJECT_ATTRIBUTES.root_directory.offset, 4)
            self.assertEqual(atomic._OBJECT_ATTRIBUTES.object_name.offset, 8)
            self.assertEqual(atomic._OBJECT_ATTRIBUTES.attributes.offset, 12)
            self.assertEqual(ctypes.sizeof(atomic._IO_STATUS_BLOCK), 8)
            self.assertEqual(atomic._IO_STATUS_BLOCK.information.offset, 4)
            self.assertEqual(ctypes.sizeof(atomic._FILE_RENAME_INFO), 16)
            self.assertEqual(atomic._FILE_RENAME_INFO.root_directory.offset, 4)
            self.assertEqual(atomic._FILE_RENAME_INFO.file_name_length.offset, 8)
            self.assertEqual(atomic._FILE_RENAME_INFO.file_name.offset, 12)

        self.assertEqual(ctypes.sizeof(atomic._FILE_ATTRIBUTE_TAG_INFO), 8)
        self.assertEqual(ctypes.alignment(atomic._FILE_ATTRIBUTE_TAG_INFO), 4)
        self.assertEqual(ctypes.sizeof(atomic._FILE_DISPOSITION_INFO), 1)

    def test_ntstatus_conversion_is_separate_from_win32_last_error(self):
        error = atomic._ntstatus_error(
            "NtCreateFile",
            0xC0000005,
            lambda status: 5 if status == -1073741819 else 87,
        )

        self.assertEqual(error.ntstatus, -1073741819)
        self.assertEqual(error.winerror, 5)
        self.assertIn("NTSTATUS 0xC0000005", str(error))
        self.assertIn("Win32 error 5", str(error))

    def test_unicode_string_uses_utf16_code_units(self):
        value = "report-\U0001F4C4"
        unicode_string, backing_buffer = atomic._make_unicode_string(value)

        self.assertEqual(unicode_string.length, len(value.encode("utf-16-le")))
        self.assertEqual(
            ctypes.string_at(unicode_string.buffer, unicode_string.length),
            value.encode("utf-16-le"),
        )
        self.assertEqual(backing_buffer[unicode_string.length // 2], 0)

    def test_file_rename_info_uses_utf16_and_no_replace_semantics(self):
        basename = "baseline-\U0001F4C4.json"
        parent_handle = 0x1234

        buffer, size = atomic._build_file_rename_info(
            parent_handle,
            basename,
        )
        information = ctypes.cast(
            buffer,
            ctypes.POINTER(atomic._FILE_RENAME_INFO),
        ).contents
        expected_name = basename.encode("utf-16-le")

        self.assertEqual(
            size,
            atomic._FILE_RENAME_INFO.file_name.offset + len(expected_name),
        )

        self.assertEqual(information.replace_if_exists, 0)
        self.assertEqual(information.root_directory, parent_handle)
        self.assertEqual(information.file_name_length, len(expected_name))
        self.assertEqual(
            ctypes.string_at(
                ctypes.addressof(buffer)
                + atomic._FILE_RENAME_INFO.file_name.offset,
                information.file_name_length,
            ),
            expected_name,
        )

    def test_file_rename_info_rejects_invalid_basename(self):
        with self.assertRaises(ValueError):
            atomic._build_file_rename_info(0x1234, "")

        with self.assertRaises(UnicodeEncodeError):
            atomic._build_file_rename_info(0x1234, chr(0xD800))


class TestWindowsHandleCapabilities(unittest.TestCase):
    def test_concurrent_directory_closes_call_native_close_once(self):
        api = FakeNativeApi()
        directory = atomic._OwnedDirectoryHandle(
            api.created_handle,
            api,
            native_close=False,
        )

        errors = run_concurrent_close(directory, api, "close_handle")
        directory.close()

        self.assertEqual(errors, [])
        self.assertEqual(api.close_calls, [api.created_handle])
        self.assertIs(directory._state, atomic._HandleState.CLOSED)

    def test_concurrent_failed_directory_close_is_retained_without_retry(self):
        before = unresolved_record_ids()
        api = FakeNativeApi()
        api.close_result = 0
        directory = atomic._OwnedDirectoryHandle(
            api.created_handle,
            api,
            native_close=False,
        )

        errors = run_concurrent_close(directory, api, "close_handle")
        with self.assertRaises(OSError):
            directory.close()

        self.assertEqual(len(errors), 2)
        self.assertEqual(api.close_calls, [api.created_handle])
        self.assertIs(directory._state, atomic._HandleState.UNRESOLVED)
        records = unresolved_records_since(before, api.created_handle)
        self.assertEqual(len(records), 1)
        self.assertIs(records[0].owner, directory)

    def test_relative_open_borrow_blocks_concurrent_directory_close(self):
        api = FakeNativeApi()
        directory = atomic._OwnedDirectoryHandle(
            api.created_handle,
            api,
            native_close=False,
            volume=atomic._VolumeIdentity(1234, "ntfs", 255),
        )
        opened_children = []

        operation_errors, close_errors = run_operation_versus_close(
            directory,
            api,
            lambda: opened_children.append(
                atomic._open_directory_relative(directory, "child")
            ),
            blocking_api_method="nt_create_file",
        )

        self.assertEqual(operation_errors, [])
        self.assertEqual(close_errors, [])
        self.assertEqual(api.close_calls, [api.created_handle])
        self.assertEqual(len(opened_children), 1)
        opened_children[0].close()

    def test_reentrant_directory_close_is_rejected_during_borrow(self):
        api = FakeNativeApi()
        directory = atomic._OwnedDirectoryHandle(
            api.created_handle,
            api,
            native_close=False,
        )

        with directory._borrow():
            with self.assertRaisesRegex(
                atomic.WindowsAtomicError,
                "active operation",
            ):
                directory.close()
            self.assertIs(directory._state, atomic._HandleState.OPEN)
            self.assertEqual(api.close_calls, [])

        directory.close()
        self.assertEqual(api.close_calls, [api.created_handle])

    def test_thread_token_cleanup_ordinary_exception_preserves_primary(self):
        before = unresolved_record_ids()
        api = FakeTokenCleanupApi()
        api.close_exception = RuntimeError("thread token close raised")

        with self.assertRaises(atomic.UnsupportedPlatformError) as raised:
            atomic._get_process_user_sid(api)

        self.assertTrue(
            any(
                "Thread-token cleanup failed" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(api.close_calls, [api.thread_token_handle])
        records = unresolved_records_since(before, api.thread_token_handle)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].resource_type, "thread token")

    def test_thread_token_cleanup_keyboard_interrupt_is_not_swallowed(self):
        before = unresolved_record_ids()
        api = FakeTokenCleanupApi()
        api.close_exception = KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            atomic._get_process_user_sid(api)

        self.assertEqual(api.close_calls, [api.thread_token_handle])
        self.assertEqual(
            len(unresolved_records_since(before, api.thread_token_handle)),
            1,
        )

    def test_process_token_cleanup_ordinary_exception_preserves_primary(self):
        before = unresolved_record_ids()
        api = FakeTokenCleanupApi()
        api.thread_token_present = False
        api.close_exception = RuntimeError("process token close raised")

        with self.assertRaises(OSError) as raised:
            atomic._get_process_user_sid(api)

        self.assertTrue(
            any(
                "process token close raised" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(api.close_calls, [api.process_token_handle])
        self.assertEqual(
            len(unresolved_records_since(before, api.process_token_handle)),
            1,
        )

    def test_process_token_cleanup_keyboard_interrupt_is_not_swallowed(self):
        before = unresolved_record_ids()
        api = FakeTokenCleanupApi()
        api.thread_token_present = False
        api.close_exception = KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            atomic._get_process_user_sid(api)

        self.assertEqual(api.close_calls, [api.process_token_handle])
        self.assertEqual(
            len(unresolved_records_since(before, api.process_token_handle)),
            1,
        )

    def test_component_open_failure_preserved_when_parent_cleanup_fails(self):
        api = FakeNativeApi()
        api.close_result = 0
        parent = atomic._OwnedDirectoryHandle(
            api.created_handle,
            api,
            native_close=False,
            volume=atomic._VolumeIdentity(1234, "ntfs", 255),
        )
        component_error = ValueError("component open failed")

        with patch(
            "src.windows_atomic._open_volume_root",
            return_value=parent,
        ), patch(
            "src.windows_atomic._open_directory_relative",
            side_effect=component_error,
        ):
            with self.assertRaises(ValueError) as raised:
                atomic._open_destination_parent(
                    r"C:\monitored\baseline.json"
                )

        self.assertIs(raised.exception, component_error)
        self.assertTrue(
            any(
                "Directory-handle cleanup also failed" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(api.close_calls, [api.created_handle])

    def test_successful_parent_component_cleanup_is_normal(self):
        api = FakeNativeApi()
        root = atomic._OwnedDirectoryHandle(
            api.created_handle,
            api,
            native_close=False,
            volume=atomic._VolumeIdentity(1234, "ntfs", 255),
        )
        child = atomic._OwnedDirectoryHandle(
            api.created_directory_handle,
            api,
            native_close=True,
            volume=atomic._VolumeIdentity(1234, "ntfs", 255),
        )

        with patch(
            "src.windows_atomic._open_volume_root",
            return_value=root,
        ), patch(
            "src.windows_atomic._open_directory_relative",
            return_value=child,
        ):
            parsed, returned_parent = atomic._open_destination_parent(
                r"C:\monitored\baseline.json"
            )

        self.assertEqual(parsed.basename, "baseline.json")
        self.assertIs(returned_parent, child)
        self.assertEqual(api.close_calls, [api.created_handle])

        returned_parent.close()

    def test_parent_child_process_control_cleanup_is_not_swallowed(self):
        api = FakeNativeApi()
        api.close_result = 0
        root = atomic._OwnedDirectoryHandle(
            api.created_handle,
            api,
            native_close=False,
            volume=atomic._VolumeIdentity(1234, "ntfs", 255),
        )
        child = atomic._OwnedDirectoryHandle(
            api.created_directory_handle,
            api,
            native_close=True,
            volume=atomic._VolumeIdentity(1234, "ntfs", 255),
        )
        api.nt_close_exception = KeyboardInterrupt()

        with patch(
            "src.windows_atomic._open_volume_root",
            return_value=root,
        ), patch(
            "src.windows_atomic._open_directory_relative",
            return_value=child,
        ):
            with self.assertRaises(KeyboardInterrupt):
                atomic._open_destination_parent(
                    r"C:\monitored\baseline.json"
                )

        self.assertEqual(api.close_calls, [api.created_handle])
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])

    def test_parent_child_ordinary_cleanup_failure_is_secondary(self):
        before = unresolved_record_ids()
        api = FakeNativeApi()
        api.close_result = 0
        root = atomic._OwnedDirectoryHandle(
            api.created_handle,
            api,
            native_close=False,
            volume=atomic._VolumeIdentity(1234, "ntfs", 255),
        )
        child = atomic._OwnedDirectoryHandle(
            api.created_directory_handle,
            api,
            native_close=True,
            volume=atomic._VolumeIdentity(1234, "ntfs", 255),
        )
        api.nt_close_status = -1

        with patch(
            "src.windows_atomic._open_volume_root",
            return_value=root,
        ), patch(
            "src.windows_atomic._open_directory_relative",
            return_value=child,
        ):
            with self.assertRaises(OSError) as raised:
                atomic._open_destination_parent(
                    r"C:\monitored\baseline.json"
                )

        self.assertTrue(
            any(
                "Child directory-handle cleanup also failed" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(api.close_calls, [api.created_handle])
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])
        parent_records = unresolved_records_since(before, api.created_handle)
        child_records = unresolved_records_since(before, api.created_directory_handle)
        self.assertEqual(len(parent_records), 1)
        self.assertEqual(len(child_records), 1)
        self.assertIs(parent_records[0].owner, root)
        self.assertIs(child_records[0].owner, child)

        with self.assertRaises(OSError):
            root.close()
        with self.assertRaises(atomic.WindowsAtomicError):
            child.close()
        self.assertEqual(api.close_calls, [api.created_handle])
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])

    def test_root_validation_error_preserved_when_closehandle_cleanup_fails(self):
        before = unresolved_record_ids()
        api = FakeNativeApi()
        api.close_result = 0
        api.attributes[api.created_handle] = 0

        with self.assertRaises(ValueError) as raised:
            atomic._open_volume_root("C:\\", api=api)

        self.assertIn("not a directory", str(raised.exception))
        self.assertTrue(
            any(
                "Directory-handle cleanup also failed" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(api.close_calls, [api.created_handle])
        records = unresolved_records_since(before, api.created_handle)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].resource_type, "directory")
        self.assertIsInstance(records[0].owner, atomic._OwnedDirectoryHandle)

    def test_component_validation_error_preserved_when_ntclose_cleanup_fails(self):
        api = FakeNativeApi()
        root = atomic._open_volume_root("C:\\", api=api)
        api.attributes[api.created_directory_handle] = (
            atomic._FILE_ATTRIBUTE_DIRECTORY
            | atomic._FILE_ATTRIBUTE_REPARSE_POINT
        )
        api.nt_close_status = -1

        with self.assertRaises(ValueError) as raised:
            atomic._open_directory_relative(root, "component")

        self.assertIn("Reparse-point", str(raised.exception))
        self.assertTrue(
            any(
                "Directory-handle cleanup also failed" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])

        api.nt_close_status = 0
        root.close()

    def test_ntcreate_error_preserved_when_directory_ntclose_cleanup_fails(self):
        api = FakeNativeApi()
        api.nt_create_status = 0xC0000005
        api.nt_close_status = -1
        root = atomic._open_volume_root("C:\\", api=api)

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            atomic._open_directory_relative(root, "component")

        self.assertEqual(raised.exception.ntstatus, -1073741819)
        self.assertTrue(
            any(
                "Directory-handle cleanup also failed" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])

        api.nt_close_status = 0
        root.close()

    def test_ntcreate_error_preserved_when_directory_ntclose_raises(self):
        api = FakeNativeApi()
        api.nt_create_status = 0xC0000005
        api.nt_close_exception = RuntimeError("NtClose raised unexpectedly")
        root = atomic._open_volume_root("C:\\", api=api)

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            atomic._open_directory_relative(root, "component")

        self.assertEqual(raised.exception.ntstatus, -1073741819)
        self.assertTrue(
            any(
                "NtClose raised unexpectedly" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])

        api.nt_close_exception = None
        api.nt_close_status = 0
        root.close()

    def test_failed_ntcreate_keyboard_interrupt_is_not_swallowed(self):
        api = FakeNativeApi()
        api.nt_create_status = 0xC0000005
        api.nt_close_exception = KeyboardInterrupt()
        root = atomic._open_volume_root("C:\\", api=api)

        with self.assertRaises(KeyboardInterrupt):
            atomic._open_directory_relative(root, "component")

        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])
        api.nt_close_exception = None
        api.nt_close_status = 0
        root.close()

    def test_failed_ntcreate_system_exit_is_not_swallowed(self):
        api = FakeNativeApi()
        api.nt_create_status = 0xC0000005
        api.nt_close_exception = SystemExit(7)
        root = atomic._open_volume_root("C:\\", api=api)

        with self.assertRaises(SystemExit) as raised:
            atomic._open_directory_relative(root, "component")

        self.assertEqual(raised.exception.code, 7)
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])
        api.nt_close_exception = None
        api.nt_close_status = 0
        root.close()

    def test_native_directory_close_success_and_repeat_are_single_owner_operations(self):
        api = FakeNativeApi()
        root = atomic._open_volume_root("C:\\", api=api)
        api.attributes[api.created_directory_handle] = (
            atomic._FILE_ATTRIBUTE_DIRECTORY
        )
        child = atomic._open_directory_relative(root, "safe")

        child.close()
        child.close()

        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])
        with self.assertRaisesRegex(atomic.WindowsAtomicError, "already closed"):
            child._value
        root.close()

    def test_failed_ntclose_directory_retains_handle_and_repeated_close_does_not_retry(self):
        api = FakeNativeApi()
        root = atomic._open_volume_root("C:\\", api=api)
        api.attributes[api.created_directory_handle] = (
            atomic._FILE_ATTRIBUTE_DIRECTORY
        )
        child = atomic._open_directory_relative(root, "safe")
        api.nt_close_status = -1

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            child.close()
        with self.assertRaises(atomic.WindowsAtomicError) as repeated:
            child.close()

        self.assertEqual(repeated.exception, raised.exception)
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])
        with self.assertRaisesRegex(atomic.WindowsAtomicError, "reuse is prohibited"):
            child._value

        api.nt_close_status = 0
        root.close()

    def test_failed_closehandle_directory_retains_handle_and_repeated_close_does_not_retry(self):
        api = FakeNativeApi()
        api.close_result = 0
        root = atomic._open_volume_root("C:\\", api=api)

        with self.assertRaises(OSError) as raised:
            root.close()
        with self.assertRaises(OSError) as repeated:
            root.close()

        self.assertEqual(repeated.exception, raised.exception)
        self.assertEqual(api.close_calls, [api.created_handle])
        with self.assertRaisesRegex(atomic.WindowsAtomicError, "reuse is prohibited"):
            root._value
    def test_root_check_accepts_fixed_ntfs_and_uses_handle_based_queries(self):
        api = FakeNativeApi()

        root = atomic._open_volume_root("C:\\", api=api)

        self.assertEqual(root.volume.file_system, "ntfs")
        self.assertEqual(root.volume.serial_number, api.serial_number)
        self.assertEqual(len(api.create_file_calls), 1)
        create_args = api.create_file_calls[0]
        self.assertEqual(create_args[0], "C:\\")
        self.assertEqual(create_args[2], 7)
        self.assertEqual(create_args[4], atomic._OPEN_EXISTING)
        self.assertEqual(
            create_args[5],
            atomic._FILE_FLAG_BACKUP_SEMANTICS
            | atomic._FILE_FLAG_OPEN_REPARSE_POINT,
        )
        root.close()
        root.close()
        self.assertEqual(api.close_calls, [api.created_handle])

    def test_root_check_rejects_remote_or_non_ntfs_and_closes_handle(self):
        remote_api = FakeNativeApi()
        remote_api.drive_type = 4
        with self.assertRaises(atomic.UnsupportedPlatformError):
            atomic._open_volume_root("Z:\\", api=remote_api)
        self.assertEqual(remote_api.create_file_calls, [])

        unsupported_api = FakeNativeApi()
        unsupported_api.file_system = "ReFS"
        with self.assertRaises(atomic.UnsupportedPlatformError):
            atomic._open_volume_root("C:\\", api=unsupported_api)
        self.assertEqual(unsupported_api.close_calls, [unsupported_api.created_handle])

    def test_root_check_rejects_handle_resolving_to_unc_or_subdirectory(self):
        for final_path in (
            "\\\\?\\UNC\\server\\share\\",
            "\\\\?\\C:\\substituted\\directory\\",
        ):
            with self.subTest(final_path=final_path):
                api = FakeNativeApi()
                api.final_path = final_path
                with self.assertRaises(atomic.UnsupportedPlatformError):
                    atomic._open_volume_root("C:\\", api=api)
                self.assertEqual(api.close_calls, [api.created_handle])

    def test_root_check_rejects_reparse_or_non_directory_and_closes_handle(self):
        for attributes in (
            atomic._FILE_ATTRIBUTE_DIRECTORY | atomic._FILE_ATTRIBUTE_REPARSE_POINT,
            0,
        ):
            with self.subTest(attributes=attributes):
                api = FakeNativeApi()
                api.attributes[api.created_handle] = attributes
                with self.assertRaises(ValueError):
                    atomic._open_volume_root("C:\\", api=api)
                self.assertEqual(api.close_calls, [api.created_handle])

    def test_component_open_is_relative_and_rejects_reparse_points(self):
        api = FakeNativeApi()
        root = atomic._open_volume_root("C:\\", api=api)
        api.attributes[api.created_directory_handle] = (
            atomic._FILE_ATTRIBUTE_DIRECTORY
        )

        child = atomic._open_directory_relative(root, "safe")
        arguments = api.nt_create_calls[0]
        object_attributes = ctypes.cast(
            arguments[2], ctypes.POINTER(atomic._OBJECT_ATTRIBUTES)
        ).contents
        name = object_attributes.object_name.contents

        self.assertEqual(object_attributes.root_directory, api.created_handle)
        self.assertEqual(
            ctypes.string_at(name.buffer, name.length).decode("utf-16-le"),
            "safe",
        )
        self.assertEqual(arguments[6], 7)
        self.assertEqual(arguments[7], atomic._FILE_OPEN)
        self.assertEqual(
            arguments[8],
            atomic._FILE_DIRECTORY_FILE
            | atomic._FILE_OPEN_REPARSE_POINT
            | atomic._FILE_SYNCHRONOUS_IO_NONALERT,
        )
        child.close()
        root.close()
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])
        self.assertEqual(api.close_calls, [api.created_handle])

    def test_component_reparse_point_and_non_directory_are_closed(self):
        for attributes in (
            atomic._FILE_ATTRIBUTE_DIRECTORY | atomic._FILE_ATTRIBUTE_REPARSE_POINT,
            0,
        ):
            with self.subTest(attributes=attributes):
                api = FakeNativeApi()
                root = atomic._open_volume_root("C:\\", api=api)
                api.attributes[api.created_directory_handle] = attributes
                with self.assertRaises(ValueError):
                    atomic._open_directory_relative(root, "component")
                self.assertEqual(
                    api.nt_close_calls,
                    [api.created_directory_handle],
                )
                root.close()

    def test_ntstatus_failure_closes_any_returned_native_handle(self):
        api = FakeNativeApi()
        api.nt_create_status = 0xC0000005
        api.nt_close_status = -1
        before = unresolved_record_ids()
        root = atomic._open_volume_root("C:\\", api=api)

        with self.assertRaises(atomic.WindowsAtomicError) as raised:
            atomic._open_directory_relative(root, "component")

        self.assertEqual(raised.exception.ntstatus, -1073741819)
        self.assertEqual(api.nt_close_calls, [api.created_directory_handle])
        records = unresolved_records_since(before, api.created_directory_handle)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].resource_type, "failed directory creation")
        root.close()


@unittest.skipUnless(os.name == "nt", "Windows native handle APIs are required")
class TestWindowsNativeIntegration(unittest.TestCase):
    def test_local_ntfs_root_and_relative_directory_walk(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            nested = Path(temporary_directory) / "atomic-stage-one"
            nested.mkdir()
            parsed, parent = atomic._open_destination_parent(
                nested / "baseline.json"
            )
            try:
                self.assertEqual(parsed.basename, "baseline.json")
                self.assertEqual(parent.volume.file_system, "ntfs")
            finally:
                parent.close()


if __name__ == "__main__":
    unittest.main()
