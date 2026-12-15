"""Strict version-1 JSON baseline serialization and HMAC authentication.

Unicode policy: path strings are preserved exactly as Unicode code points; no
normalization (such as NFC) is performed. Canonical authenticated bytes use
UTF-8 with ``ensure_ascii=False`` and sorted JSON keys, so canonically equivalent
but differently encoded Unicode paths remain distinct identifiers.

Portable path policy: each POSIX path component must also be valid on Windows.
Windows-forbidden characters, ASCII controls, reserved device names, and
trailing dots or spaces are rejected. Distinct paths that collide after NFC
normalization and case-folding are rejected without changing stored spelling.

This module is deliberately filesystem- and key-store-independent. Callers must
supply an existing 32-byte key; this module never creates or loads key material.
"""

import hashlib
import hmac
import json
import re
import unicodedata
from collections.abc import Mapping
from pathlib import PurePosixPath, PureWindowsPath
from typing import Dict


FORMAT_NAME = "sentinellite-baseline"
FORMAT_VERSION = 1
HASH_ALGORITHM = "sha256"
AUTH_ALGORITHM = "hmac-sha256"
KEY_LENGTH = 32
_DOMAIN_PREFIX = b"SentinelLite baseline v1\0"
_DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_WINDOWS_FORBIDDEN_CHARACTERS = frozenset('<>:"|?*')
_WINDOWS_RESERVED_NAMES = {
    "con", "prn", "aux", "nul", "conin$", "conout$",
    *(f"com{number}" for number in range(1, 10)),
    *(f"lpt{number}" for number in range(1, 10)),
    *(f"{prefix}{number}" for prefix in ("com", "lpt") for number in "¹²³"),
}
_TOP_LEVEL_FIELDS = {
    "format", "version", "hash_algorithm", "files", "authentication"
}
_AUTHENTICATION_FIELDS = {"algorithm", "mac"}


class BaselineFormatError(ValueError):
    """Raised when baseline data, key input, or authentication is invalid."""


def serialize_authenticated_baseline(files: Mapping[str, str], key: bytes) -> str:
    """Validate file entries and serialize a canonical authenticated v1 baseline.

    ``files`` maps canonical relative POSIX paths to lowercase SHA-256 hex
    digests. Paths use a portable component policy: Windows-forbidden
    characters, control characters, reserved device names, and trailing dots
    or spaces are rejected. Unicode spelling is preserved, while paths that
    collide after NFC normalization and case-folding are rejected.
    ``key`` must be exactly 32 bytes supplied by the caller.
    """
    _validate_key(key)
    validated_files = _validate_files(files)
    unsigned = _unsigned_envelope(validated_files)
    mac = _calculate_mac(unsigned, key)
    document = dict(unsigned)
    document["authentication"] = {"algorithm": AUTH_ALGORITHM, "mac": mac}
    try:
        return _canonical_json(document).decode("utf-8")
    except UnicodeError as error:
        raise BaselineFormatError("Baseline contains text that cannot be encoded as UTF-8.") from error


def load_authenticated_baseline(raw_json: str, key: bytes) -> Dict[str, str]:
    """Strictly parse, validate, and authenticate JSON; return its file mapping.

    Duplicate object keys, unknown fields or algorithms, unsupported versions,
    invalid paths/digests, and failed HMAC verification all raise
    :class:`BaselineFormatError`. No baseline path is used for filesystem access.
    """
    _validate_key(key)
    if type(raw_json) is not str:
        raise BaselineFormatError("Baseline JSON input must be a string.")

    try:
        document = json.loads(
            raw_json,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except BaselineFormatError:
        raise
    except (json.JSONDecodeError, UnicodeError, TypeError, ValueError, RecursionError) as error:
        raise BaselineFormatError(f"Invalid baseline JSON: {error}") from error

    unsigned, mac = _validate_document(document)
    expected_mac = _calculate_mac(unsigned, key)
    if not hmac.compare_digest(expected_mac, mac):
        raise BaselineFormatError("Baseline authentication failed.")
    return dict(unsigned["files"])


def _validate_key(key: bytes) -> None:
    if type(key) is not bytes or len(key) != KEY_LENGTH:
        raise BaselineFormatError(f"Authentication key must be exactly {KEY_LENGTH} bytes.")


def _validate_document(document: object):
    if type(document) is not dict:
        raise BaselineFormatError("Baseline must be a JSON object.")
    _require_exact_fields(document, _TOP_LEVEL_FIELDS, "baseline")

    if type(document["format"]) is not str or document["format"] != FORMAT_NAME:
        raise BaselineFormatError("Unsupported baseline format.")
    if type(document["version"]) is not int:
        raise BaselineFormatError("Baseline version must be an integer.")
    if document["version"] != FORMAT_VERSION:
        raise BaselineFormatError(f"Unsupported baseline version: {document['version']}.")
    if type(document["hash_algorithm"]) is not str or document["hash_algorithm"] != HASH_ALGORITHM:
        raise BaselineFormatError("Unsupported baseline hash algorithm.")

    files = _validate_files(document["files"])
    authentication = document["authentication"]
    if type(authentication) is not dict:
        raise BaselineFormatError("Baseline authentication must be a JSON object.")
    _require_exact_fields(authentication, _AUTHENTICATION_FIELDS, "authentication")
    if type(authentication["algorithm"]) is not str or authentication["algorithm"] != AUTH_ALGORITHM:
        raise BaselineFormatError("Unsupported baseline authentication algorithm.")
    mac = authentication["mac"]
    if type(mac) is not str or _DIGEST_PATTERN.fullmatch(mac) is None:
        raise BaselineFormatError("Baseline MAC must be 64 lowercase hexadecimal characters.")

    unsigned = _unsigned_envelope(files)
    unsigned["authentication"] = {"algorithm": AUTH_ALGORITHM}
    return unsigned, mac


def _validate_files(files: object) -> Dict[str, str]:
    if not isinstance(files, Mapping):
        raise BaselineFormatError("Baseline files must be a mapping.")
    validated: Dict[str, str] = {}
    portable_paths: Dict[str, str] = {}
    try:
        entries = files.items()
        for path, digest in entries:
            _validate_path(path)
            if path in validated:
                raise BaselineFormatError(f"Duplicate baseline path: {path!r}.")
            portable_path = unicodedata.normalize("NFC", path).casefold()
            previous_path = portable_paths.get(portable_path)
            if previous_path is not None:
                raise BaselineFormatError(
                    f"Baseline paths {previous_path!r} and {path!r} collide "
                    "under portable case-insensitive Unicode comparison."
                )
            if type(digest) is not str or _DIGEST_PATTERN.fullmatch(digest) is None:
                raise BaselineFormatError(
                    f"Digest for {path!r} must be 64 lowercase hexadecimal characters."
                )
            validated[path] = digest
            portable_paths[portable_path] = path
    except BaselineFormatError:
        raise
    except (TypeError, ValueError, UnicodeError) as error:
        raise BaselineFormatError(f"Invalid baseline files mapping: {error}") from error
    return validated


def _validate_path(path: object) -> None:
    if type(path) is not str:
        raise BaselineFormatError("Baseline paths must be strings.")
    if not path or "\0" in path:
        raise BaselineFormatError("Baseline paths must be non-empty and contain no NUL characters.")
    if "\\" in path:
        raise BaselineFormatError(f"Baseline path is not POSIX-normalized: {path!r}.")
    if PurePosixPath(path).is_absolute() or path.startswith("/"):
        raise BaselineFormatError(f"Baseline path must be relative: {path!r}.")
    if PureWindowsPath(path).drive:
        raise BaselineFormatError(f"Windows drive paths are not allowed: {path!r}.")
    components = path.split("/")
    if any(component in ("", ".", "..") for component in components):
        raise BaselineFormatError(f"Baseline path has an invalid component: {path!r}.")
    for component in components:
        if any(ord(character) < 32 or ord(character) == 127 for character in component):
            raise BaselineFormatError(
                f"Baseline path contains an ASCII control character: {path!r}."
            )
        if any(character in _WINDOWS_FORBIDDEN_CHARACTERS for character in component):
            raise BaselineFormatError(
                f"Baseline path contains a Windows-forbidden character: {path!r}."
            )
        if component.endswith((" ", ".")):
            raise BaselineFormatError(
                f"Baseline path components cannot end in a dot or space: {path!r}."
            )
        device_name = component.split(".", 1)[0].rstrip(" .").casefold()
        if device_name in _WINDOWS_RESERVED_NAMES:
            raise BaselineFormatError(
                f"Baseline path contains a Windows reserved device name: {path!r}."
            )
    if PurePosixPath(path).as_posix() != path:
        raise BaselineFormatError(f"Baseline path is not canonical: {path!r}.")
    try:
        path.encode("utf-8", "strict")
    except UnicodeEncodeError as error:
        raise BaselineFormatError("Baseline path contains invalid Unicode text.") from error


def _require_exact_fields(value: dict, expected: set, name: str) -> None:
    actual = set(value)
    missing = expected - actual
    unexpected = actual - expected
    if missing or unexpected:
        details = []
        if missing:
            details.append(f"missing {sorted(missing)!r}")
        if unexpected:
            details.append(f"unexpected {sorted(unexpected)!r}")
        raise BaselineFormatError(f"Invalid {name} fields: {', '.join(details)}.")


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BaselineFormatError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def _reject_json_constant(value: str):
    raise BaselineFormatError(f"Invalid JSON constant: {value}.")


def _unsigned_envelope(files: Dict[str, str]) -> dict:
    return {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "hash_algorithm": HASH_ALGORITHM,
        "files": files,
    }


def _canonical_json(value: dict) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8", "strict")
    except (TypeError, ValueError, UnicodeError) as error:
        raise BaselineFormatError(f"Cannot canonicalize baseline JSON: {error}") from error


def _calculate_mac(unsigned: dict, key: bytes) -> str:
    authenticated = dict(unsigned)
    authenticated["authentication"] = {"algorithm": AUTH_ALGORITHM}
    message = _DOMAIN_PREFIX + _canonical_json(authenticated)
    return hmac.new(key, message, hashlib.sha256).hexdigest()
