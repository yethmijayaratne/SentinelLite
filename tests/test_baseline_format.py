import hashlib
import hmac
import json
import unittest

from src.baseline_format import (
    AUTH_ALGORITHM,
    FORMAT_NAME,
    FORMAT_VERSION,
    HASH_ALGORITHM,
    BaselineFormatError,
    load_authenticated_baseline,
    serialize_authenticated_baseline,
)


class TestAuthenticatedBaselineFormat(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(32))
        self.files = {
            "documents/report.txt": hashlib.sha256(b"report").hexdigest(),
            "notes/cafe\u0301.txt": hashlib.sha256(b"notes").hexdigest(),
        }

    def serialize(self, files=None, key=None):
        return serialize_authenticated_baseline(
            self.files if files is None else files,
            self.key if key is None else key,
        )

    def _mutated_document(self, mutation):
        document = json.loads(self.serialize())
        mutation(document)
        return json.dumps(document, ensure_ascii=False)

    def _signed_json_with_files(self, files):
        document = {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "hash_algorithm": HASH_ALGORITHM,
            "files": files,
            "authentication": {"algorithm": AUTH_ALGORITHM},
        }
        canonical = json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        document["authentication"]["mac"] = hmac.new(
            self.key,
            b"SentinelLite baseline v1\0" + canonical,
            hashlib.sha256,
        ).hexdigest()
        return json.dumps(document, ensure_ascii=False)

    def test_valid_baseline_serializes_and_loads(self):
        raw = self.serialize()
        document = json.loads(raw)

        self.assertEqual(
            set(document),
            {"format", "version", "hash_algorithm", "files", "authentication"},
        )
        self.assertEqual(document["format"], FORMAT_NAME)
        self.assertEqual(document["version"], FORMAT_VERSION)
        self.assertEqual(document["hash_algorithm"], HASH_ALGORITHM)
        self.assertEqual(document["authentication"]["algorithm"], AUTH_ALGORITHM)
        self.assertEqual(load_authenticated_baseline(raw, self.key), self.files)

    def test_authentication_matches_canonical_json_and_domain_prefix(self):
        document = json.loads(self.serialize())
        mac = document["authentication"].pop("mac")
        canonical = json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        expected = hmac.new(
            self.key,
            b"SentinelLite baseline v1\0" + canonical,
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(mac, expected)

    def test_serialization_is_deterministic_and_preserves_unicode_codepoints(self):
        first = {
            "z.txt": hashlib.sha256(b"z").hexdigest(),
            "cafe\u0301.txt": hashlib.sha256(b"a").hexdigest(),
        }
        second = dict(reversed(list(first.items())))
        raw_first = self.serialize(first)
        raw_second = self.serialize(second)

        self.assertEqual(raw_first, raw_second)
        self.assertEqual(load_authenticated_baseline(raw_first, self.key), first)
        self.assertIn("cafe\u0301.txt", raw_first)

    def test_empty_file_mapping_is_valid(self):
        raw = self.serialize({})
        self.assertEqual(load_authenticated_baseline(raw, self.key), {})
        self.assertEqual(json.loads(raw)["files"], {})

    def test_modified_file_digest_is_rejected(self):
        raw = self._mutated_document(
            lambda document: document["files"].update({"documents/report.txt": "0" * 64})
        )
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(raw, self.key)

    def test_modified_path_is_rejected(self):
        def change_path(document):
            digest = document["files"].pop("documents/report.txt")
            document["files"]["documents/changed.txt"] = digest

        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(self._mutated_document(change_path), self.key)

    def test_modified_format_metadata_is_rejected(self):
        mutations = (
            lambda document: document.update(format="other-format"),
            lambda document: document.update(version=2),
            lambda document: document.update(hash_algorithm="sha512"),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(self._mutated_document(mutation), self.key)

    def test_modified_authentication_algorithm_is_rejected(self):
        raw = self._mutated_document(
            lambda document: document["authentication"].update(algorithm="hmac-sha1")
        )
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(raw, self.key)

    def test_modified_mac_and_wrong_key_are_rejected(self):
        raw = self._mutated_document(
            lambda document: document["authentication"].update(mac="0" * 64)
        )
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(raw, self.key)
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(self.serialize(), b"x" * 32)

    def test_invalid_key_lengths_and_types_are_rejected(self):
        for key in (b"", b"x" * 31, b"x" * 33, bytearray(b"x" * 32)):
            with self.subTest(key_length=len(key)):
                with self.assertRaises(BaselineFormatError):
                    serialize_authenticated_baseline({}, key)
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline("{}", key)

    def test_missing_and_unexpected_top_level_fields_are_rejected(self):
        document = json.loads(self.serialize())
        del document["hash_algorithm"]
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(json.dumps(document), self.key)

        document = json.loads(self.serialize())
        document["extra"] = "unexpected"
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(json.dumps(document), self.key)

    def test_missing_and_unexpected_authentication_fields_are_rejected(self):
        for mutation in (
            lambda auth: auth.pop("mac"),
            lambda auth: auth.update(extra="unexpected"),
        ):
            raw = self._mutated_document(lambda document: mutation(document["authentication"]))
            with self.subTest(raw=raw):
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(raw, self.key)

    def test_wrong_json_value_types_are_rejected(self):
        mutations = (
            lambda document: document.update(format=1),
            lambda document: document.update(hash_algorithm=None),
            lambda document: document.update(files=[]),
            lambda document: document.update(authentication=[]),
            lambda document: document["authentication"].update(algorithm=1),
            lambda document: document["authentication"].update(mac=None),
            lambda document: document["files"].update({"documents/report.txt": []}),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(self._mutated_document(mutation), self.key)

    def test_boolean_version_is_not_accepted_as_integer(self):
        raw = self._mutated_document(lambda document: document.update(version=True))
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(raw, self.key)

    def test_uppercase_and_malformed_file_digests_are_rejected(self):
        for digest in ("A" * 64, "a" * 63, "g" * 64, "a" * 63 + "!"):
            with self.subTest(digest=digest):
                with self.assertRaises(BaselineFormatError):
                    self.serialize({"file.txt": digest})
                raw = self._mutated_document(
                    lambda document: document["files"].update({"file.txt": digest})
                )
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(raw, self.key)

    def test_uppercase_and_malformed_macs_are_rejected(self):
        for mac in ("A" * 64, "a" * 63, "g" * 64):
            with self.subTest(mac=mac):
                raw = self._mutated_document(
                    lambda document: document["authentication"].update(mac=mac)
                )
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(raw, self.key)

    def test_noncanonical_and_nonrelative_paths_are_rejected(self):
        invalid_paths = (
            "",
            "/absolute/path",
            "../secret.txt",
            "dir/../secret.txt",
            "C:/secret.txt",
            "C:secret.txt",
            "dir\\secret.txt",
            "dir//file.txt",
            "dir/",
            ".",
            "./file.txt",
            "dir/./file.txt",
            "dir/\x00file.txt",
            "//server/share/file.txt",
        )
        valid_digest = hashlib.sha256(b"x").hexdigest()
        for path in invalid_paths:
            with self.subTest(path=path):
                with self.assertRaises(BaselineFormatError):
                    self.serialize({path: valid_digest})
                raw = self._mutated_document(
                    lambda document: document.update(files={path: valid_digest})
                )
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(raw, self.key)

    def test_non_string_paths_are_rejected(self):
        with self.assertRaises(BaselineFormatError):
            self.serialize({1: hashlib.sha256(b"x").hexdigest()})

    def test_windows_forbidden_characters_are_rejected_in_every_component(self):
        digest = hashlib.sha256(b"x").hexdigest()
        forbidden_characters = '<>:"|?*'
        for character in forbidden_characters:
            path = f"bad{character}/file.txt"
            with self.subTest(path=path):
                with self.assertRaises(BaselineFormatError):
                    self.serialize({path: digest})
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(
                        self._signed_json_with_files({path: digest}), self.key
                    )

    def test_windows_alternate_data_stream_paths_are_rejected(self):
        digest = hashlib.sha256(b"x").hexdigest()
        path = "folder/report.txt:secret"
        with self.assertRaises(BaselineFormatError):
            self.serialize({path: digest})
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(
                self._signed_json_with_files({path: digest}), self.key
            )

    def test_windows_reserved_device_names_are_rejected_with_extensions(self):
        digest = hashlib.sha256(b"x").hexdigest()
        reserved_names = (
            "CON", "PRN.txt", "AUX.log", "NUL.tar",
            *(f"COM{number}.txt" for number in range(1, 10)),
            *(f"LPT{number}.txt" for number in range(1, 10)),
        )
        for name in reserved_names:
            path = f"folder/{name}/file.txt"
            with self.subTest(path=path):
                with self.assertRaises(BaselineFormatError):
                    self.serialize({path: digest})
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(
                        self._signed_json_with_files({path: digest}), self.key
                    )

    def test_trailing_dots_and_spaces_are_rejected_in_every_component(self):
        digest = hashlib.sha256(b"x").hexdigest()
        for component in ("name.", "name "):
            path = f"folder/{component}/file.txt"
            with self.subTest(path=path):
                with self.assertRaises(BaselineFormatError):
                    self.serialize({path: digest})
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(
                        self._signed_json_with_files({path: digest}), self.key
                    )

    def test_ascii_control_characters_are_rejected_in_every_component(self):
        digest = hashlib.sha256(b"x").hexdigest()
        for codepoint in (*range(1, 32), 127):
            path = f"folder/bad{chr(codepoint)}name/file.txt"
            with self.subTest(codepoint=codepoint):
                with self.assertRaises(BaselineFormatError):
                    self.serialize({path: digest})
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(
                        self._signed_json_with_files({path: digest}), self.key
                    )

    def test_case_only_path_collisions_are_rejected_by_both_apis(self):
        digest = hashlib.sha256(b"x").hexdigest()
        colliding_files = {
            "Folder/Report.txt": digest,
            "folder/report.TXT": digest,
        }
        with self.assertRaises(BaselineFormatError):
            self.serialize(colliding_files)
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(
                self._signed_json_with_files(colliding_files), self.key
            )

    def test_unicode_nfc_nfd_path_collisions_are_rejected_by_both_apis(self):
        digest = hashlib.sha256(b"x").hexdigest()
        nfc_path = "café.txt"
        nfd_path = "cafe\u0301.txt"
        colliding_files = {nfc_path: digest, nfd_path: digest}
        with self.assertRaises(BaselineFormatError):
            self.serialize(colliding_files)
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(
                self._signed_json_with_files(colliding_files), self.key
            )

    def test_single_non_nfc_unicode_path_is_preserved(self):
        digest = hashlib.sha256(b"x").hexdigest()
        path = "cafe\u0301.txt"
        raw = self.serialize({path: digest})
        self.assertEqual(load_authenticated_baseline(raw, self.key), {path: digest})
        self.assertIn(path, json.loads(raw)["files"])

    def test_duplicate_json_keys_are_rejected_at_every_object_level(self):
        duplicates = (
            '{"format":"sentinellite-baseline","format":"sentinellite-baseline"}',
            '{"format":"sentinellite-baseline","version":1,"hash_algorithm":"sha256",'
            '"files":{"file.txt":"' + "0" * 64 + '","file.txt":"' + "0" * 64 + '"},'
            '"authentication":{"algorithm":"hmac-sha256","mac":"' + "0" * 64 + '"}}',
            '{"format":"sentinellite-baseline","version":1,"hash_algorithm":"sha256",'
            '"files":{},"authentication":{"algorithm":"hmac-sha256",'
            '"algorithm":"hmac-sha256","mac":"' + "0" * 64 + '"}}',
        )
        for raw in duplicates:
            with self.subTest(raw=raw):
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(raw, self.key)

    def test_invalid_json_and_nonstandard_constants_are_rejected(self):
        deeply_nested = "[" * 2000 + "0" + "]" * 2000
        for raw in ("", "{invalid", "NaN", "null", "[]", deeply_nested):
            with self.subTest(raw=raw):
                with self.assertRaises(BaselineFormatError):
                    load_authenticated_baseline(raw, self.key)
        raw = self._mutated_document(lambda document: document.update(version=float("nan")))
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(raw, self.key)

    def test_unsupported_version_is_rejected_even_with_valid_json(self):
        raw = self._mutated_document(lambda document: document.update(version=999))
        with self.assertRaisesRegex(BaselineFormatError, "Unsupported baseline version"):
            load_authenticated_baseline(raw, self.key)

    def test_loader_requires_json_string(self):
        with self.assertRaises(BaselineFormatError):
            load_authenticated_baseline(b"{}", self.key)


if __name__ == "__main__":
    unittest.main()
