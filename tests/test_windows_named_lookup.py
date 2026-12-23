from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tvtime_extractor import windows_native
from tvtime_extractor.errors import UnsafePathError
from tvtime_extractor.safety import (
    _windows_enumerated_child,
    _windows_pinned_absolute_directory_handle,
    iter_regular_files,
    recovery_path_exists,
    recovery_path_metadata,
    require_private_path,
    safe_join,
    secure_directory,
    secure_file,
)

if os.name == "nt":
    import _winapi


@unittest.skipUnless(os.name == "nt", "real Windows directory lookups")
class WindowsNamedLookupTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = secure_directory(Path(temporary.name).resolve() / "Synthetic")

    def _file(self, *parts: str) -> Path:
        path = self.root
        for component in parts[:-1]:
            path = secure_directory(path / component)
        path /= parts[-1]
        path.write_bytes(b"synthetic")
        secure_file(path)
        return path

    def test_named_lookup_returns_the_same_metadata_as_the_full_listing(self) -> None:
        for index in range(12):
            self._file(f"Synthetic long file name {index}.bin")
        self._file("Nested", "inner.bin")
        with _windows_pinned_absolute_directory_handle(self.root) as handle:
            listed = windows_native.directory_entries(handle)
            self.assertEqual(len(listed), 13)
            for entry in listed:
                names = [entry.name, entry.name.upper(), entry.name.lower()]
                if entry.short_name is not None:
                    names.append(entry.short_name)
                for name in names:
                    with self.subTest(name=name):
                        found = windows_native.directory_entries_named(handle, name)
                        self.assertEqual(found, (entry,))
                        self.assertEqual(_windows_enumerated_child(handle, name), entry)

    def test_named_lookup_never_narrows_a_later_full_listing(self) -> None:
        for index in range(5):
            self._file(f"synthetic-{index}.bin")
        with _windows_pinned_absolute_directory_handle(self.root) as handle:
            # The first query on a directory handle is the one Windows would remember.
            windows_native.directory_entries_named(handle, "synthetic-3.bin")
            windows_native.directory_entries_named(handle, "missing.bin")
            self.assertEqual(len(windows_native.directory_entries(handle)), 5)

    def test_missing_and_wildcard_names_never_match(self) -> None:
        self._file("synthetic.bin")
        with _windows_pinned_absolute_directory_handle(self.root) as handle:
            self.assertEqual(windows_native.directory_entries_named(handle, "missing.bin"), ())
            with self.assertRaises(FileNotFoundError):
                _windows_enumerated_child(handle, "missing.bin")
            for name in ("*", "synthetic.*", "synthetic.bi?", "<", 'synthetic"bin', "", ".."):
                with (
                    self.subTest(name=name),
                    self.assertRaises(windows_native.WindowsNativeError),
                ):
                    windows_native.directory_entries_named(handle, name)

    def test_case_sensitive_directory_still_rejects_an_ambiguous_name(self) -> None:
        directory = secure_directory(self.root / "CaseSensitive")
        enabled = subprocess.run(
            ["fsutil", "file", "setCaseSensitiveInfo", str(directory), "enable"],
            capture_output=True,
            check=False,
        )
        if enabled.returncode != 0:
            self.skipTest("this Windows installation cannot make a directory case sensitive")
        (directory / "Synthetic.bin").write_bytes(b"first")
        (directory / "synthetic.bin").write_bytes(b"second")
        with _windows_pinned_absolute_directory_handle(directory) as handle:
            self.assertEqual(len(windows_native.directory_entries(handle)), 2)
            with self.assertRaisesRegex(UnsafePathError, "ambiguous"):
                _windows_enumerated_child(handle, "synthetic.bin")

    def test_unconfirmed_case_rule_or_failed_reopen_uses_the_full_listing(self) -> None:
        self._file("synthetic.bin")
        self._file("other.bin")
        refused = windows_native.WindowsNativeError("synthetic refusal")
        with _windows_pinned_absolute_directory_handle(self.root) as handle:
            for target, behavior in (
                ("_directory_ignores_name_case", {"return_value": False}),
                ("_reopen_directory_for_lookup", {"side_effect": refused}),
            ):
                with (
                    self.subTest(target=target),
                    mock.patch.object(windows_native, target, **behavior),
                ):
                    found = windows_native.directory_entries_named(handle, "synthetic.bin")
                    self.assertEqual(len(found), 2)
                    self.assertEqual(
                        _windows_enumerated_child(handle, "synthetic.bin").name, "synthetic.bin"
                    )

    def test_named_lookup_rejects_a_different_directory_and_closes_it(self) -> None:
        self._file("synthetic.bin")
        other = secure_directory(self.root / "Other")
        opened: list[int] = []
        reopen = windows_native._reopen_directory_for_lookup
        with (
            _windows_pinned_absolute_directory_handle(self.root) as handle,
            _windows_pinned_absolute_directory_handle(other) as other_handle,
        ):

            def substitute(_handle: int) -> int:
                opened.append(reopen(other_handle))
                return opened[-1]

            with (
                mock.patch.object(
                    windows_native, "_reopen_directory_for_lookup", side_effect=substitute
                ),
                self.assertRaisesRegex(windows_native.WindowsNativeError, "changed"),
            ):
                windows_native.directory_entries_named(handle, "synthetic.bin")
        with self.assertRaises(windows_native.WindowsNativeError):
            windows_native.handle_information(opened[0])

    def test_redirect_at_any_level_is_rejected(self) -> None:
        self._file("Outside", "Deep", "synthetic.bin")
        inside = secure_directory(self.root / "Inside")
        _winapi.CreateJunction(str(self.root / "Outside"), str(inside / "Redirect"))
        for parts in (
            ("Redirect",),
            ("Redirect", "Deep"),
            ("Redirect", "Deep", "synthetic.bin"),
            ("Redirect", "missing", "synthetic.bin"),
        ):
            with self.subTest(parts=parts):
                with self.assertRaises(UnsafePathError):
                    safe_join(inside, *parts)
                with self.assertRaises(UnsafePathError):
                    recovery_path_metadata(inside.joinpath(*parts))
                for expected_type in (0o040000, 0o100000):
                    with self.assertRaises(UnsafePathError):
                        require_private_path(inside.joinpath(*parts), expected_type=expected_type)
        with self.assertRaises(UnsafePathError):
            safe_join(inside / "Redirect", "Deep", "synthetic.bin")
        with self.assertRaises(UnsafePathError):
            list(iter_regular_files(inside))
        with self.assertRaises(UnsafePathError):
            list(iter_regular_files(inside / "Redirect" / "Deep"))

    def test_safe_join_keeps_its_escape_and_missing_path_rules(self) -> None:
        present = self._file("Nested", "synthetic.bin")
        self.assertEqual(safe_join(self.root, "Nested", "synthetic.bin"), present)
        self.assertEqual(safe_join(self.root), self.root)
        missing = safe_join(self.root, "Nested", "new", "synthetic.bin")
        self.assertEqual(missing, self.root / "Nested" / "new" / "synthetic.bin")
        self.assertFalse(recovery_path_exists(missing))
        for parts in (("..",), ("Nested", "..", "..", "other"), ("C:/Windows",)):
            with self.subTest(parts=parts), self.assertRaises(ValueError):
                safe_join(self.root, *parts)
        with self.assertRaises(UnsafePathError):
            safe_join(self.root, "Nested", "synthetic.bin", "below-a-file")

    def test_path_checks_do_not_list_whole_directories(self) -> None:
        present = self._file("Nested", "synthetic.bin")
        with mock.patch.object(
            windows_native,
            "directory_entries",
            side_effect=AssertionError("a single lookup listed a whole directory"),
        ):
            self.assertEqual(safe_join(self.root, "Nested", "synthetic.bin"), present)
            self.assertEqual(recovery_path_metadata(present).st_size, 9)


if __name__ == "__main__":
    unittest.main()
