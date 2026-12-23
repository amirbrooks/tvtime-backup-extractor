from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.cross_platform_fixtures import (
    SYNTHETIC_BACKUP_PASSPHRASE,
    create_synthetic_encrypted_ios_backup,
    synthetic_ios_app_files,
)
from tvtime_extractor import extract
from tvtime_extractor.errors import (
    BackupPasswordError,
    OutputExistsError,
    PartialExtractionError,
    SourceChangedError,
    UnsafePathError,
)
from tvtime_extractor.extract import PRIMARY_DOMAIN
from tvtime_extractor.models import RecoveryRequest
from tvtime_extractor.safety import (
    promote_file_no_replace_atomic,
    secure_directory,
    secure_file,
    windows_create_private_staging_descriptor,
    write_bytes_private,
)
from tvtime_extractor.service import RecoveryService

OTHER_APP = ("AppDomain-com.example.unrelated", "Documents/unrelated.bin")


def _tree(root: Path) -> dict[str, tuple[int, int, str]]:
    return {
        path.relative_to(root).as_posix(): (
            path.stat().st_size,
            path.stat().st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        for path in root.rglob("*")
        if path.is_file()
    }


class EncryptedBackupEndToEndTests(unittest.TestCase):
    """Recover an invented backup with the real decryption library and nothing replaced."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = secure_directory(Path(temporary.name).resolve() / "Synthetic")

    def _backup(self) -> tuple[Path, dict[tuple[str, str], bytes]]:
        files = synthetic_ios_app_files()
        files[(PRIMARY_DOMAIN, "Documents/empty.bin")] = b""
        backup = create_synthetic_encrypted_ios_backup(
            self.base / "backup", {**files, OTHER_APP: b"another app's data"}
        )
        return backup, files

    def _request(self, backup: Path) -> RecoveryRequest:
        return RecoveryRequest(
            backup_directory=backup,
            output_directory=self.base / "private-output",
            acknowledge_sensitive_output=True,
        )

    def test_recovers_only_tv_time_files_and_leaves_the_backup_alone(self) -> None:
        backup, files = self._backup()
        before = _tree(backup)

        result = RecoveryService().recover(
            self._request(backup), passphrase=SYNTHETIC_BACKUP_PASSPHRASE
        )

        extraction = result.extraction.extraction_root
        raw = extraction / "raw"
        recovered = {
            tuple(path.relative_to(raw).as_posix().split("/", 1)): path.read_bytes()
            for path in raw.rglob("*")
            if path.is_file()
        }
        self.assertEqual(recovered, files)
        self.assertEqual(result.extraction.summary["failures"], [])
        self.assertEqual(result.analysis["series_library"], 1)
        self.assertEqual(result.analysis["watched_movies"], 1)
        state = json.loads((extraction / "analysis" / "recovery_state.json").read_text())
        self.assertEqual(state["status"], "complete")
        self.assertFalse((extraction / ".tmp").exists())
        self.assertEqual(_tree(backup), before)

    def test_wrong_passphrase_is_reported_as_a_passphrase_problem(self) -> None:
        backup, _files = self._backup()
        with self.assertRaises(BackupPasswordError):
            RecoveryService().recover(self._request(backup), passphrase="not the passphrase")

    def test_private_copy_that_changes_before_decryption_is_rejected(self) -> None:
        backup, _files = self._backup()
        original = extract._source_payload_state
        changed: list[str] = []

        def change_after_copy(path: Path, **options: object) -> object:
            state = original(path, **options)
            copy = options.get("snapshot_destination")
            if (
                not changed
                and isinstance(copy, Path)
                and copy.parent.parent.name == "encrypted-source"
            ):
                payload = bytearray(copy.read_bytes())
                payload[0] ^= 1
                copy.write_bytes(payload)
                changed.append(copy.name)
            return state

        with (
            mock.patch.object(extract, "_source_payload_state", side_effect=change_after_copy),
            self.assertRaises(PartialExtractionError),
        ):
            RecoveryService().recover(self._request(backup), passphrase=SYNTHETIC_BACKUP_PASSPHRASE)
        extraction = self.base / "private-output" / "TVTime-Extraction"
        summary = json.loads((extraction / "metadata" / "summary.json").read_text())
        self.assertEqual([item["file_id"] for item in summary["failures"]], changed)
        failed = summary["failures"][0]
        self.assertFalse((extraction / "raw" / failed["domain"] / failed["relative_path"]).exists())
        self.assertFalse((extraction / "analysis" / "recovery_state.json").exists())

    def test_backup_that_changes_as_recovery_finishes_is_left_incomplete(self) -> None:
        backup, _files = self._backup()
        original = extract._dispose_dependency
        changed: list[bool] = []

        def change_during_cleanup(*arguments: object, **options: object) -> None:
            original(*arguments, **options)
            if not changed:
                status = backup / "Status.plist"
                status.write_bytes(status.read_bytes() + b"\n")
                changed.append(True)

        with (
            mock.patch.object(extract, "_dispose_dependency", side_effect=change_during_cleanup),
            self.assertRaises(SourceChangedError),
        ):
            RecoveryService().recover(self._request(backup), passphrase=SYNTHETIC_BACKUP_PASSPHRASE)
        self.assertEqual(changed, [True])
        extraction = self.base / "private-output" / "TVTime-Extraction"
        state = json.loads((extraction / "metadata" / "run_state.json").read_text())
        self.assertEqual(state["status"], "incomplete")
        self.assertFalse((extraction / ".tmp").exists())
        self.assertFalse((extraction / "analysis" / "recovery_state.json").exists())

    def test_private_copy_secured_after_it_was_created_is_still_readable(self) -> None:
        copy = self.base / "copy.bin"
        copy.write_bytes(b"synthetic")
        # Securing the file later moves its change time away from its creation time.
        time.sleep(0.05)
        secure_file(copy)
        state = extract._source_payload_state(copy)
        self.assertEqual((state.size, state.sha256), (9, hashlib.sha256(b"synthetic").hexdigest()))

    @unittest.skipUnless(os.name == "nt", "Windows file sharing rules")
    def test_windows_blocks_writes_to_a_private_copy_while_it_is_read(self) -> None:
        copy = self.base / "copy.bin"
        copy.write_bytes(b"synthetic")
        secure_file(copy)
        real_read = os.read
        blocked: list[bool] = []

        def write_during_read(descriptor: int, size: int) -> bytes:
            if not blocked:
                with self.assertRaises(PermissionError):
                    copy.write_bytes(b"different")
                blocked.append(True)
            return real_read(descriptor, size)

        with mock.patch.object(extract.os, "read", side_effect=write_during_read):
            state = extract._source_payload_state(copy)
        self.assertEqual(blocked, [True])
        self.assertEqual(state.sha256, hashlib.sha256(b"synthetic").hexdigest())

    @unittest.skipUnless(os.name == "nt", "Windows file sharing rules")
    def test_windows_moves_only_the_held_file_and_never_replaces_another(self) -> None:
        staging = self.base / "held.partial"
        other = self.base / "other.partial"
        target = self.base / "final.bin"
        write_bytes_private(other, b"other file")
        descriptor = windows_create_private_staging_descriptor(staging)
        try:
            os.write(descriptor, b"held file")
            with self.assertRaises(UnsafePathError):
                promote_file_no_replace_atomic(other, target, held_descriptor=descriptor)
            self.assertFalse(target.exists())
            with self.assertRaises(OutputExistsError):
                promote_file_no_replace_atomic(staging, other, held_descriptor=descriptor)
            promote_file_no_replace_atomic(staging, target, held_descriptor=descriptor)
        finally:
            os.close(descriptor)
        self.assertEqual(target.read_bytes(), b"held file")
        self.assertEqual(other.read_bytes(), b"other file")
        self.assertFalse(staging.exists())

    def test_unusual_file_timestamps_never_fail_extraction_metadata(self) -> None:
        for unusual in (0, True, False, float("nan"), float("inf"), float("-inf"), 1e15, -1e15):
            self.assertEqual(extract._iso_mtime(unusual), "")
        self.assertEqual(extract._iso_mtime(86400), "1970-01-02T00:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
