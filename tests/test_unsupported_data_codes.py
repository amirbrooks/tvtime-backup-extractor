from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from unittest import mock

from tests.helpers import (
    create_synthetic_extraction,
    refresh_synthetic_source_snapshot,
    write_legacy_archive,
)
from tvtime_extractor import analyze
from tvtime_extractor.analyze import analyze_extraction
from tvtime_extractor.errors import (
    UNSUPPORTED_SCHEMA_CODES,
    ErrorCode,
    UnsupportedSchemaError,
)
from tvtime_extractor.extract import PRIMARY_DOMAIN
from tvtime_extractor.helper_main import SAFE_ERROR_MESSAGES, _safe_error_payload
from tvtime_extractor.report import _report_limit_error

ROOT = Path(__file__).resolve().parents[1]
UNKNOWN_REPLY = b'{"data":{"new_layout":true}}'
FOLLOWS = (
    "https://api.example.invalid/prod/v1/tracking/cgw/follows/user/900000021?entity_type=movie"
)
FRIEND_PROFILE = "https://api.example.invalid/v2/user/900000022/profile"
EMPTY_LIST = {"data": {"type": "list", "objects": []}}


class UnsupportedDataCodeTests(unittest.TestCase):
    """Each cause must name itself, because nobody can share the data that caused it."""

    def _code_for(self, change: Callable[[sqlite3.Connection, Path], None]) -> ErrorCode:
        with tempfile.TemporaryDirectory() as temporary:
            extraction = create_synthetic_extraction(Path(temporary))
            documents = extraction / "raw" / PRIMARY_DOMAIN / "Documents"
            with closing(sqlite3.connect(documents / "DioCache.db")) as connection:
                change(connection, documents)
                connection.commit()
            refresh_synthetic_source_snapshot(extraction)
            with self.assertRaises(UnsupportedSchemaError) as raised:
                analyze_extraction(extraction_directory=extraction)
            self.assertFalse((extraction / "analysis").exists())
        return raised.exception.error_code

    def _replies(self, content: object, status: object = 200) -> ErrorCode:
        return self._code_for(
            lambda connection, _documents: connection.execute(
                "UPDATE cache_dio SET content = ?, statusCode = ?", (content, status)
            )
        )

    def test_each_database_layout_change_names_itself(self) -> None:
        self.assertIs(
            self._code_for(lambda c, _d: c.execute("ALTER TABLE cache_dio RENAME TO responses")),
            ErrorCode.UNSUPPORTED_SCHEMA_TABLE,
        )
        self.assertIs(
            self._code_for(lambda c, _d: c.execute("ALTER TABLE cache_dio RENAME subKey TO sub")),
            ErrorCode.UNSUPPORTED_SCHEMA_COLUMNS,
        )
        self.assertIs(self._replies(12.5), ErrorCode.UNSUPPORTED_SCHEMA_VALUES)

    def test_each_kind_of_unrecognized_reply_names_itself(self) -> None:
        self.assertIs(self._replies(UNKNOWN_REPLY), ErrorCode.UNSUPPORTED_SCHEMA_UNKNOWN_DATA)
        self.assertIs(self._replies(b"\x1f\x8bnot json"), ErrorCode.UNSUPPORTED_SCHEMA_UNREADABLE)
        self.assertIs(
            self._replies(b'{"error":"closed"}', 503),
            ErrorCode.UNSUPPORTED_SCHEMA_ERROR_REPLIES,
        )
        self.assertIs(
            self._replies(UNKNOWN_REPLY, None),
            ErrorCode.UNSUPPORTED_SCHEMA_UNKNOWN_DATA,
        )
        self.assertIs(
            self._replies(b'{"data":[],"note":"\\ud83d"}'),
            ErrorCode.UNSUPPORTED_SCHEMA_TEXT,
        )

    def test_unrecognized_url_cache_is_separate_from_the_database(self) -> None:
        def change(connection: sqlite3.Connection, documents: Path) -> None:
            connection.execute("UPDATE cache_dio SET content = ?", (UNKNOWN_REPLY,))
            write_legacy_archive(
                documents / "synthetic-url-cache",
                url="https://api.example.invalid/v9/new-endpoint",
                payload={"data": {"new_layout": True}},
            )

        self.assertIs(self._code_for(change), ErrorCode.UNSUPPORTED_SCHEMA_UNKNOWN_URL_CACHE)

    def test_a_saved_page_for_another_account_names_itself(self) -> None:
        def change(connection: sqlite3.Connection, documents: Path) -> None:
            # With no library in the main database, nothing certain is left to recover.
            connection.execute("UPDATE cache_dio SET content = ?", (b'{"data":[]}',))
            write_legacy_archive(documents / "own-follows", url=FOLLOWS, payload=EMPTY_LIST)
            write_legacy_archive(
                documents / "friend-profile", url=FRIEND_PROFILE, payload={"data": {"shows": []}}
            )

        self.assertIs(self._code_for(change), ErrorCode.UNSUPPORTED_SCHEMA_ACCOUNTS)

    def test_each_size_limit_names_its_kind(self) -> None:
        for limit, expected in (
            ("MAXIMUM_CACHE_ROWS", ErrorCode.UNSUPPORTED_SCHEMA_SIZE),
            ("MAXIMUM_TOTAL_CACHE_PAYLOAD_BYTES", ErrorCode.UNSUPPORTED_SCHEMA_SIZE),
            ("MAXIMUM_SQLITE_SNAPSHOT_FILE_BYTES", ErrorCode.UNSUPPORTED_SCHEMA_SIZE),
            ("MAXIMUM_CACHE_JSON_NODES", ErrorCode.UNSUPPORTED_SCHEMA_COMPLEXITY),
            ("MAXIMUM_CACHE_JSON_DEPTH", ErrorCode.UNSUPPORTED_SCHEMA_COMPLEXITY),
            ("MAXIMUM_TOTAL_CACHE_JSON_NODES", ErrorCode.UNSUPPORTED_SCHEMA_COMPLEXITY),
            ("MAXIMUM_TOTAL_DERIVED_ROWS", ErrorCode.UNSUPPORTED_SCHEMA_OUTPUT_SIZE),
        ):
            with self.subTest(limit=limit), mock.patch.object(analyze, limit, 1):
                self.assertIs(self._code_for(lambda _c, _d: None), expected)
        self.assertIs(
            _report_limit_error("synthetic", 1).error_code, ErrorCode.UNSUPPORTED_SCHEMA_REPORT
        )

    def test_the_apps_receive_the_code_and_only_a_fixed_message(self) -> None:
        for code in UNSUPPORTED_SCHEMA_CODES:
            with self.subTest(code=code.value):
                kind, payload, _exit = _safe_error_payload(
                    UnsupportedSchemaError("synthetic private detail", code=code)
                )
                self.assertEqual((kind, payload["code"]), ("failed", code.value))
                self.assertEqual(payload["message"], SAFE_ERROR_MESSAGES[code])
                self.assertNotIn("synthetic private detail", json.dumps(payload))

    def test_both_mac_lists_and_the_guide_know_every_code(self) -> None:
        core = ROOT / "macos" / "Sources" / "TVTimeRecoveryCore"
        diagnostics = (core / "RecoveryDiagnostics.swift").read_text(encoding="utf-8")
        session = (core / "RecoverySession.swift").read_text(encoding="utf-8")
        guide = (ROOT / "docs" / "troubleshooting.md").read_text(encoding="utf-8")
        for code in UNSUPPORTED_SCHEMA_CODES:
            with self.subTest(code=code.value):
                self.assertEqual(diagnostics.count(f'"{code.value}"'), 2)
                self.assertEqual(session.count(f'"{code.value}"'), 2)
                self.assertIn(f"`{code.value}`", guide)


if __name__ == "__main__":
    unittest.main()
