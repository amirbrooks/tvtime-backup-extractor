from __future__ import annotations

import hashlib
import io
import plistlib
import sqlite3
import struct
import tarfile
import tempfile
import zipfile
import zlib
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Hash import SHA1, SHA256
from Crypto.Protocol.KDF import PBKDF2

from tests.helpers import create_synthetic_extraction, synthetic_payloads
from tvtime_extractor.acquisition import ANDROID_BACKUP_MAGIC
from tvtime_extractor.extract import PRIMARY_DOMAIN
from tvtime_extractor.safety import secure_directory, secure_file


def create_synthetic_cache_database(path: Path) -> bytes:
    secure_directory(path.parent)
    with closing(sqlite3.connect(path)) as connection:
        connection.execute(
            "CREATE TABLE cache_dio "
            "(key TEXT NOT NULL, subKey TEXT NOT NULL, content BLOB, statusCode INTEGER)"
        )
        connection.executemany(
            "INSERT INTO cache_dio (key, subKey, content, statusCode) VALUES (?, ?, ?, ?)",
            synthetic_payloads(),
        )
        connection.commit()
    secure_file(path)
    return path.read_bytes()


def synthetic_android_backup(
    database: bytes,
    *,
    compressed: bool = True,
    include_empty_optional_sidecar: bool = False,
) -> bytes:
    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode="w") as archive:
        member = tarfile.TarInfo("apps/com.tozelabs.tvshowtime/db/DioCache.db")
        member.size = len(database)
        member.mode = 0o600
        member.mtime = 0
        member.uid = 0
        member.gid = 0
        member.uname = ""
        member.gname = ""
        archive.addfile(member, io.BytesIO(database))
        if include_empty_optional_sidecar:
            sidecar = tarfile.TarInfo("apps/com.tozelabs.tvshowtime/db/DioCache.db-wal")
            sidecar.size = 0
            sidecar.mode = 0o600
            sidecar.mtime = 0
            sidecar.uid = 0
            sidecar.gid = 0
            sidecar.uname = ""
            sidecar.gname = ""
            archive.addfile(sidecar, io.BytesIO())
    payload = archive_bytes.getvalue()
    if compressed:
        payload = zlib.compress(payload)
    return ANDROID_BACKUP_MAGIC + b"5\n" + (b"1\n" if compressed else b"0\n") + b"none\n" + payload


def create_synthetic_android_backup(path: Path) -> Path:
    database = create_synthetic_cache_database(path.parent / "fixture-cache.sqlite")
    path.write_bytes(synthetic_android_backup(database))
    secure_file(path)
    return path


def create_synthetic_android_snapshot(path: Path) -> Path:
    databases = secure_directory(path / "databases")
    create_synthetic_cache_database(databases / "DioCache.db")
    empty_sidecar = databases / "DioCache.db-wal"
    empty_sidecar.touch(mode=0o600)
    secure_file(empty_sidecar)
    return path


def create_synthetic_official_export(path: Path) -> Path:
    episodes = (
        b"type,ep_id,created_at,season_number,episode_number,show_id,show_name,episode_name\n"
        b"watch-episode,101,2025-01-02 03:04:05,1,2,show-1,Example Series,"
        b"The Synthetic Episode\n"
    )
    movies = (
        b"created_at,uuid,type,movie_name,entity_type,imdb_id\n"
        b"2025-02-03 04:05:06,11111111-1111-4111-8111-111111111111,watch,"
        b"Example Movie,movie,tt0000001\n"
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for filename, payload in (
            ("tracking-prod-records-v2.csv", episodes),
            ("tracking-prod-records.csv", movies),
        ):
            member = zipfile.ZipInfo(filename, date_time=(1980, 1, 1, 0, 0, 0))
            member.compress_type = zipfile.ZIP_DEFLATED
            member.external_attr = 0o600 << 16
            archive.writestr(member, payload)
    secure_file(path)
    return path


SYNTHETIC_BACKUP_PASSPHRASE = "synthetic passphrase"
_SYNTHETIC_PROTECTION_CLASS = 3


def _wrap_key(wrapping_key: bytes, key: bytes) -> bytes:
    return AES.new(wrapping_key, AES.MODE_KW).seal(key)


def _tlv(tag: bytes, value: bytes | int) -> bytes:
    payload = struct.pack(">L", value) if isinstance(value, int) else value
    return tag + struct.pack(">L", len(payload)) + payload


def _encrypt_backup_payload(key: bytes, payload: bytes) -> bytes:
    padding = 16 - len(payload) % 16
    return AES.new(key, AES.MODE_CBC, iv=b"\x00" * 16).encrypt(payload + bytes([padding]) * padding)


def _backup_file_record(class_key: bytes, file_key: bytes | None, size: int) -> bytes:
    """Return the keyed-archive shape that Apple stores for each file in Manifest.db."""

    record: dict[str, object] = {
        "LastModified": 1_700_000_000,
        "Size": size,
        "ProtectionClass": _SYNTHETIC_PROTECTION_CLASS,
    }
    objects: list[object] = ["$null", record]
    if file_key is not None:
        record["EncryptionKey"] = plistlib.UID(2)
        wrapped = _wrap_key(class_key, file_key)
        objects.append(
            {"NS.data": struct.pack("<L", _SYNTHETIC_PROTECTION_CLASS) + wrapped},
        )
    return plistlib.dumps(
        {"$objects": objects, "$top": {"root": plistlib.UID(1)}},
        fmt=plistlib.FMT_BINARY,
    )


def synthetic_ios_app_files() -> dict[tuple[str, str], bytes]:
    """Return invented TV Time app files keyed by backup domain and relative path."""

    with tempfile.TemporaryDirectory() as temporary:
        app = create_synthetic_extraction(Path(temporary)) / "raw" / PRIMARY_DOMAIN
        return {
            (PRIMARY_DOMAIN, path.relative_to(app).as_posix()): path.read_bytes()
            for path in sorted(app.rglob("*"))
            if path.is_file()
        }


def create_synthetic_encrypted_ios_backup(
    path: Path,
    files: dict[tuple[str, str], bytes],
    *,
    passphrase: str = SYNTHETIC_BACKUP_PASSPHRASE,
) -> Path:
    """Write an invented backup that the real decryption library unlocks with ``passphrase``.

    ``files`` maps ``(domain, relative path)`` to the original bytes. The keys are fixed, and the
    iteration counts are far below Apple's so tests stay quick. Neither is fit for real data.
    """

    def key(label: str) -> bytes:
        return hashlib.sha256(f"synthetic {label}".encode()).digest()

    path.mkdir(mode=0o700)
    round_salt, salt = key("round salt")[:20], key("salt")[:20]
    first_round = PBKDF2(passphrase.encode(), round_salt, 32, 10, hmac_hash_module=SHA256)
    passphrase_key = PBKDF2(first_round, salt, 32, 10, hmac_hash_module=SHA1)
    class_key, manifest_key = key("class key"), key("manifest key")
    keybag = b"".join(
        (
            _tlv(b"VERS", 5),
            _tlv(b"TYPE", 1),
            _tlv(b"UUID", key("keybag")[:16]),
            _tlv(b"WRAP", 0),
            _tlv(b"SALT", salt),
            _tlv(b"ITER", 10),
            _tlv(b"DPIC", 10),
            _tlv(b"DPSL", round_salt),
            _tlv(b"UUID", key("class")[:16]),
            _tlv(b"CLAS", _SYNTHETIC_PROTECTION_CLASS),
            _tlv(b"WRAP", 2),
            _tlv(b"KTYP", 0),
            _tlv(b"WPKY", _wrap_key(passphrase_key, class_key)),
        )
    )

    plain_manifest = path / "Manifest.plain"
    with closing(sqlite3.connect(plain_manifest)) as connection:
        connection.execute(
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, "
            "flags INTEGER, file BLOB)"
        )
        for (domain, relative_path), payload in files.items():
            file_id = hashlib.sha1(f"{domain}-{relative_path}".encode()).hexdigest()
            file_key = key(file_id) if payload else None
            connection.execute(
                "INSERT INTO Files VALUES (?, ?, ?, 1, ?)",
                (
                    file_id,
                    domain,
                    relative_path,
                    _backup_file_record(class_key, file_key, len(payload)),
                ),
            )
            if file_key is not None:
                encrypted = path / file_id[:2] / file_id
                encrypted.parent.mkdir(mode=0o700, exist_ok=True)
                encrypted.write_bytes(_encrypt_backup_payload(file_key, payload))
        connection.commit()
    manifest = plain_manifest.read_bytes()
    plain_manifest.unlink()
    (path / "Manifest.db").write_bytes(
        AES.new(manifest_key, AES.MODE_CBC, iv=b"\x00" * 16).encrypt(manifest)
    )
    finished = datetime(2025, 1, 1, tzinfo=timezone.utc)
    (path / "Manifest.plist").write_bytes(
        plistlib.dumps(
            {
                "IsEncrypted": True,
                "Date": finished,
                "BackupKeyBag": keybag,
                "ManifestKey": struct.pack("<l", _SYNTHETIC_PROTECTION_CLASS)
                + _wrap_key(class_key, manifest_key),
            }
        )
    )
    (path / "Status.plist").write_bytes(
        plistlib.dumps({"SnapshotState": "finished", "Date": finished})
    )
    return path
