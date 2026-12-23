"""Create invented iPhone and iPad backup folders for the Windows app's screen check."""

from __future__ import annotations

import argparse
import plistlib
from datetime import datetime
from pathlib import Path

TV_TIME = "com.tozelabs.tvshowtime"


def build_backup(
    folder: Path,
    name: str,
    device: str,
    backed_up: datetime,
    applications: list[str],
    *,
    encrypted: bool = True,
    binary: bool = False,
) -> None:
    """Write only the few files that say what a backup is. None of them holds any app data."""

    backup = folder / name
    backup.mkdir(parents=True)
    information = {
        "Device Name": device,
        "Installed Applications": applications,
        "Last Backup Date": backed_up,
    }
    written = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
    (backup / "Info.plist").write_bytes(plistlib.dumps(information, fmt=written))
    (backup / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": encrypted}))
    (backup / "Status.plist").write_bytes(plistlib.dumps({"SnapshotState": "finished"}))
    (backup / "Manifest.db").write_bytes(b"synthetic")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    root = parser.parse_args().root
    if root.exists():
        raise SystemExit("The invented backup folder must be fresh.")
    build_backup(root, "synthetic-1", "Synthetic iPhone", datetime(2026, 6, 1, 9, 30), [TV_TIME])
    build_backup(
        root, "synthetic-2", "Synthetic iPad", datetime(2026, 7, 1, 9, 30), ["app.one"], binary=True
    )
    build_backup(
        root,
        "synthetic-3",
        "Old Synthetic iPhone",
        datetime(2023, 6, 1, 9, 30),
        [TV_TIME],
        encrypted=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
