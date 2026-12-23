"""Create invented recovery sources for the Windows app's end-to-end check."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.cross_platform_fixtures import (  # noqa: E402
    create_synthetic_android_backup,
    create_synthetic_android_snapshot,
    create_synthetic_encrypted_ios_backup,
    create_synthetic_official_export,
    synthetic_ios_app_files,
)
from tvtime_extractor.acquisition import ANDROID_BACKUP_MAGIC  # noqa: E402
from tvtime_extractor.safety import secure_directory, secure_file  # noqa: E402


def build_fixtures(root: Path) -> Path:
    """Write every invented source below ``root/sources`` and return that directory."""

    if root.exists():
        raise SystemExit("The Windows recovery fixture root must be fresh.")
    secure_directory(root)
    sources = secure_directory(root / "sources")
    create_synthetic_official_export(sources / "export.zip")
    create_synthetic_android_backup(sources / "android.ab")
    create_synthetic_android_snapshot(sources / "snapshot")
    create_synthetic_encrypted_ios_backup(sources / "ios-backup", synthetic_ios_app_files())
    encrypted = sources / "android-encrypted.ab"
    encrypted.write_bytes(ANDROID_BACKUP_MAGIC + b"5\n1\nAES-256\nsynthetic")
    secure_file(encrypted)
    return sources


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    build_fixtures(parser.parse_args().root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
