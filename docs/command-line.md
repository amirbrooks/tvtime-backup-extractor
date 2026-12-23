# Command line guide

Most people should use the Mac app. This page is for Linux, automation, and development.

The command line is free and supports Python 3.10 through 3.13. Full encrypted-backup recovery works on
macOS and Linux. Windows recovery is still experimental. Beyond the iPhone and iPad route, this version has `recover-android-backup`, `recover-android-snapshot`,
`recover-export`, `android-probe`, and the explicitly acknowledged `android-capture` command.

## Install from a source checkout or ZIP

Download the repository as a source ZIP, or clone it if Git is already available. Git is optional.
From the project directory on macOS or Linux:

```text
python3.13 -m venv .venv
./.venv/bin/python -m pip install --require-hashes --only-binary=:all: --requirement requirements.lock
./.venv/bin/python -m pip install --require-hashes --only-binary=:all: --requirement requirements-source-build.lock
./.venv/bin/python -m pip install --no-index --no-build-isolation --no-deps .
./.venv/bin/python -m pip check
./.venv/bin/python -m tvtime_extractor --version
```

On Windows PowerShell:

```text
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: --requirement requirements.lock
.venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: --requirement requirements-source-build.lock
.venv\Scripts\python.exe -m pip install --no-index --no-build-isolation --no-deps .
.venv\Scripts\python.exe -m pip check
.venv\Scripts\python.exe -m tvtime_extractor --version
```

The dependency versions and downloadable artifacts are pinned. `requirements.lock` contains hashes
for supported macOS, Windows, and Linux wheels; installation rejects an unlisted artifact and never
builds a dependency from source. The minimal source-build backend is separately hash-locked, and
the final local-project install disables build isolation and the package index so it cannot fetch an
undeclared build tool. Virtual environments are not portable between folders or computers; create a
new one if the project moves.

## Run a full recovery

Use an individual backup folder and a destination run path that does not yet exist. The immediate
encrypted output parent must already exist; the fresh run child itself must not exist. This
parent-exists/child-does-not rule also applies on Windows. On macOS or Linux:

```text
./.venv/bin/python -m tvtime_extractor recover \
  --backup "/path/to/DEVICE_BACKUP" \
  --output "/path/to/PRIVATE_NEW_RUN" \
  --acknowledge-sensitive-output
```

The CLI completes and visibly summarizes the full read-only backup/destination preflight before the
hidden password prompt appears. It consumes the same source-identity receipt after the prompt, then
holds the selected parent and fresh output-root directory identities through recovery. A replaced
backup root, changed bound critical metadata, or changed displayed source aggregate fails before
output creation; selected payload files are snapshot-verified during extraction and revalidated
before extraction completion. POSIX descendants remain relative to the descriptor-rooted working
directory. Standalone `analyze` and `report` hold and revalidate the exact existing extraction root;
on Windows they use a non-delete-sharing handle and reject reparse points. Do not place the password
in the command, environment, shell history, or a support request. The default terminal output is a concise readable
summary; `--json` is an explicit private automation option and is not the default.

To test the published Windows alpha, install the tester bundle as documented in the
[Windows guide](windows.md). A local MSIX build is for development only, and nothing in that
workflow uploads or publishes the package.
Its direct and transitive WinUI dependencies are committed in locked mode; a floating NuGet restore
is rejected. Encrypted iOS recovery in that alpha requires Windows 11 x64 and remains blocked
from release-ready status until a synthetic Windows build, screenshot, and end-to-end smoke test
confirm the native flow.

Linux accepts only a conservative set of ordinary local filesystem types. FUSE, network, shared,
virtual-machine shared-folder, temporary, overlay, and unknown filesystem types are refused with no
override.

All recovery sources must be owner-controlled and local. Known cloud-sync/shared paths, nonlocal
volumes, symbolic links, Windows reparse points, and cloud-hydrated placeholders are rejected before
source inspection. On Windows, the source must also be on private local NTFS storage so file
identity checks remain trustworthy; copy an owner-controlled source there before recovery.

The encrypted-iOS and core processing commands are:

- `recover`: preflight, extract, analyze, and report in one workflow
- `extract`: copy and inventory matching TV Time app-domain files only
- `analyze`: build normalized private tables from one complete extraction
- `report`: build readable and visual reports from one complete analysis

The experimental Android and official-export commands are:

- `recover-android-backup`: recover a compatible legacy Android backup container
- `recover-android-snapshot`: recover an already-preserved Android database snapshot
- `recover-export`: recover a supported official TV Time ZIP or CSV export
- `android-probe`: report privacy-safe legacy backup capability
- `android-capture`: explicitly capture a supported legacy Android backup

Run `python -m tvtime_extractor <command> --help` through the virtual environment for exact options.
`--debug` deliberately retains chained third-party exceptions and can expose backup paths,
dependency details, recovered names, or password text. Use it only in a private local terminal and
never paste or share its traceback.
The advanced `extract --include-decrypted-manifest` and `analyze --include-raw-cache` switches
retain substantially more account or device data and are off by default. They are deliberately not
available on the sealed `recover` workflow: preserve those advanced outputs for private manual
analysis, and use a fresh default recovery when native completion validation is required.
