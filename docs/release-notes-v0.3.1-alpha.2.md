# TV Time Backup Extractor v0.3.1-alpha.2

This prerelease fixes the Windows tester app and simplifies both the Mac and Windows apps around
getting your shows back. In v0.3.1-alpha.1 the Windows app could close as it opened and could not
run a recovery. This prerelease remains experimental; v0.2.0 is still the stable recommendation.

## What changed

- Simplified both the Mac and Windows apps: one button to start, automatic backup scanning, one
  screen for the backup and password, plain progress steps, and a result screen with your counts and
  a shortcut to the Suite TV import file.
- Added built-in help for no backup, a deleted app, and a forgotten backup password.
- The Windows app now loads the WinUI resources it needs to open and can finish Android archive,
  preserved-snapshot, and official-export recoveries.
- Encrypted iPhone and iPad recovery can finish on Windows 11. So far this is tested only with a
  synthetic encrypted backup.
- The Windows app checks drive encryption without administrator rights, warns when encryption is not
  confirmed as on, and asks for a separate confirmation before each recovery starts.
- Made recovery on Windows much faster by looking up single names instead of listing whole folders.
- Each Windows failure now has a plain message and a reference code you can quote.
- The "TV Time data is not supported" failure now names its cause with a specific reference code, on
  Mac and Windows. The troubleshooting guide explains each one.
- Recovery no longer stops when the backup also holds a page from someone else's TV Time account, and
  no longer uses that page as your own history. Both apps and the reports warn when personal pages
  were left out, or when you should check that the history is yours before importing it.
- Mac and Python builds carry the new version number, with no new recovery routes.

If you installed v0.3.1-alpha.1 on Windows, copy any reports you want to keep and run
`Uninstall-Windows-Alpha.ps1` from that bundle first. The installer does not replace an existing
alpha.

A report that TV Time 10.10.0 backups stop during recovery is still open in issue 8. This release
does not claim to fix it, but its new reference codes should show the cause.

## Downloads

- `TV-Time-Backup-Extractor-0.3.1-alpha.2-macOS-Apple-Silicon-arm64.dmg` for Apple silicon Macs
- `TV-Time-Backup-Extractor-0.3.1-alpha.2-macOS-Intel-x86_64.dmg` for Intel Macs
- `TV-Time-Backup-Extractor-0.3.1-alpha.2-Windows-x64.zip` for Windows testers
- `tvtime_backup_extractor-0.3.1a2-py3-none-any.whl` and the matching source archive
- release manifests and checksums for all platforms

Verify the downloaded artifact against the published checksums before opening it.

## Windows alpha

The Windows ZIP contains the signed MSIX, its public certificate, guarded install and removal
scripts, license notices, and a source-bound release manifest. It does not contain the signing
private key. Windows asks for explicit permission to trust the project-specific alpha certificate.

Windows 10 version 1809 or later can test compatible local Android sources and official exports.
Encrypted iPhone and iPad backup recovery requires Windows 11 x64. BitLocker or Windows device
encryption is recommended. Without it, someone with access to the drive could read your recovered
files (including your viewing history and TV Time account data), so the app asks you to confirm
before it continues.

The hosted release gate builds, installs, launch-smokes, removes, and reverifies the exact package.
No one has yet run a recovery with this Windows build installed on a physical PC. The app's own recovery
code has passed with synthetic sources, on a Windows 11 PC and on the hosted runner. That does not
prove every physical device, backup schema, filesystem, or UI path. Please report
compatibility using synthetic steps and reference codes only.

## Mac and Python

The Mac app keeps encrypted iOS recovery and adds the experimental Android and official-export
routes. The separate Apple silicon and Intel DMGs are Developer ID signed, notarized, stapled,
and accepted by Gatekeeper.

The Python packages support Python 3.10 through 3.13. Full encrypted-backup recovery remains
supported on macOS and Linux. Windows continues to support the documented existing-extraction and
report routes through Python.

## Privacy

Recovery is local and offline. The application contains no network client, telemetry, AI feature,
machine-learning feature, or WebView. Never upload a backup, export, database, report, output tree,
marker, screenshot of recovered content, or debug trace.

If the app stops, share only the fixed reference code and a synthetic description of the
stage. The code does not contain paths, titles, identifiers, passwords, counts, or raw errors.

This project is independent and is not affiliated with or endorsed by TV Time, Apple, Google, or
Microsoft.
