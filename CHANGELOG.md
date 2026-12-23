# Changelog

All notable changes are documented here. The project follows semantic versioning.

## Next - Unreleased

- Redrew the Mac app around getting your shows back: one button to start, one screen for the backup
  and its password, plain progress steps, and a result that opens with your counts.
- The Mac app now looks through every backup in the folder you open, starts with the newest one that
  lists TV Time, and lets you pick another, even when the first can't be used. It used to stop when
  it found more than one.
- Added help for no backup, a deleted app, and a forgotten backup password.
- Added a button that shows the file made for another tracker.
- Every count, report, and check is still there, folded below the result or under **Checks**.
- Added a link to follow the open problem when a backup's TV Time version can't be read yet. It opens
  in your browser, and the app itself still makes no connection.
- Redrew the Windows app around getting your shows back: one button to start, one screen for the
  backup and its password, plain progress steps, and a result that opens with your counts.
- The Windows app now finds iPhone and iPad backups by itself, in the folders Apple Devices and
  iTunes use. It starts with the newest one that lists TV Time and lets you pick another, even when
  the first can't be used.
- Added help in the Windows app for no backup, a deleted app, and a forgotten backup password.
- Added buttons in the Windows app that open the PDF, show the file made for another tracker, and
  open earlier recoveries.
- Added a hosted check that walks through every Windows screen with invented backups and keeps a
  picture of each.

## 0.3.1-alpha.2 - Unreleased

This candidate replaces the v0.3.1-alpha.1 Windows download, which could close as it opened and could
not run a recovery from the app window. It adds no new recovery routes. Windows, Android, and
official-export recovery remain experimental.

- Fixed the packaged Windows app closing as it opened by loading the WinUI control resources. The
  `v0.3.1-alpha.1` download was built before this fix.
- Fixed Android archive, preserved-snapshot, and official-export recovery failing to finish on
  Windows.
- Fixed encrypted iPhone and iPad recovery stopping on Windows. The app mistook its own private copy
  of each file for a changed one, then could not finish a file it was still holding open.
- Fixed the Windows app stopping before its recovery helper received a request. The app asked .NET
  for overlapped I/O on pipes that do not support it.
- Fixed the Windows drive-encryption check, which used a tool that needs administrator rights and so
  refused protected PCs. The app now reads the state that File Explorer shows, and says so before
  anyone picks a backup.
- Changed the Windows app to warn, instead of refusing, when drive encryption is off, paused, still
  running, or unknown. Recovery then needs a separate confirmation for each new backup or file.
- Fixed recovery and the Windows result check failing when a recovered file's path passed 260
  characters, which is the default limit on most PCs.
- Made recovery on Windows much faster. Each safety check used to list whole folders to find one
  file and to repeat the same path walk several times. The same checks now look up one name and walk
  each path once.
- Gave every recovery failure on Windows its own plain message and a fixed reference code.
- Gave each cause of the "TV Time data is not supported" failure its own reference code on Mac and
  Windows. The codes contain nothing from the recovered data.
- Fixed recovery stopping when the backup also held a page from another TV Time account, such as a
  friend's profile.
- Fixed a friend's saved page being used as your own history when it was the only one in the backup.
  Personal pages are now used only when they match the main database. Otherwise they are left out, or,
  when nothing else holds a history, the report asks you to check that it is yours.
- Added a hosted Windows check that recovers invented sources, including a truly encrypted iPhone
  backup, through the app's own code.
- Made the hosted Windows check wait for a real, responsive app window.
- Rewrote the README around getting your data back, with the Mac downloads at the top. The command
  line and the detail now have their own pages.

See the [v0.3.1-alpha.2 release record](docs/release-v0.3.1-alpha.2.md) for the release gates and
tester limits.

## 0.3.1-alpha.1 - 2026-08-02

This prerelease keeps v0.2.0 as the latest stable release and gives Windows testers a downloadable
x64 app bundle. Windows, Android, and official-export recovery remain experimental.

- Added a source-bound Windows alpha build from one verified Git archive.
- Added a signed MSIX tester bundle with an exact public certificate, guarded installer and
  uninstaller, release manifest, license notices, and checksums. The signing private key is never
  included.
- Added Windows hosted checks that build, install, launch-smoke, remove, and reverify the exact
  candidate package.
- Pinned the .NET SDK and self-contained runtime package, including exact runtime hashes, license
  text, and third-party notices.
- Added a final MSIX membership check that rejects AI, machine-learning, and WebView payload names.
- Kept the app offline, retained the fixed Safe Diagnostics vocabulary, and preserved all existing
  encrypted-backup, output, and filesystem safety checks.

See the [v0.3.1-alpha.1 release record](docs/release-v0.3.1-alpha.1.md) for the release gates and
tester limits.

## 0.3.0-alpha.1 - 2026-08-01

This experimental GitHub prerelease is the first alpha for the 0.3.0 cross-platform work.
Successful synthetic checks do not make every device route verified. Its public artifact set
deliberately excludes a Windows binary.

See the [v0.3.0-alpha.1 release preparation record](docs/release-v0.3.0-alpha.1.md) for completed
evidence, release gates, and remaining native proof.

- Added native source-neutral recovery for legacy Android backup containers, preserved Android
  database snapshots, and official TV Time export ZIP/CSV files. These lanes reuse the normalized
  analyzer, sealed completion contract, and synthetic-only test policy.
- Added a Windows 10 1809+ x64 WinUI 3 app with explicit inherited handles, a separate secret
  channel, Job Object cancellation, a BitLocker/device-encryption gate, app-managed output, strict
  artifact validation, and private self-signed MSIX build/install scripts.
- Added encrypted iOS backup selection to the private WinUI app on Windows 11 x64. Source traversal
  uses held relative Win32 handles, and recovery consumes a preflight receipt before the password is
  sent to a separate helper process. Release readiness still requires synthetic Windows UI and
  recovery proof.
- Bound the complete Windows App SDK dependency graph with exact NuGet ranges and content hashes,
  added a real-reference cross-host C# compile check, and added validated Markdown, offline HTML,
  and private-folder result actions without persisting source or output paths.
- Added native macOS source selection for Android and official exports while preserving the
  published v0.2.0 encrypted-iOS-backup workflow.
- Added a copyable, bounded Safe Diagnostics trail to the macOS failure screen. It reports only
  fixed operation, milestone, and failure codes and does not include raw errors or private values.
  Displayed error references use the same exact allowlist; unknown helper values fail closed as
  `unrecognized_failure`.
- Added privacy-safe Android capability probing and explicitly acknowledged legacy-device capture.
  Modern release apps, disabled backup policy, multiple devices, and unauthorized devices fail
  closed.
- Added bounded offline recovery from supported legacy `NSKeyedArchiver` URL-cache files when
  records are no longer present in `DioCache.db`.
- Added sealed owner-only TV Time Liberator ZIP exports with separate confirmed-state and explicitly
  estimated-progress variants generated offline.
- Centralized formula-leading CSV neutralization and exact report/Refract reversal, including line
  feeds and Suite TV exports; kept unsupported ZIP encryption distinct from an incorrect password;
  and made acquisition failure messages source-neutral.
- Fixed intermittent macOS helper launches for source types that do not use the secret channel.
- Separated the Windows 10 filesystem gate from the Windows 11 encrypted-iOS gate, rejected
  remote, shared, synced, reparse, and cloud-hydrated recovery or Refract sources at the root and
  every traversed or consumed descendant, required private local NTFS sources, used no-recall regular-file
  Windows opens with pinned ancestor chains, and required the frozen helper to use reviewed x64
  Python.
- Corrected the Windows NTFS regression harness and included it in the hosted Windows matrix.
- Bound private Windows packaging to retained directory and no-follow MSIX file capabilities, exact
  restored dependency membership, immutable tree manifests, and full unsigned/package block-map
  digests through installation so namespace replacement or post-scan payload changes fail closed.
  MSBuild producer-handle provenance remains an explicit Windows release-readiness gate.
- Added a source-level Windows no-network/no-AI/no-WebView contract while keeping final transitive
  MSIX membership as an explicit Windows release-readiness proof requirement.
- Added an offline, owner-only Refract series converter using recovered tables. Import acceptance
  still requires a synthetic Windows UI smoke test before it is considered release-ready.
- Preserved recovered TVDB IDs, rewatch counts, aggregate series progress, and episode-special flags
  in normalized tables.
- Published signed, notarized, stapled, and Gatekeeper-accepted Apple silicon and Intel DMGs plus
  verified Python wheel and source packages. No MSIX is included. v0.2.0 remains the latest stable
  release.

## 0.2.0 - 2026-07-20

Version 0.2.0 is published with Developer ID-signed, notarized, stapled Apple silicon and Intel
DMGs, release manifests and checksums, and verified Python wheel and source packages. The complete
release is available from the
[official v0.2.0 release](https://github.com/amirbrooks/tvtime-backup-extractor/releases/tag/v0.2.0).

### Native macOS application

- Added a native SwiftUI application for macOS 14 or later with a guided backup picker, destination
  picker, read-only preflight review, secure password entry, destination-encryption verification,
  progress, cancellation protection, and a complete result screen.
- Added fail-closed macOS destination-encryption verification at selection, preflight, and recovery
  start; the user acknowledgement now describes plaintext exposure while the verified volume is
  unlocked rather than asking the user to certify encryption.
- Added system-owned folder selection and sandbox-scoped access instead of hard-coded user paths or
  broad filesystem access.
- Added a native aggregate chart, separate watched/saved movie and named/unnamed event counts,
  copied-file and salvage-warning summaries, media-reference counts, report availability, and
  guarded report/Finder actions.
- Added confirmation for active Cancel, window close, and quit actions. Preflight cancellation
  creates no output; active cancellation preserves incomplete output and requires a fresh retry.
- Fixed the completion-versus-quit race so natural helper completion dismisses a pending interruption
  request without turning success into cancellation or authorizing a deferred quit.

### Shared recovery engine and helper

- Added a UI-neutral recovery service, typed request/result models, progress events, cooperative
  cancellation, bounded framed helper protocol, privacy-safe helper errors, and strict native summary
  decoding.
- Bound the native app and POSIX CLI to stable destination-parent and fresh output-root directory
  identities. The dedicated helper/CLI process keeps every private descendant relative to the held
  output root for extraction, analysis, and reporting; substitution receives no recovered plaintext
  and prevents final success. Windows fresh extraction/recovery now fails closed before directory
  creation because supported Python APIs cannot atomically create and lock the new plaintext root;
  standalone Windows analysis/reporting still hold a non-delete-sharing existing-root handle,
  reject reparse points, and revalidate its stable volume/file identity.
- Sanitized every third-party decryption failure exposed by normal CLI/API use and persisted copy-
  failure summaries; raw chained exception text remains available only through an explicitly private
  `--debug` traceback whose help and privacy guidance forbid sharing.
- Bound reusable preflight receipts to stable backup-root and `Manifest.plist`, `Manifest.db`, and
  `Status.plist` identities and SHA-256 values, and revalidate them before fresh output creation.
- Bounded backup plist bytes, streamed directory traversal and manifest cursor batches, and enforced
  selected-manifest row, cell, shape, type, and combined-byte ceilings.
- Required an encrypted backup whose `Status.plist` snapshot is marked finished, and added cancellable
  read-only backup traversal before accepting a run.
- Made the CLI complete and visibly summarize backup/destination preflight before reading the hidden
  password, and kept the selected parent descriptor open across preflight, password entry, and run.
- Added exact preflight free-space checks and a second selected-data check with explicit headroom.
- Revalidated source manifest metadata, finished status, and selected encrypted payload metadata
  before the extraction completion checkpoint.
- Strengthened no-follow file access, link/reparse rejection, traversal and overlap protection,
  portable-name checks, private permissions, temporary-tree handling, and stable storage-full errors.
- Added conservative Linux local-filesystem classification; FUSE, network, shared, virtual-machine,
  overlay, temporary, unknown, and ambiguous stacked mounts fail closed with no override.
- Added atomic extraction and report markers, staging directories, and final analysis promotion so
  incomplete runs cannot be mistaken for completed recovery.
- Bound `metadata/domains.txt` into the completion artifact inventory and compare the exact bounded
  serialized completion-marker bytes after writing and again immediately before promotion.
- Bound the inventory to the exact raw tree and required exact metadata/analysis directory
  membership in both Python and Swift, rejecting missing, renamed, linked, special, or unmanifested
  files before a run can be treated as sealed.
- Removed inherited Darwin ACLs before creating children or writing bytes and independently rejected
  residual ACLs in native output validation.

### Reports and recovery usability

- Kept Markdown as the canonical complete human-readable report and added a self-contained offline
  HTML catalogue with summary cards, accessible navigation, charts, and complete recovered-name
  tables. Markdown, HTML, and PDF share one normalized display model and identical missing-title
  placeholders.
- Added an optional paginated PDF generated from the same visual model, with embedded-font and text-
  shaping fidelity checks. PDF generation is omitted explicitly when it cannot preserve every
  recovered character; Markdown and HTML remain complete.
- Added normalized media-reference catalogues, aggregate image/trailer/URL summaries, and visual
  reports that never embed or request remote media.
- Added readable copy-size-difference rows with declared/copied bytes and app-relative paths.
- Preserved exact reversible CSV spreadsheet-escape provenance so potentially active cells remain
  safe in tables without corrupting the canonical readable report.
- Added clear warnings that opening private reports can add filenames to browser/viewer history and
  macOS Recent Items.
- Added a native PDFKit raster smoke gate, explicit HTML accessibility guidance, PDF language
  metadata, and invisible/format-only Unicode title handling that cannot inflate named-title counts.

### Native packaging preparation

- Added a host-architecture, sandboxed, ad-hoc local acceptance build that is explicitly not a public
  distribution artifact.
- Added a fail-closed release pipeline for separate Apple silicon and Intel DMGs, including exact-
  architecture helper/app builds, dependency locks, bundled licenses, private-artifact scanning,
  inside-out signing, hardened runtime, entitlement verification, notarization, stapling, Gatekeeper
  assessment, per-architecture manifests, checksums, locking, and atomic output promotion.
- Added a controlled native-runtime license allowlist and fail-closed inventory of every non-system
  Mach-O. Packaging now binds each path and architecture to one component, exact version, exact
  checked-in license text, and a signing-stable canonical SHA-256 before signing, after signing, and
  again from the final DMG; unmapped, extra, missing, overlapping, or mismatched entries stop the
  build.
- Bound release builds to a clean reviewed commit and a read-only, exactly revalidated `git archive`
  source stage so mutable checkout bytes cannot enter signed applications or Python distributions.
- The release pipeline performs no upload and cannot run without a real Developer ID Application
  identity, configured notarization profile, full Xcode, universal2 build Python, and dual-
  architecture execution support.
- Validated that pipeline through signing, notarization, stapling, Gatekeeper,
  architecture-specific packaged-helper smoke, mounted-DMG license verification, provenance
  manifests, checksums, privacy scans, and fresh draft-asset re-download for both Apple silicon and
  Intel packages before publishing v0.2.0.

### Tests and documentation

- Added synthetic Python coverage for service/protocol integration, cancellation boundaries, atomic
  markers, no-follow and source-change handling, CSV reversibility, section-by-section report parity,
  parsed PDF text/occurrence fidelity, optional PDF omission, and full recovery orchestration.
- Added Swift tests for protocol decoding, summary invariants, output-path validation, recovery state
  transitions, cancellation, and interruption races using fake helpers and synthetic output trees.
- Added native macOS CI for format, debug/release tests, and optimized builds alongside full
  macOS/Linux Python recovery coverage and a Windows existing-extraction/fail-closed contract job.
- Reworked user guidance around the app-first macOS experience, published distribution state, CLI
  fallback, two-stage space model, source immutability, atomic markers, report fidelity,
  Recent Items, and safe support boundaries.

## 0.1.0 - 2026-07-18

- Established the first privacy-focused source baseline and guided `recover` workflow.
- Added separate `extract`, `analyze`, and `report` commands for advanced use.
- Added encrypted-backup password prompting, explicit sensitive-output acknowledgement, and fresh
  private destinations.
- Added TV Time domain selection, app-container inventory, normalized private CSV tables, a readable
  title report, and sanitized media-reference tables.
- Added path traversal, overlap, Git destination, link, overwrite, and portable-name protections.
- Made decrypted device-manifest and verbatim raw-cache retention explicit advanced opt-ins.
- Added SQLite snapshot/integrity and schema checks, rewatch preservation, cache-page deduplication,
  spreadsheet-safe CSV writing, readable terminal summaries, exact-pinned dependencies, synthetic
  tests, and cross-platform source instructions.
