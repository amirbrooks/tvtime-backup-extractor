# How recovery works

This page holds the detail behind the short version in the [README](../README.md).

## Reports and tables

A successful full recovery creates these primary reports under
`TVTime-Extraction/analysis/`:

- `TVTime-Recovered-Data.md`: canonical readable text listing every recovered record and each available name
- `TVTime-Recovered-Data.html`: accessible, self-contained primary visual report with charts and
  semantic tables; it works offline, contains no script, and does not request remote media
- `TVTime-Recovered-Data.pdf`: optional print-friendly companion generated from the same report
  model; use the HTML report for tagged semantic structure with assistive technology
- `Suite-TV-Liberator-confirmed.zip`: Suite TV import containing only exact recovered watch state
- `Suite-TV-Liberator-estimated-progress.zip`: alternate Suite TV import that fills missing
  per-episode state up to recovered aggregate series counts

Markdown, HTML, and PDF are rendered from one shared safe display model, including identical
missing-title placeholders and a copy-size-differences section when backup metadata and copied byte
counts disagree. Detailed CSV tables remain the exact archive; the readable formats replace control
characters with spaces, trim surrounding whitespace, and collapse whitespace runs while preserving
the remaining recovered Unicode text.

The PDF is deliberately omitted when the available embedded font or shaping support cannot
faithfully render every recovered character. This is a fidelity safeguard, not a failed recovery:
the Markdown and offline HTML remain complete. Normalized CSV tables preserve the detailed private
data used by the reports, including titles, favorites, episodes, and exact watch events.

For Suite TV, prefer `Suite-TV-Liberator-confirmed.zip` when exactness matters. The estimated archive
preserves every exact recovered watch and never estimates specials, but fills the oldest remaining
regular episodes until each recovered aggregate watched count is reached. It cannot reconstruct
which skipped, out-of-order, or repeatedly watched episodes produced that count. Both archives use
the five-file TV Time Liberator layout and are created entirely offline; movies without a recovered
positive TVDB identifier are omitted because Suite TV cannot identify them safely.

Successful full recovery has two versioned machine-readable checkpoints:

- `metadata/run_state.json` has `status` set to `complete` after selected-file extraction finishes
  and the source is revalidated; and
- `analysis/recovery_state.json` has `status` set to `complete` in the atomically promoted report
  directory and binds the exact report/table artifact set, aggregate counts, byte sizes, and SHA-256
  digests.

Do not treat an output as a completed full recovery if either expected marker is absent or not
complete. Standalone `extract` intentionally creates only the extraction marker. Never edit a marker
or merge files from separate runs. See the complete [output reference](output-reference.md).

## Free-space model

The extractor does not duplicate the complete iPhone or iPad backup.

The initial manifest-processing preflight checks for at least the larger of:

- 512 MiB; or
- twice the source `Manifest.db` size.

This initial floor is enough to begin safe manifest processing; it is not the full recovery-space
requirement. After the encrypted manifest identifies the TV Time domains, recovery requires the sum
of the selected files' declared sizes, the largest selected encrypted source payload as a staging
snapshot, headroom equal to the larger of 64 MiB or 10% of selected declared bytes, and one retained
`Manifest.db` only when the advanced decrypted-manifest option is enabled. The post-retention check
omits that already-retained manifest allowance but still includes the largest staging snapshot.

The full backup size shown in preflight is useful provenance; it is not the required destination
size. Keep extra headroom for filesystem allocation and future retries, and do not unmount the
destination while recovery is active.

## Extraction boundary and limitations

The extractor opens the completed backup read-only and temporarily decrypts its file index inside
the private output. It requires the primary TV Time domain
`AppDomain-com.tozelabs.tvshowtime` and includes directly related TV Time plugin domains. Every
selected regular file is copied below `TVTime-Extraction/raw/` with its domain and manifest-relative
path preserved. File counts, sizes, and hashes are recorded privately before analysis.

The primary parser reads the copied `Documents/DioCache.db` and also recognizes supported legacy
extensionless URL-cache archives in that same directory. Those old `NSKeyedArchiver` responses are
decoded entirely offline; the extractor never replays their private request URLs. Personal pages are
used only when an exact watch or follow time also appears in the main database, because TV Time also
saves profiles you visit. When that database holds no history and the pages name one account, they
are used and the report asks you to check that the history is yours. An available
image-cache database is catalogued as a bonus. Local caches can be incomplete, events can survive
without names, and TV Time can change its schema. Missing data is stated rather than guessed. Retain
the original encrypted backup until titles, favorites, episodes, watch events, and completion
markers have been validated.
