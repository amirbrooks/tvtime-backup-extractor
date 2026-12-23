# TV Time Backup Extractor

**Get your TV Time data back from an iPhone or iPad backup on your computer.**

TV Time closed on 15 July 2026, and its own export went with it. If you ever backed up your iPhone or
iPad to a computer, your shows, films, and watch history may still be in that backup. This free app
reads the backup and gives your history back in files you can keep. Nothing leaves your computer.

> **Is TV Time still on your phone?** Don't delete it. Make an encrypted backup first, using the steps
> below.

## Download for Mac

| Your Mac | Download |
| --- | --- |
| Apple silicon (M1 or later) | [**TV Time Backup Extractor for Apple silicon**](https://github.com/amirbrooks/tvtime-backup-extractor/releases/download/v0.2.0/TV-Time-Backup-Extractor-0.2.0-macOS-Apple-Silicon-arm64.dmg) |
| Intel | [**TV Time Backup Extractor for Intel**](https://github.com/amirbrooks/tvtime-backup-extractor/releases/download/v0.2.0/TV-Time-Backup-Extractor-0.2.0-macOS-Intel-x86_64.dmg) |

Not sure which one you have? Open the Apple menu, choose **About This Mac**, and look for **Chip** or
**Processor**. You need macOS 14 or later. These links are v0.2.0, the stable release, and you can
[check the download against its checksums](https://github.com/amirbrooks/tvtime-backup-extractor/releases/tag/v0.2.0).

**Moving to another tracker?** The test version,
[v0.3.1-alpha.1](https://github.com/amirbrooks/tvtime-backup-extractor/releases/tag/v0.3.1-alpha.1), also saves a file made for Suite TV's import page. Use its
Mac download.

**On Windows or Linux?** The Windows app is still a test version, and its current download has faults
that stop it working. The [Windows guide](docs/windows.md) says what to expect. Linux has the
[command line](docs/command-line.md).

## Get your shows back

1. **Find your backup.** The app reads an encrypted backup made by Finder, iTunes, or Apple Devices. If
   you don't have one and TV Time is still on your phone, [make one now](docs/macos.md#1-make-a-completed-encrypted-backup).
2. **Open the app** and press **Choose Backup…**. It opens on the folder where Mac backups live.
3. **Type the backup password.** You chose it when you turned on encrypted backups. It may not be your
   phone passcode or Apple Account password.
4. **Start the recovery** and keep your Mac awake until it finishes.
5. **Open the visual report** to see your shows, films, and dates.

## What you get

- **A visual report** you can open in any browser, without the internet
- **A full text list** and a PDF, when every character can be printed
- **Spreadsheets** with your shows, films, favorites, episodes, and watch dates
- **A Suite TV import file**, in v0.3.1-alpha.1 and later

A backup holds only what TV Time had saved on the phone, so some titles or episodes can be missing. The
app says what it couldn't find, and never guesses. Keep the backup until you've checked the results.

## If it doesn't work

| What happened | What to try |
| --- | --- |
| No backup on this computer | Look on any computer the phone was ever backed up to. An iCloud backup can't be read. |
| TV Time is already deleted | An older computer backup may still have it. A new backup won't. |
| The password isn't accepted | Nobody can reset it for that backup, but you can try as often as you like. |
| "This TV Time data is not supported" | Keep the backup. We know of a TV Time 10.10.0 backup that can't be read yet. Follow [issue 8](https://github.com/amirbrooks/tvtime-backup-extractor/issues/8). |
| You have a TV Time export, or Android files | The [test version for Mac](docs/macos.md#test-version-android-and-official-exports) can read some of them. |

More help is in the [troubleshooting guide](docs/troubleshooting.md). Please never send anyone your
backup, your results, or a screenshot of them, us included.

## Private by design

- The app has no internet code, no account, and no tracking.
- Your phone and your backup are only read, never changed.
- Your backup password isn't saved.
- The recovered files are readable by anyone who can use your computer account. Keep FileVault on, or
  BitLocker or device encryption on Windows, so someone who takes the drive can't read them.

The [privacy guide](docs/privacy.md) has the details.

## Guides

- [Mac](docs/macos.md), [Windows](docs/windows.md), and [Linux](docs/linux.md)
- [Command line](docs/command-line.md)
- [How recovery works, and what each file is](docs/how-it-works.md)
- [Every output file](docs/output-reference.md)
- [Refract series conversion](docs/refract-import.md)
- [Changelog](CHANGELOG.md)

## Help out

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Tests use synthetic data
only, and a real backup or viewing history must never enter this repository. Contributors can run
the [synthetic cross-platform checks](docs/synthetic-testing.md). Report a security problem through
[SECURITY.md](SECURITY.md), and read [SUPPORT.md](SUPPORT.md) before you open an issue.

## Good to know

Built and maintained by [Amir Brooks](https://amirbrooks.com.au) at
[Operating Labs](https://operatinglabs.com.au). This project is independent. It isn't affiliated
with or endorsed by TV Time or Apple, and those marks belong to their owners. Use it only with data
you own or are allowed to access. It's released under the [MIT License](LICENSE), without warranty.
