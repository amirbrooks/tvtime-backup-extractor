import SwiftUI
import TVTimeRecoveryCore

/// Help that a person can open before, during, or after a recovery.
enum HelpTopic: String, Identifiable {
  case noBackup
  case deletedApp
  case forgottenPassword

  var id: String { rawValue }
}

@MainActor
struct StartView: View {
  let onFind: () -> Void
  let onHelp: (HelpTopic) -> Void
  let onOtherSource: (AcquisitionSourceKind) -> Void
  let onShowRecoveries: () -> Void

  var body: some View {
    ScrollView {
      VStack(spacing: 24) {
        VStack(spacing: 12) {
          Text("Get your TV Time data back")
            .font(.largeTitle.weight(.bold))
            .multilineTextAlignment(.center)
            .phaseHeading()
          Text(
            "TV Time has closed. If you ever backed up your iPhone or iPad to this Mac, your "
              + "shows may still be in that backup."
          )
          .font(.title3)
          .foregroundStyle(.secondary)
          .multilineTextAlignment(.center)
          .frame(maxWidth: 480)
        }
        VStack(spacing: 10) {
          Button(action: onFind) {
            Text("Find My TV Time Data")
              .frame(minWidth: 240)
          }
          .buttonStyle(.borderedProminent)
          .controlSize(.extraLarge)
          .keyboardShortcut(.defaultAction)
          Text("Your Mac shows its Backup folder. Press Open, and that's all.")
            .foregroundStyle(.secondary)
        }
        ViewThatFits(in: .horizontal) {
          HStack(spacing: 12) { helpButtons }
          VStack(spacing: 8) { helpButtons }
        }
        DisclosureGroup("I have a TV Time export or Android files") {
          VStack(alignment: .leading, spacing: 8) {
            Button("A TV Time export (ZIP or CSV)") { onOtherSource(.tvTimeOfficialExport) }
            Button("An Android backup file") { onOtherSource(.androidLegacyBackup) }
            Button("A saved copy of the Android database") {
              onOtherSource(.androidPreservedSnapshot)
            }
          }
          .buttonStyle(.link)
          .padding(.top, 8)
          .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxWidth: 480)
        VStack(spacing: 6) {
          Button("Show Previous Recoveries", action: onShowRecoveries)
            .buttonStyle(.link)
          Label("Nothing leaves this Mac", systemImage: "lock")
            .font(.callout)
            .foregroundStyle(.secondary)
        }
      }
      .frame(maxWidth: .infinity)
      .padding(.vertical, 24)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }

  @ViewBuilder
  private var helpButtons: some View {
    Button("I Don't Have a Backup") { onHelp(.noBackup) }
    Button("I Deleted TV Time") { onHelp(.deletedApp) }
  }
}

@MainActor
struct HelpView: View {
  let topic: HelpTopic
  var openedFolderHadNoBackup = false
  let onLookAgain: (() -> Void)?
  let onOpenTopic: ((HelpTopic) -> Void)?
  let onClose: () -> Void

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 18) {
        switch topic {
        case .noBackup: noBackup
        case .deletedApp: deletedApp
        case .forgottenPassword: forgottenPassword
        }
        HStack(spacing: 12) {
          Button("Back", action: onClose)
            .keyboardShortcut(.cancelAction)
          Spacer()
          if let onLookAgain {
            Button("Look Again", action: onLookAgain)
              .buttonStyle(.borderedProminent)
              .keyboardShortcut(.defaultAction)
          }
        }
      }
      .frame(maxWidth: 560, alignment: .leading)
      .frame(maxWidth: .infinity)
      .padding(.vertical, 8)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }

  @ViewBuilder
  private var noBackup: some View {
    heading("No TV Time backup found yet")
    if openedFolderHadNoBackup {
      Text(
        "The folder you opened has no iPhone or iPad backup in it. Press Look Again, then Open in "
          + "the Backup folder your Mac shows. If it opens your home folder instead, there are no "
          + "local backups on this Mac yet."
      )
    }
    Text("Is TV Time still on your iPhone or iPad?")
    card("Yes, it's still there") {
      Text("Good. Don't delete it. Make a backup now:")
      step(1, "Connect the phone to this Mac with a cable, and open Finder.")
      step(2, "Choose your phone in the sidebar, then choose to back up everything to this Mac.")
      step(3, "Turn on Encrypt local backup, and write the password down.")
      step(4, "Press Back Up Now. When it finishes, eject the phone.")
    }
    card("No, I deleted it") {
      Text("An older backup may still have it.")
      if let onOpenTopic {
        Button("Where to Look") { onOpenTopic(.deletedApp) }
      }
    }
  }

  @ViewBuilder
  private var deletedApp: some View {
    heading("If you've deleted TV Time")
    Text("A new backup won't have it. These might:")
    bullet("Any computer you've backed this phone up to, even years ago.")
    bullet("An old iPhone or iPad that still has TV Time on it.")
    bullet("Your email or Downloads, if you asked TV Time for your data before it closed.")
    card("iCloud backups") {
      Text("This app can't open those. It needs a backup kept on a computer.")
    }
  }

  @ViewBuilder
  private var forgottenPassword: some View {
    heading("Forgotten the backup password?")
    Text("Without it, nobody can open that backup. Try these in order:")
    step(1, "Try passwords you used when you got the phone. You can try as often as you like.")
    step(2, "Use another backup, if you have one whose password you know.")
    card("Is TV Time still on the phone?") {
      Text(
        "Then you can start fresh. On the phone, open Settings, General, Transfer or Reset, "
          + "Reset, then Reset All Settings. Your apps and photos stay, but settings such as "
          + "wallpaper, Wi-Fi passwords, and Home Screen layout go back to how they were at first, "
          + "and Apple Pay cards are removed. Then make a new encrypted backup."
      )
    }
  }

  private func heading(_ text: String) -> some View {
    Text(text)
      .font(.title.weight(.bold))
      .phaseHeading()
  }

  private func step(_ number: Int, _ text: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 10) {
      Text("\(number).")
        .fontWeight(.semibold)
        .monospacedDigit()
      Text(text)
        .fixedSize(horizontal: false, vertical: true)
    }
    .accessibilityElement(children: .combine)
  }

  private func bullet(_ text: String) -> some View {
    Label(text, systemImage: "checkmark")
      .fixedSize(horizontal: false, vertical: true)
  }

  private func card(_ title: String, @ViewBuilder content: () -> some View) -> some View {
    VStack(alignment: .leading, spacing: 10) {
      Text(title)
        .font(.headline)
      content()
    }
    .padding(16)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
  }
}

@MainActor
struct FoundBackupView: View {
  let summary: PreflightSummary
  let selected: BackupCandidate?
  let others: [BackupCandidate]
  let onStart: (String, Bool) -> Void
  let onChoose: (BackupCandidate) -> Void
  let onChooseFolder: () -> Void
  let onBack: () -> Void
  @State private var password = ""
  @State private var acknowledgesSensitiveOutput = false
  @State private var showsPasswordHelp = false
  @FocusState private var passwordFocused: Bool

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 20) {
        Text(title)
          .font(.title.weight(.bold))
          .phaseHeading()
        if let selected {
          BackupRow(candidate: selected, checkedDate: summary.backupDate)
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
        }

        VStack(alignment: .leading, spacing: 8) {
          Text("Password for this backup")
            .font(.headline)
          SecureField("Backup password", text: $password)
            .textFieldStyle(.roundedBorder)
            .controlSize(.large)
            .focused($passwordFocused)
            .onSubmit(start)
          Text(
            "You chose it when you turned on encrypted backups. It may not be your iPhone "
              + "passcode. It isn't saved."
          )
          .font(.callout)
          .foregroundStyle(.secondary)
          Button("I don't remember it") { showsPasswordHelp = true }
            .buttonStyle(.link)
        }

        Toggle(isOn: $acknowledgesSensitiveOutput) {
          Text(
            "I understand that anyone who can use this Mac account can read the recovered files."
          )
        }

        Button(action: start) {
          Text("Get My Shows Back")
            .frame(minWidth: 220)
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.extraLarge)
        .disabled(password.isEmpty || !acknowledgesSensitiveOutput)
        .keyboardShortcut(.defaultAction)

        DisclosureGroup("Not the right one?") {
          VStack(alignment: .leading, spacing: 12) {
            if !others.isEmpty {
              BackupListView(backups: others, onChoose: onChoose)
            }
            Button("Look in Another Folder…", action: onChooseFolder)
          }
          .padding(.top, 8)
          .frame(maxWidth: .infinity, alignment: .leading)
        }
        DisclosureGroup("Checks") {
          PreflightDetailsView(summary: summary)
            .padding(.top, 8)
        }
        Button("Back", action: onBack)
          .keyboardShortcut(.cancelAction)
      }
      .frame(maxWidth: 560, alignment: .leading)
      .frame(maxWidth: .infinity)
      .padding(.vertical, 8)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .sheet(isPresented: $showsPasswordHelp) {
      HelpView(
        topic: .forgottenPassword,
        onLookAgain: nil,
        onOpenTopic: nil,
        onClose: { showsPasswordHelp = false }
      )
      .padding(24)
      .frame(width: 560, height: 440)
    }
    .onAppear { passwordFocused = true }
    .onDisappear { password.removeAll(keepingCapacity: false) }
  }

  private var title: String {
    switch selected?.tvTime {
    case .listed: "Found a backup with TV Time in it"
    case .notListed: "This backup may not have TV Time in it"
    case .unknown, nil: "Found your backup"
    }
  }

  private func start() {
    guard !password.isEmpty, acknowledgesSensitiveOutput else {
      return
    }
    let suppliedPassword = password
    password.removeAll(keepingCapacity: false)
    onStart(suppliedPassword, acknowledgesSensitiveOutput)
  }
}

/// Every backup that was found, each with its own button.
@MainActor
struct BackupListView: View {
  let backups: [BackupCandidate]
  let onChoose: (BackupCandidate) -> Void

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      ForEach(backups) { candidate in
        let row = BackupRow(candidate: candidate)
        HStack {
          row
          Spacer()
          Button("Use This One") { onChoose(candidate) }
            .accessibilityLabel("Use \(row.name). \(row.detail)")
        }
      }
    }
  }
}

@MainActor
private struct BackupRow: View {
  let candidate: BackupCandidate
  var checkedDate: String?

  var name: String { candidate.deviceName ?? "iPhone or iPad backup" }

  var body: some View {
    HStack(spacing: 12) {
      Image(systemName: "iphone")
        .font(.title2)
        .foregroundStyle(.tint)
        .accessibilityHidden(true)
      VStack(alignment: .leading, spacing: 2) {
        Text(name)
          .fontWeight(.semibold)
        Text(detail)
          .font(.callout)
          .foregroundStyle(.secondary)
      }
    }
    .accessibilityElement(children: .combine)
  }

  var detail: String {
    let date =
      candidate.backedUpAt.map {
        "Backed up on \($0.formatted(date: .long, time: .shortened))"
      } ?? checkedDate.flatMap { $0.isEmpty ? nil : "Backed up on \($0)" }
      ?? "Backup date unknown"
    switch candidate.readiness {
    case .notEncrypted: return "\(date). It isn't encrypted, so the app can't read it."
    case .unfinished: return "\(date). This backup didn't finish."
    case .ready, .unknown: break
    }
    return switch candidate.tvTime {
    case .listed: "\(date). TV Time is listed in this one."
    case .notListed: "\(date). TV Time isn't listed in this one."
    case .unknown: "\(date)."
    }
  }
}

@MainActor
private struct PreflightDetailsView: View {
  let summary: PreflightSummary

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Label("The backup is finished and encrypted", systemImage: "checkmark")
      Label("The backup is only read, never changed", systemImage: "checkmark")
      Label("Results stay in this app's private folder on this Mac", systemImage: "checkmark")
      ForEach(summary.warnings, id: \.self) { warning in
        Label(warning, systemImage: "exclamationmark.triangle")
      }
      Grid(alignment: .leading, horizontalSpacing: 24, verticalSpacing: 9) {
        row("Backup files", summary.backupRegularFiles.formatted())
        row("Total backup size", byteCount(summary.backupLogicalBytes))
        row("Backup's file list", byteCount(summary.manifestDatabaseBytes))
        row("Free space on this Mac", byteCount(summary.destinationFreeBytes))
        row("Space needed to begin", byteCount(summary.minimumWorkingBytes))
      }
      Text("The space is checked again once the app knows how much TV Time saved.")
        .font(.callout)
        .foregroundStyle(.secondary)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  private func row(_ label: String, _ value: String) -> some View {
    GridRow {
      Text(label)
        .foregroundStyle(.secondary)
      Text(value)
        .fontWeight(.medium)
        .monospacedDigit()
    }
    .accessibilityElement(children: .combine)
  }

  private func byteCount(_ value: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: value, countStyle: .file)
  }
}

@MainActor
struct RecoveryProgressView: View {
  let title: String
  let progress: RecoveryProgress
  let showsSteps: Bool
  let cancelTitle: String
  let onCancel: () -> Void

  private static let steps = [
    "Copying what TV Time saved",
    "Reading your shows and films",
    "Putting your history together",
    "Checking the result",
  ]

  var body: some View {
    VStack(spacing: 22) {
      Text(title)
        .font(.title.weight(.bold))
        .phaseHeading()
      if showsSteps {
        Text("Leave this window open and keep the Mac awake. Nothing in your backup changes.")
          .foregroundStyle(.secondary)
          .multilineTextAlignment(.center)
      }
      if let fraction = progress.fractionCompleted {
        ProgressView(value: fraction)
          .frame(maxWidth: 420)
          .accessibilityLabel(title)
          .accessibilityValue(progressValue)
      } else {
        ProgressView()
          .controlSize(.large)
          .accessibilityLabel(title)
          .accessibilityValue(progressValue)
      }
      if showsSteps {
        VStack(alignment: .leading, spacing: 10) {
          ForEach(Array(Self.steps.enumerated()), id: \.offset) { index, step in
            Label(step, systemImage: symbol(for: index))
              .foregroundStyle(index == currentStep ? .primary : .secondary)
              .fontWeight(index == currentStep ? .semibold : .regular)
          }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Self.steps[currentStep])
        if let current = progress.current, let total = progress.total, total > 0 {
          Text("\(current.formatted()) of \(total.formatted())")
            .monospacedDigit()
            .foregroundStyle(.secondary)
            .accessibilityHidden(true)
        }
      } else {
        Text(progress.message)
          .foregroundStyle(.secondary)
          .multilineTextAlignment(.center)
          .frame(maxWidth: 520)
      }
      Button(cancelTitle, role: .cancel, action: onCancel)
        .keyboardShortcut(.cancelAction)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }

  private var currentStep: Int {
    switch progress.stage {
    case "analysis": 1
    case "report": 2
    case "validation", "complete": 3
    default: 0
    }
  }

  private func symbol(for index: Int) -> String {
    if index < currentStep {
      return "checkmark.circle.fill"
    }
    return index == currentStep ? "circle.dotted" : "circle"
  }

  private var progressValue: String {
    if let current = progress.current, let total = progress.total, total > 0 {
      return "\(current.formatted()) of \(total.formatted())"
    }
    return progress.message
  }
}

@MainActor
struct RecoveryResultView: View {
  let summary: any RecoveryResultSummary
  let isBackup: Bool
  let hasVisualReport: Bool
  let hasPDFReport: Bool
  let onOpenVisualReport: () throws -> Void
  let onOpenPDFReport: () throws -> Void
  let onOpenMarkdown: () throws -> Void
  let onShowTrackerFile: () throws -> Void
  let onReveal: () throws -> Void
  let onStartAgain: () -> Void
  @State private var presentedError: PresentedError?

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 22) {
        Text(
          summary.analysis.hasRecoveredRecords
            ? "Your TV Time history is back" : "We couldn't find any TV Time shows"
        )
        .font(.largeTitle.weight(.bold))
        .phaseHeading()

        if summary.analysis.hasRecoveredRecords {
          LazyVGrid(columns: [GridItem(.adaptive(minimum: 120), spacing: 12)], spacing: 12) {
            count(summary.analysis.seriesLibrary, "show records")
            count(summary.analysis.episodeCacheUnique, "episodes found")
            count(summary.analysis.watchedMovies, "films watched")
            count(summary.analysis.movieWatchlist, "films saved")
            count(summary.analysis.favoriteShows, "favorite shows")
            count(summary.analysis.favoriteMovies, "favorite films")
            count(summary.analysis.watchEvents, "watch dates")
          }
        } else {
          Text(
            "TV Time's files were copied, but they held no shows, films, or watch dates."
              + (isBackup ? " An older backup may have more." : "")
          )
          .foregroundStyle(.secondary)
        }

        if let notice = accountNotice {
          VStack(alignment: .leading, spacing: 6) {
            Label(notice.title, systemImage: "exclamationmark.triangle.fill")
              .font(.headline)
            Text(notice.message)
              .font(.callout)
              .foregroundStyle(.secondary)
          }
          .padding(14)
          .frame(maxWidth: .infinity, alignment: .leading)
          .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
          .accessibilityElement(children: .combine)
        }

        if summary.analysis.hasRecoveredRecords {
          VStack(alignment: .leading, spacing: 10) {
            ViewThatFits(in: .horizontal) {
              HStack(spacing: 12) { mainButtons }
              VStack(alignment: .leading, spacing: 8) { mainButtons }
            }
            Text(
              "The tracker file is made for Suite TV's import page. It holds your shows, films, "
                + "and favorites, and marks only confirmed watches as watched. Anyone who has the "
                + "file can read it."
            )
            .font(.callout)
            .foregroundStyle(.secondary)
          }
        }

        Text(
          summary.analysis.hasRecoveredRecords
            ? (isBackup
              ? "Keep your backup until you've checked that your shows look right."
              : "Keep your original files until you've checked that your shows look right.")
            : (isBackup
              ? "Keep your backup in case a newer version can read more from it."
              : "Keep your original files until you've checked the reports.")
        )

        Text(
          "Reports open in your usual browser or viewer. Their names may appear in that app's "
            + "history or Recent Items."
        )
        .font(.callout)
        .foregroundStyle(.secondary)

        DisclosureGroup("All the reports") {
          VStack(alignment: .leading, spacing: 8) {
            if hasVisualReport {
              Button("Open the Visual Report") { perform(onOpenVisualReport) }
            }
            if hasPDFReport {
              Button("Open the PDF") { perform(onOpenPDFReport) }
            } else {
              Text(
                summary.report.displayPDFOmissionReason
                  ?? "A PDF wasn't made. The other reports are complete."
              )
              .foregroundStyle(.secondary)
            }
            Button("Open the Text Version") { perform(onOpenMarkdown) }
          }
          .padding(.top, 8)
          .frame(maxWidth: .infinity, alignment: .leading)
        }
        DisclosureGroup("All the counts, and how it was checked") {
          RecoveryDetailsView(summary: summary, isBackup: isBackup)
            .padding(.top, 8)
        }
        HStack(spacing: 12) {
          Button("Show Where It's Kept") { perform(onReveal) }
          Button("Start Again", action: onStartAgain)
        }
      }
      .frame(maxWidth: 620, alignment: .leading)
      .frame(maxWidth: .infinity)
      .padding(.vertical, 8)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .alert(item: $presentedError) { error in
      Alert(title: Text("Output unavailable"), message: Text(error.message))
    }
  }

  private var accountNotice: (title: String, message: String)? {
    switch summary.analysis.parserStatus {
    case "account_pages_unconfirmed":
      (
        title: "Check that this history is yours",
        message:
          "TV Time's main database held no history, so these counts come from saved pages for one "
          + "account. Open the report to make sure the titles are yours before importing them into "
          + "another tracker."
      )
    case "account_pages_skipped":
      (
        title: "Some saved pages were left out",
        message:
          "The backup held personal pages that couldn't be matched to your account, so none of "
          + "them were used. Some of your own history may be missing."
      )
    default:
      nil
    }
  }

  @ViewBuilder
  private var mainButtons: some View {
    if hasVisualReport {
      Button("See My Shows") { perform(onOpenVisualReport) }
        .buttonStyle(.borderedProminent)
        .controlSize(.extraLarge)
        .keyboardShortcut(.defaultAction)
    }
    Button("Show the File for Another Tracker") { perform(onShowTrackerFile) }
      .controlSize(.extraLarge)
  }

  /// Leaves out a zero here. Every count, zero or not, is under the counts below.
  @ViewBuilder
  private func count(_ value: Int, _ label: String) -> some View {
    if value > 0 {
      VStack(alignment: .leading, spacing: 2) {
        Text(value.formatted())
          .font(.system(size: 32, weight: .bold, design: .rounded))
          .monospacedDigit()
        Text(label)
          .foregroundStyle(.secondary)
      }
      .padding(14)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
      .accessibilityElement(children: .combine)
    }
  }

  private func perform(_ action: () throws -> Void) {
    do {
      try action()
    } catch {
      presentedError = PresentedError(message: safeMessage(for: error))
    }
  }
}
