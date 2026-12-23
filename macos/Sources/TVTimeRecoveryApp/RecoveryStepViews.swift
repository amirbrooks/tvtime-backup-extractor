import AppKit
import SwiftUI
import TVTimeRecoveryCore

struct PresentedError: Identifiable {
  let id = UUID()
  let message: String
}

@MainActor
struct AcquisitionStepView: View {
  let sourceKind: AcquisitionSourceKind
  let chooseSource: () async throws -> URL?
  let onStart: (URL, String, Bool) throws -> Void
  let troubleshootingReport: () -> RecoveryTroubleshootingReport
  let onCopyTroubleshootingReport: (RecoveryTroubleshootingReport) throws -> Void
  @State private var selectedSource: URL?
  @State private var password = ""
  @State private var acknowledgesSensitiveOutput = false
  @State private var presentedError: PresentedError?
  @State private var showsTroubleshooting = false

  var body: some View {
    ScrollView {
      VStack(spacing: 20) {
        Image(systemName: "lock.doc")
          .font(.system(size: 48))
          .foregroundStyle(.tint)
        Text(title).font(.title2.weight(.semibold)).phaseHeading()
        Text(guidance)
          .foregroundStyle(.secondary)
          .multilineTextAlignment(.center)
          .frame(maxWidth: 560)
        Button(selectedSource == nil ? "Choose Source…" : "Choose Different Source…") {
          showsTroubleshooting = false
          Task {
            do { selectedSource = try await chooseSource() ?? selectedSource } catch {
              presentedError = PresentedError(message: safeMessage(for: error))
              showsTroubleshooting = true
            }
          }
        }
        .buttonStyle(.borderedProminent)
        if selectedSource != nil {
          Label("Private local source selected", systemImage: "checkmark.circle.fill")
            .foregroundStyle(.secondary)
        }
        if sourceKind == .tvTimeOfficialExport {
          SecureField("Export password (only if the ZIP is encrypted)", text: $password)
            .textFieldStyle(.roundedBorder)
            .frame(maxWidth: 480)
        }
        Toggle(isOn: $acknowledgesSensitiveOutput) {
          Text("I understand the recovered reports contain readable private viewing history.")
        }
        .frame(maxWidth: 560)
        Button("Recover Privately") {
          guard let selectedSource else { return }
          let suppliedPassword = password
          password.removeAll(keepingCapacity: false)
          do { try onStart(selectedSource, suppliedPassword, acknowledgesSensitiveOutput) } catch {
            presentedError = PresentedError(message: safeMessage(for: error))
            showsTroubleshooting = true
          }
        }
        .buttonStyle(.borderedProminent)
        .keyboardShortcut(.defaultAction)
        .disabled(selectedSource == nil || !acknowledgesSensitiveOutput)
        if showsTroubleshooting, !troubleshootingReport().lines.isEmpty {
          RecoveryTroubleshootingView(
            report: troubleshootingReport(),
            onCopy: onCopyTroubleshootingReport
          )
        }
      }
      .frame(maxWidth: .infinity)
      .padding(.vertical, 1)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .alert(item: $presentedError) { error in
      Alert(title: Text("Recovery could not start"), message: Text(error.message))
    }
    .onDisappear { password.removeAll(keepingCapacity: false) }
  }

  private var title: String {
    switch sourceKind {
    case .androidLegacyBackup: "Recover an Android backup"
    case .androidPreservedSnapshot: "Recover a preserved Android database"
    case .tvTimeOfficialExport: "Recover an official TV Time export"
    }
  }

  private var guidance: String {
    switch sourceKind {
    case .androidLegacyBackup:
      "Legacy Android backup files are supported only when they contain the expected TV Time database. Modern release apps normally disable this route."
    case .androidPreservedSnapshot:
      "Choose a preserved folder containing DioCache.db. Unknown files and schemas are rejected rather than guessed."
    case .tvTimeOfficialExport:
      "Choose the official ZIP, tracking-prod-records.csv, or tracking-prod-records-v2.csv export."
    }
  }
}

@MainActor
struct CancellingView: View {
  var body: some View {
    VStack(spacing: 18) {
      ProgressView()
        .controlSize(.large)
        .accessibilityLabel("Cancellation in progress")
        .accessibilityValue("Stopping the current operation safely")
      Text("Stopping safely…")
        .font(.title3.weight(.semibold))
        .phaseHeading()
      Text("Current output will not be deleted or reused.")
        .foregroundStyle(.secondary)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }
}

@MainActor
struct RecoveryErrorView: View {
  let failure: RecoveryFailure
  let otherBackups: [BackupCandidate]
  let troubleshootingReport: RecoveryTroubleshootingReport
  let onChooseBackup: (BackupCandidate) -> Void
  let onPrimaryAction: () -> Void
  let onStartOver: () -> Void
  let canRevealOutput: Bool
  let onRevealOutput: () throws -> Void
  let onCopyTroubleshootingReport: (RecoveryTroubleshootingReport) throws -> Void
  @State private var presentedError: PresentedError?

  // Opens in the person's browser. The app itself makes no connection.
  private static let unsupportedLayoutIssue = URL(
    string: "https://github.com/amirbrooks/tvtime-backup-extractor/issues/8"
  )

  private var recoveryPlan: RecoveryFailureRecoveryPlan {
    failure.recoveryPlan
  }

  var body: some View {
    ScrollView {
      VStack(spacing: 18) {
        Image(
          systemName: recoveryPlan.isCancellation
            ? "stop.circle" : "exclamationmark.triangle"
        )
        .font(.system(size: 44))
        .foregroundStyle(recoveryPlan.isCancellation ? Color.secondary : Color.orange)
        .accessibilityHidden(true)
        Text(recoveryPlan.title)
          .font(.title2.weight(.semibold))
          .phaseHeading()
        Text(recoveryPlan.guidance)
          .foregroundStyle(.secondary)
          .multilineTextAlignment(.center)
          .frame(maxWidth: 540)
        if let message = failure.userVisibleMessage {
          GroupBox {
            Text(message)
              .frame(maxWidth: .infinity, alignment: .leading)
              .fixedSize(horizontal: false, vertical: true)
              .textSelection(.enabled)
          } label: {
            Label("What happened", systemImage: "info.circle")
          }
          .frame(maxWidth: 540)
        }
        if !otherBackups.isEmpty {
          GroupBox {
            BackupListView(backups: otherBackups, onChoose: onChooseBackup)
              .padding(8)
          } label: {
            Label("Try another backup", systemImage: "iphone")
          }
          .frame(maxWidth: 540)
        }
        if failure.userVisibleReferenceCode.hasPrefix("unsupported_schema"),
          failure.userVisibleReferenceCode != "unsupported_schema_error_replies",
          let issue = Self.unsupportedLayoutIssue
        {
          Link("Follow This Problem on GitHub", destination: issue)
        }
        Text("Error reference: \(failure.userVisibleReferenceCode)")
          .font(.caption.monospaced())
          .foregroundStyle(.secondary)
          .textSelection(.enabled)
          .accessibilityLabel("Error reference")
          .accessibilityValue(failure.userVisibleReferenceCode)
        Text(
          "If you ask for help, share only the reference code. Never share a backup, a result, or "
            + "a screenshot of one."
        )
        .font(.callout)
        .foregroundStyle(.secondary)
        .multilineTextAlignment(.center)
        .frame(maxWidth: 540)
        if !troubleshootingReport.lines.isEmpty {
          RecoveryTroubleshootingView(
            report: troubleshootingReport,
            onCopy: onCopyTroubleshootingReport
          )
        }
        if canRevealOutput {
          Text(
            "Incomplete output is preserved. Reveal it before starting over if you need to "
              + "inspect or remove that run."
          )
          .font(.callout)
          .foregroundStyle(.secondary)
          .multilineTextAlignment(.center)
          .frame(maxWidth: 540)
        }
        ViewThatFits(in: .horizontal) {
          HStack(spacing: 12) {
            errorActionButtons
          }
          VStack(spacing: 8) {
            errorActionButtons
          }
        }
      }
      .frame(maxWidth: 560)
      .frame(maxWidth: .infinity)
      .padding(.vertical, 1)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .alert(item: $presentedError) { error in
      Alert(title: Text("Output unavailable"), message: Text(error.message))
    }
  }

  @ViewBuilder
  private var errorActionButtons: some View {
    if canRevealOutput {
      Button("Show Incomplete Recovery Folder") {
        do {
          try onRevealOutput()
        } catch {
          presentedError = PresentedError(message: safeMessage(for: error))
        }
      }
    }
    if let primaryActionTitle = recoveryPlan.primaryActionTitle {
      Button(primaryActionTitle, action: onPrimaryAction)
        .buttonStyle(.borderedProminent)
        .keyboardShortcut(.defaultAction)
    }
    Button("Start Over", action: onStartOver)
  }
}

@MainActor
struct RecoveryTroubleshootingView: View {
  let report: RecoveryTroubleshootingReport
  let onCopy: (RecoveryTroubleshootingReport) throws -> Void
  @State private var copiedReportText: String?
  @State private var presentedError: PresentedError?

  var body: some View {
    GroupBox {
      VStack(alignment: .leading, spacing: 10) {
        ScrollView {
          Text(report.lines.joined(separator: "\n"))
            .font(.caption.monospaced())
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxHeight: 140)
        HStack(spacing: 10) {
          Button("Copy Safe Diagnostics") {
            do {
              try onCopy(report)
              copiedReportText = report.text
              NSAccessibility.post(
                element: NSApp as Any,
                notification: .announcementRequested,
                userInfo: [
                  .announcement: "Safe diagnostics copied",
                  .priority: NSAccessibilityPriorityLevel.high.rawValue,
                ]
              )
            } catch {
              copiedReportText = nil
              presentedError = PresentedError(message: safeMessage(for: error))
            }
          }
          if copiedReportText == report.text {
            Label("Copied", systemImage: "checkmark")
              .font(.caption)
              .foregroundStyle(.secondary)
          }
        }
      }
    } label: {
      Label("Where recovery stopped", systemImage: "stethoscope")
    }
    .frame(maxWidth: 540)
    .alert(item: $presentedError) { error in
      Alert(title: Text("Copy unavailable"), message: Text(error.message))
    }
  }
}

func safeMessage(for error: Error) -> String {
  PrivacySafeErrorText.message(for: error)
}

private struct PhaseHeadingModifier: ViewModifier {
  @AccessibilityFocusState private var focused: Bool

  func body(content: Content) -> some View {
    content
      .accessibilityAddTraits(.isHeader)
      .accessibilityFocused($focused)
      .onAppear {
        Task { @MainActor in
          focused = true
        }
      }
  }
}

extension View {
  func phaseHeading() -> some View {
    modifier(PhaseHeadingModifier())
  }
}
