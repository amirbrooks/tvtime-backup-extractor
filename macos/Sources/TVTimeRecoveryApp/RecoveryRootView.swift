import SwiftUI
import TVTimeRecoveryCore

@MainActor
struct RecoveryRootView: View {
  let session: RecoverySession
  let folderPicker: FolderPicker
  let workspaceActions: WorkspaceActions
  let recoveryStore: AppManagedRecoveryStore
  let diagnostics: UnifiedRecoveryDiagnostics
  @State private var page = StartPage.start
  @State private var foundBackups: [BackupCandidate] = []
  @State private var presentedError: PresentedError?

  var body: some View {
    Group {
      switch session.phase {
      case .chooseBackup, .chooseDestination:
        startStep
      case .preflighting(let progress):
        RecoveryProgressView(
          title: "Checking your backup",
          progress: progress,
          showsSteps: false,
          cancelTitle: "Cancel Check",
          onCancel: session.cancel
        )
      case .confirm(let summary):
        FoundBackupView(
          summary: summary,
          selected: foundBackups.first { $0.url == session.backupDirectory },
          others: foundBackups.filter { $0.url != session.backupDirectory },
          onStart: session.startRecovery,
          onChoose: use,
          onChooseFolder: findBackup,
          onBack: startOver
        )
        .id(session.backupDirectory)
      case .running(let progress):
        RecoveryProgressView(
          title: "Getting your shows back",
          progress: progress,
          showsSteps: true,
          cancelTitle: "Cancel Recovery",
          onCancel: session.cancel
        )
      case .validating(let progress):
        RecoveryProgressView(
          title: "Getting your shows back",
          progress: progress,
          showsSteps: true,
          cancelTitle: "Cancel Verification",
          onCancel: session.cancel
        )
      case .cancelling:
        CancellingView()
      case .completed(let summary):
        RecoveryResultView(
          summary: summary,
          hasVisualReport: session.visualReportURL != nil,
          hasPDFReport: session.pdfReportURL != nil,
          onOpenVisualReport: openVisualReport,
          onOpenPDFReport: openPDFReport,
          onOpenMarkdown: openMarkdown,
          onShowTrackerFile: showTrackerFile,
          onReveal: revealOutput,
          onStartAgain: startOver
        )
      case .acquisitionCompleted(let summary):
        RecoveryResultView(
          summary: summary,
          hasVisualReport: session.visualReportURL != nil,
          hasPDFReport: session.pdfReportURL != nil,
          onOpenVisualReport: openVisualReport,
          onOpenPDFReport: openPDFReport,
          onOpenMarkdown: openMarkdown,
          onShowTrackerFile: showTrackerFile,
          onReveal: revealOutput,
          onStartAgain: startOver
        )
      case .failed(let failure):
        RecoveryErrorView(
          failure: failure,
          troubleshootingReport: diagnostics.troubleshootingReport,
          onPrimaryAction: session.recoverFromFailure,
          onStartOver: startOver,
          canRevealOutput: hasExistingOutput,
          onRevealOutput: revealOutput,
          onCopyTroubleshootingReport: workspaceActions.copyTroubleshootingReport
        )
      }
    }
    .padding(32)
    .alert(item: $presentedError) { error in
      Alert(title: Text("That didn't work"), message: Text(error.message))
    }
    .alert(
      cancellationPromptTitle,
      isPresented: cancellationPromptPresented
    ) {
      Button(isValidating ? "Continue Verification" : "Continue Recovery", role: .cancel) {
        session.continueRecovery()
      }
      .keyboardShortcut(.defaultAction)
      Button(cancellationConfirmTitle, role: .destructive) {
        session.confirmCancellation()
      }
    } message: {
      Text(
        "Cancelling preserves the current output for review, but it cannot be trusted as a "
          + "verified recovery package or reused. A future attempt must use a fresh output "
          + "folder."
      )
    }
  }

  @ViewBuilder
  private var startStep: some View {
    switch page {
    case .start:
      StartView(
        onFind: findBackup,
        onHelp: { page = .help($0) },
        onOtherSource: { page = .otherSource($0) },
        onShowRecoveries: showRecoveries
      )
    case .help(let topic):
      HelpView(
        topic: topic,
        onLookAgain: findBackup,
        onOpenTopic: { page = .help($0) },
        onClose: { page = .start }
      )
    case .otherSource(let kind):
      otherSourceStep(kind)
    }
  }

  private func otherSourceStep(_ acquisitionKind: AcquisitionSourceKind) -> some View {
    VStack(alignment: .leading, spacing: 12) {
      Button("Back") { page = .start }
        .keyboardShortcut(.cancelAction)
      AcquisitionStepView(sourceKind: acquisitionKind) {
        diagnostics.beginAttempt()
        return try await folderPicker.chooseAcquisitionSource(kind: acquisitionKind)
      } onStart: { source, password, acknowledged in
        diagnostics.beginSourceAttempt()
        do {
          let destination = try recoveryStore.prepareDestination()
          diagnostics.record(.milestone(.recovery, .privateStoragePrepared))
          session.startAcquisition(
            sourceKind: acquisitionKind,
            sourceURL: source,
            appManagedDestinationParent: destination,
            sourcePassword: password,
            acknowledgeSensitiveOutput: acknowledged
          )
        } catch {
          diagnostics.record(.failure(.recovery, .privateStorageUnavailable))
          throw error
        }
      } troubleshootingReport: {
        diagnostics.troubleshootingReport
      } onCopyTroubleshootingReport: {
        try workspaceActions.copyTroubleshootingReport($0)
      }
      .id(acquisitionKind.rawValue)
    }
  }

  private func findBackup() {
    diagnostics.beginAttempt()
    Task {
      do {
        guard let backups = try await folderPicker.chooseBackup(), let best = backups.first else {
          return
        }
        foundBackups = backups
        use(best)
      } catch FolderPickerError.invalidBackup {
        // The folder opened, but nothing in it is a backup. Say how to get one.
        startOver()
        page = .help(.noBackup)
      } catch {
        presentedError = PresentedError(message: safeMessage(for: error))
      }
    }
  }

  private func use(_ backup: BackupCandidate) {
    page = .start
    diagnostics.record(.milestone(.backupPicker, .backupAccepted))
    do {
      let destination = try recoveryStore.prepareDestination()
      diagnostics.record(.milestone(.preflight, .privateStoragePrepared))
      session.selectBackup(backup.url, appManagedDestinationParent: destination)
    } catch {
      diagnostics.record(.failure(.preflight, .privateStorageUnavailable))
      presentedError = PresentedError(message: safeMessage(for: error))
    }
  }

  private func startOver() {
    page = .start
    foundBackups = []
    session.returnToBackupSelection()
  }

  private func showRecoveries() {
    diagnostics.beginAttempt()
    diagnostics.record(.milestone(.outputAccess, .requested))
    do {
      guard let destination = try recoveryStore.existingDestination() else {
        throw RootActionError.missingArtifact
      }
      try workspaceActions.revealOutput(destination)
    } catch {
      diagnostics.record(.failure(.outputAccess, .outputUnavailable))
      presentedError = PresentedError(message: safeMessage(for: error))
    }
  }

  private var cancellationPromptPresented: Binding<Bool> {
    Binding(
      get: { session.pendingCancellationPrompt != nil },
      set: { presented in
        if !presented, session.pendingCancellationPrompt != nil {
          session.continueRecovery()
        }
      }
    )
  }

  private var cancellationPromptTitle: String {
    let operation = isValidating ? "verification" : "recovery"
    return switch session.pendingCancellationPrompt?.origin {
    case .applicationQuit:
      "Cancel \(operation) and quit?"
    case .windowClose:
      "Cancel \(operation) and close this window?"
    case .cancelButton, nil:
      "Cancel \(operation)?"
    }
  }

  private var cancellationConfirmTitle: String {
    let operation = isValidating ? "Verification" : "Recovery"
    return switch session.pendingCancellationPrompt?.origin {
    case .applicationQuit:
      "Cancel \(operation) and Quit"
    case .windowClose:
      "Cancel \(operation) and Close"
    case .cancelButton, nil:
      "Cancel \(operation)"
    }
  }

  private var isValidating: Bool {
    if case .validating = session.phase {
      return true
    }
    return false
  }

  private func openVisualReport() throws {
    guard let report = session.visualReportURL, let output = session.outputDirectory else {
      throw RootActionError.missingArtifact
    }
    try workspaceActions.openReport(report, within: output)
  }

  private func showTrackerFile() throws {
    guard let file = session.trackerImportURL, let output = session.outputDirectory else {
      throw RootActionError.missingArtifact
    }
    try workspaceActions.revealFile(file, within: output)
  }

  private func openPDFReport() throws {
    guard let report = session.pdfReportURL, let output = session.outputDirectory else {
      throw RootActionError.missingArtifact
    }
    try workspaceActions.openReport(report, within: output)
  }

  private func openMarkdown() throws {
    guard let report = session.markdownReportURL, let output = session.outputDirectory else {
      throw RootActionError.missingArtifact
    }
    try workspaceActions.openReport(report, within: output)
  }

  private var hasExistingOutput: Bool {
    guard let output = session.outputDirectory else { return false }
    let values = try? output.resourceValues(forKeys: [
      .isDirectoryKey,
      .isSymbolicLinkKey,
    ])
    return values?.isDirectory == true && values?.isSymbolicLink != true
  }

  private func revealOutput() throws {
    guard let output = session.outputDirectory else {
      throw RootActionError.missingArtifact
    }
    try workspaceActions.revealOutput(output)
  }
}

private enum StartPage: Equatable {
  case start
  case help(HelpTopic)
  case otherSource(AcquisitionSourceKind)
}

private enum RootActionError: LocalizedError {
  case missingArtifact

  var errorDescription: String? {
    "The expected private recovery output is unavailable."
  }
}
