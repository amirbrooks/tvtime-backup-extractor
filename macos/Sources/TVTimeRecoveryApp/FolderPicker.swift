import AppKit
import Foundation
import TVTimeRecoveryCore

@MainActor
final class FolderPicker {
  private let diagnostics: any RecoveryDiagnosticsSink

  init(diagnostics: any RecoveryDiagnosticsSink) {
    self.diagnostics = diagnostics
  }

  /// Returns every backup in the chosen folder, best first, or nil when the panel is cancelled.
  func chooseBackup() async throws -> [BackupCandidate]? {
    diagnostics.record(.milestone(.backupPicker, .pickerPresented))
    let accountHome = try? AccountHomeDirectoryResolver.requireLocalAccountHome(
      FileManager.default.homeDirectory(forUser: NSUserName())
    )
    guard
      let selected = await chooseDirectory(
        title: "Find Your TV Time Data",
        message:
          "Press Open so the app can look for TV Time. It can read this folder, but it can't change it.",
        prompt: "Open",
        canCreateDirectories: false,
        preferredInitialDirectory: accountHome.map(standardBackupPickerDirectory),
        fallbackInitialDirectory: accountHome
          ?? URL(fileURLWithPath: "/Users", isDirectory: true)
      )
    else {
      diagnostics.record(.milestone(.backupPicker, .pickerCancelled))
      return nil
    }
    do {
      try validateDirectory(selected)
      return try await findBackups(at: selected)
    } catch {
      diagnostics.record(.failure(.backupPicker, diagnosticFailure(for: error)))
      throw error
    }
  }

  func chooseAcquisitionSource(kind: AcquisitionSourceKind) async throws -> URL? {
    diagnostics.record(.milestone(.backupPicker, .pickerPresented))
    let panel = NSOpenPanel()
    panel.title = "Choose a Private Local Recovery Source"
    panel.message = "Choose only a local source you control. Recovered content stays offline."
    panel.prompt = "Choose Source"
    panel.canChooseFiles = kind != .androidPreservedSnapshot
    panel.canChooseDirectories = kind == .androidPreservedSnapshot
    panel.allowsMultipleSelection = false
    panel.canCreateDirectories = false
    panel.resolvesAliases = true
    let selected = await withCheckedContinuation { continuation in
      panel.begin { response in
        continuation.resume(returning: response == .OK ? panel.url : nil)
      }
    }
    guard let selected else {
      diagnostics.record(.milestone(.backupPicker, .pickerCancelled))
      return nil
    }
    do {
      let keys: Set<URLResourceKey> =
        kind == .androidPreservedSnapshot
        ? [.isDirectoryKey, .isSymbolicLinkKey]
        : [.isRegularFileKey, .isSymbolicLinkKey]
      let values = try selected.resourceValues(forKeys: keys)
      guard values.isSymbolicLink != true else { throw FolderPickerError.invalidDirectory }
      if kind == .androidPreservedSnapshot {
        guard values.isDirectory == true else { throw FolderPickerError.invalidDirectory }
      } else {
        guard values.isRegularFile == true else { throw FolderPickerError.invalidDirectory }
      }
      return selected.standardizedFileURL
    } catch {
      diagnostics.record(.failure(.backupPicker, diagnosticFailure(for: error)))
      throw error
    }
  }

  private func chooseDirectory(
    title: String,
    message: String,
    prompt: String,
    canCreateDirectories: Bool,
    preferredInitialDirectory: URL?,
    fallbackInitialDirectory: URL
  ) async -> URL? {
    let panel = NSOpenPanel()
    panel.title = title
    panel.message = message
    panel.prompt = prompt
    panel.canChooseFiles = false
    panel.canChooseDirectories = true
    panel.allowsMultipleSelection = false
    panel.canCreateDirectories = canCreateDirectories
    panel.resolvesAliases = true
    panel.directoryURL = fallbackInitialDirectory
    if let preferredInitialDirectory {
      // Let the system-owned panel resolve sandbox-restricted locations. Pre-reading
      // them from the app can fail even though the user can grant access here.
      panel.directoryURL = preferredInitialDirectory
    }
    return await withCheckedContinuation { continuation in
      panel.begin { response in
        continuation.resume(returning: response == .OK ? panel.url : nil)
      }
    }
  }

  private func standardBackupPickerDirectory(accountHome: URL) -> URL {
    accountHome
      .appendingPathComponent("Library", isDirectory: true)
      .appendingPathComponent("Application Support", isDirectory: true)
      .appendingPathComponent("MobileSync", isDirectory: true)
      .appendingPathComponent("Backup", isDirectory: true)
  }

  private func validateDirectory(_ url: URL) throws {
    let values: URLResourceValues
    do {
      values = try url.resourceValues(forKeys: [
        .isDirectoryKey,
        .isSymbolicLinkKey,
      ])
    } catch {
      throw FolderPickerError.unreadableDirectory
    }
    guard values.isDirectory == true, values.isSymbolicLink != true else {
      throw FolderPickerError.invalidDirectory
    }
  }

  private func findBackups(at selected: URL) async throws -> [BackupCandidate] {
    let backups: [BackupCandidate]
    do {
      // An external drive can be slow, so keep the window responsive while it is read.
      backups = try await Task.detached(priority: .userInitiated) {
        try BackupCatalog.backups(at: selected)
      }.value
    } catch {
      throw FolderPickerError.unreadableDirectory
    }
    guard !backups.isEmpty else {
      throw FolderPickerError.invalidBackup
    }
    return backups
  }

  private func diagnosticFailure(for error: Error) -> RecoveryDiagnosticFailure {
    guard let pickerError = error as? FolderPickerError else {
      return .unrecognizedFailure
    }
    switch pickerError {
    case .invalidBackup:
      return .pickerInvalidBackup
    case .invalidDirectory:
      return .pickerInvalidDirectory
    case .unreadableDirectory:
      return .pickerUnreadableDirectory
    }
  }
}

enum FolderPickerError: LocalizedError {
  case invalidBackup
  case invalidDirectory
  case unreadableDirectory

  var errorDescription: String? {
    switch self {
    case .invalidBackup:
      "There's no iPhone or iPad backup in that folder."
    case .invalidDirectory:
      "The selected item is not a safe regular directory."
    case .unreadableDirectory:
      "macOS could not inspect that folder safely. Choose another regular local folder."
    }
  }
}
