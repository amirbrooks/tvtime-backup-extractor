import Foundation
import Testing

@testable import TVTimeRecoveryCore

@Suite("Privacy-safe recovery diagnostics")
struct RecoveryDiagnosticsTests {
  @Test
  func testEveryRecoveryFailureCodeHasAnExplicitDiagnosticTag() {
    let expected: [(String, RecoveryDiagnosticFailure)] = [
      ("invalid_input", .invalidInput),
      ("backup_unencrypted", .backupUnencrypted),
      ("backup_unfinished", .backupUnfinished),
      ("app_data_missing", .appDataMissing),
      ("source_changed", .sourceChanged),
      ("unsupported_schema", .unsupportedSchema),
      ("unsupported_schema_table", .unsupportedSchemaTable),
      ("unsupported_schema_columns", .unsupportedSchemaColumns),
      ("unsupported_schema_values", .unsupportedSchemaValues),
      ("unsupported_schema_text", .unsupportedSchemaText),
      ("unsupported_schema_size", .unsupportedSchemaSize),
      ("unsupported_schema_complexity", .unsupportedSchemaComplexity),
      ("unsupported_schema_output_size", .unsupportedSchemaOutputSize),
      ("unsupported_schema_accounts", .unsupportedSchemaAccounts),
      ("unsupported_schema_unreadable", .unsupportedSchemaUnreadable),
      ("unsupported_schema_error_replies", .unsupportedSchemaErrorReplies),
      ("unsupported_schema_unknown_data", .unsupportedSchemaUnknownData),
      ("unsupported_schema_unknown_url_cache", .unsupportedSchemaUnknownUrlCache),
      ("unsupported_schema_report", .unsupportedSchemaReport),
      ("insufficient_space", .insufficientSpace),
      ("output_exists", .outputExists),
      ("unsafe_path", .unsafePath),
      ("destination_unencrypted", .destinationUnencrypted),
      ("backup_password_rejected", .backupPasswordRejected),
      ("preflight_cancelled", .preflightCancelled),
      ("cancelled", .cancelled),
      ("partial_extraction", .partialExtraction),
      ("recovery_failed", .recoveryFailed),
      ("local_helper_error", .localHelperError),
      ("output_validation_failed", .outputValidationFailed),
    ]

    for (code, diagnostic) in expected {
      expectEqual(RecoveryDiagnosticFailure(recoveryFailureCode: code), diagnostic, code)
    }
  }

  @Test
  func testUnknownFailureCodesFailClosed() {
    for unsafe in [
      "future_failure_2",
      "/Users/example/Library/Application Support/MobileSync/Backup/private",
      "password=do-not-log",
      "A Show Title",
      "backup_unencrypted\nprivate-data",
      String(repeating: "x", count: 10_000),
    ] {
      expectEqual(
        RecoveryDiagnosticFailure(recoveryFailureCode: unsafe),
        .unrecognizedFailure
      )
    }
  }

  @Test
  func testTypedLocalErrorsMapWithoutTheirDescriptions() {
    expectEqual(
      RecoveryDiagnosticFailure(error: HelperClientError.helperUnavailable),
      .helperUnavailable
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: HelperClientError.communicationFailed),
      .helperCommunicationFailed
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: EncryptedDestinationValidationError.identityNotConfirmed),
      .unsafePath
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: SensitiveSyntheticError()),
      .unrecognizedFailure
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: RecoveryOutputValidationError.invalidSummary),
      .validationInvalidSummary
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: RecoveryOutputValidationError.missingArtifact),
      .validationMissingArtifact
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: RecoveryOutputValidationError.unsafeArtifact),
      .validationUnsafeArtifact
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: RecoveryOutputValidationError.insecurePermissions),
      .validationInsecurePermissions
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: RecoveryOutputValidationError.unreadableCompletionMarker),
      .validationUnreadableMarker
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: RecoveryOutputValidationError.incompleteOutput),
      .validationIncompleteOutput
    )
    expectEqual(
      RecoveryDiagnosticFailure(error: RecoveryOutputValidationError.artifactIntegrityFailure),
      .validationArtifactIntegrity
    )
  }

  @Test
  func testEveryPublishedValueIsBoundedProtocolText() {
    let values =
      RecoveryDiagnosticOperation.allDiagnosticRawValues
      + RecoveryDiagnosticMilestone.allDiagnosticRawValues
      + RecoveryDiagnosticFailure.allDiagnosticRawValues
    for value in values {
      expectTrue(value.count <= 64, value)
      expectTrue(
        value.unicodeScalars.allSatisfy { scalar in
          scalar.isASCII
            && ((scalar.value >= 97 && scalar.value <= 122)
              || (scalar.value >= 48 && scalar.value <= 57)
              || scalar.value == 95)
        },
        value
      )
    }
  }

  @Test @MainActor
  func testTroubleshootingReportContainsOnlyBoundedFixedVocabulary() {
    let diagnostics = UnifiedRecoveryDiagnostics(
      subsystem: "com.example.synthetic",
      category: "SyntheticDiagnostics"
    )
    diagnostics.record(.milestone(.recovery, .requested))
    diagnostics.record(.failure(.recovery, .helperCommunicationFailed))

    let report = diagnostics.troubleshootingReport
    expectEqual(
      report.lines,
      [
        "operation=recovery event=requested",
        "operation=recovery event=failed reason=helper_communication_failed",
      ]
    )
    expectEqual(
      report.text,
      "TV Time Backup Extractor safe diagnostics\n"
        + "operation=recovery event=requested\n"
        + "operation=recovery event=failed reason=helper_communication_failed"
    )
  }

  @Test @MainActor
  func testTroubleshootingTrailIsBoundedAndResetForANewAttempt() {
    let diagnostics = UnifiedRecoveryDiagnostics(
      subsystem: "com.example.synthetic",
      category: "SyntheticDiagnostics"
    )
    for _ in 0..<20 {
      diagnostics.record(.milestone(.validation, .started))
    }
    expectEqual(diagnostics.troubleshootingReport.lines.count, 16)

    diagnostics.beginAttempt()
    expectTrue(diagnostics.troubleshootingReport.lines.isEmpty)
    diagnostics.record(.failure(.backupPicker, .pickerInvalidDirectory))
    expectEqual(
      diagnostics.troubleshootingReport.lines,
      ["operation=backup_picker event=failed reason=picker_invalid_directory"]
    )
  }

  @Test @MainActor
  func testCommittedSourceReplacesCancelledPickerTrail() {
    let diagnostics = UnifiedRecoveryDiagnostics(
      subsystem: "com.example.synthetic",
      category: "SyntheticDiagnostics"
    )
    diagnostics.record(.milestone(.backupPicker, .pickerPresented))
    diagnostics.record(.milestone(.backupPicker, .pickerCancelled))

    diagnostics.beginSourceAttempt()

    expectEqual(
      diagnostics.troubleshootingReport.lines,
      ["operation=backup_picker event=backup_accepted"]
    )
  }
}

private struct SensitiveSyntheticError: LocalizedError {
  var errorDescription: String? {
    "Password do-not-log failed at /Users/example/private-backup for A Show Title"
  }
}

extension RecoveryDiagnosticOperation {
  fileprivate static let allDiagnosticRawValues = [
    Self.app, .backupPicker, .preflight, .recovery, .validation, .outputAccess,
  ].map(\.rawValue)
}

extension RecoveryDiagnosticMilestone {
  fileprivate static let allDiagnosticRawValues = [
    Self.appLaunched, .pickerPresented, .pickerCancelled, .backupAccepted,
    .privateStoragePrepared, .requested, .started, .completed, .cancellationRequested,
    .cancelled,
  ].map(\.rawValue)
}

extension RecoveryDiagnosticFailure {
  fileprivate static let allDiagnosticRawValues = [
    Self.invalidInput, .backupUnencrypted, .backupUnfinished, .appDataMissing, .sourceChanged,
    .unsupportedSchema,
    .unsupportedSchemaTable,
    .unsupportedSchemaColumns,
    .unsupportedSchemaValues,
    .unsupportedSchemaText,
    .unsupportedSchemaSize,
    .unsupportedSchemaComplexity,
    .unsupportedSchemaOutputSize,
    .unsupportedSchemaAccounts,
    .unsupportedSchemaUnreadable,
    .unsupportedSchemaErrorReplies,
    .unsupportedSchemaUnknownData,
    .unsupportedSchemaUnknownUrlCache,
    .unsupportedSchemaReport,
    .insufficientSpace, .outputExists, .unsafePath,
    .destinationUnencrypted, .backupPasswordRejected, .preflightCancelled, .cancelled,
    .partialExtraction, .recoveryFailed, .localHelperError, .outputValidationFailed,
    .validationInvalidSummary, .validationMissingArtifact, .validationUnsafeArtifact,
    .validationInsecurePermissions, .validationUnreadableMarker, .validationIncompleteOutput,
    .validationArtifactIntegrity,
    .helperUnavailable, .helperBusy, .invalidFrame, .helperLaunchFailed,
    .helperCommunicationFailed, .invalidEventStream, .incompatibleProtocol,
    .helperExitedUnexpectedly, .destinationChanged, .pickerInvalidBackup,
    .pickerMultipleBackups, .pickerInvalidDirectory, .pickerUnreadableDirectory,
    .outputUnavailable, .privateStorageUnavailable, .unrecognizedFailure,
  ].map(\.rawValue)
}
