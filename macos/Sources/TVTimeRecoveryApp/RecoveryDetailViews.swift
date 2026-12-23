import Charts
import SwiftUI
import TVTimeRecoveryCore

private struct RecoveryChartMetric: Identifiable {
  let label: String
  let value: Int

  var id: String { label }
}

/// Every count and check from a completed recovery, for people who want to see them.
@MainActor
struct RecoveryDetailsView: View {
  let summary: any RecoveryResultSummary
  let isBackup: Bool

  var body: some View {
    VStack(alignment: .leading, spacing: 18) {
      VStack(alignment: .leading, spacing: 12) {
        Label("Recovery package verified", systemImage: "checkmark.shield.fill")
          .font(.headline)
          .foregroundStyle(.green)
        Text(
          isBackup
            ? "This screen appears only after the app reopens the completed package from disk "
              + "and validates it. Keep the original encrypted backup until you have reviewed "
              + "the recovered titles."
            : "This screen appears only after the app reopens the completed package from disk "
              + "and validates it. Keep your original files until you have reviewed the "
              + "recovered titles."
        )
        .font(.callout)
        .foregroundStyle(.secondary)
        Grid(alignment: .leading, horizontalSpacing: 24, verticalSpacing: 9) {
          verificationRow(
            isBackup ? "Selected backup data" : "Selected source data",
            "Unchanged during extraction"
          )
          verificationRow("Completion markers", "Complete and consistent")
          verificationRow("Copied files", "Sizes and hashes match the inventory")
          verificationRow("Report package", "Sealed artifacts match the completion record")
        }
      }
      .padding(16)
      .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))

      if hasRecoveredRecords {
        VStack(alignment: .leading, spacing: 12) {
          Label("Recovered data overview", systemImage: "chart.bar.xaxis")
            .font(.headline)
          Text(
            "This chart contains aggregate counts only. Open a private report to "
              + "view recovered names and titles."
          )
          .font(.callout)
          .foregroundStyle(.secondary)
          Text(
            "Series counts are recovered cache records, not necessarily distinct named "
              + "titles. The private reports provide the canonical and named-title views."
          )
          .font(.caption)
          .foregroundStyle(.secondary)

          Chart(chartMetrics) { metric in
            BarMark(
              x: .value("Recovered count", metric.value),
              y: .value("Category", metric.label)
            )
            .foregroundStyle(Color.accentColor.gradient)
            .cornerRadius(4)
            .annotation(position: .trailing, alignment: .leading) {
              Text(metric.value.formatted())
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            }
          }
          .chartXScale(domain: 0...chartUpperBound)
          .chartXAxis {
            AxisMarks(position: .bottom, values: .automatic(desiredCount: 5)) {
              AxisGridLine()
              AxisTick()
              AxisValueLabel()
            }
          }
          .frame(height: 260)
          .accessibilityHidden(true)
        }
        .padding(16)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
      } else {
        VStack(alignment: .leading, spacing: 8) {
          Label("No supported TV Time records were found", systemImage: "text.magnifyingglass")
            .font(.headline)
          Text(
            isBackup
              ? "The selected TV Time files were copied successfully, but this backup "
                + "did not contain supported library, favorite, episode, or watch-event "
                + "records. Open the reports to review the recovered tables and diagnostics."
              : "The selected TV Time files were copied successfully, but this source "
                + "did not contain supported library, favorite, episode, or watch-event "
                + "records. Open the reports to review the recovered tables and diagnostics."
          )
          .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
        .padding(16)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
      }

      Grid(alignment: .leading, horizontalSpacing: 28, verticalSpacing: 10) {
        resultRow("Recovered series records", summary.analysis.seriesLibrary)
        resultRow("Movie records total", summary.analysis.movieCount)
        resultRow("Watched movies", summary.analysis.watchedMovies)
        resultRow("Saved movies", summary.analysis.movieWatchlist)
        resultRow("Favorite shows", summary.analysis.favoriteShows)
        resultRow("Favorite movies", summary.analysis.favoriteMovies)
        resultRow("Watch events", summary.analysis.watchEvents)
        resultRow(
          "Watch events matched to titles",
          summary.analysis.watchEventsWithTitles,
          suffix: " of \(summary.analysis.watchEvents.formatted())"
        )
        resultRow(
          "Watch events without cached titles",
          summary.analysis.watchEventsWithoutTitles,
          suffix: " of \(summary.analysis.watchEvents.formatted())"
        )
        resultRow("Cached episodes", summary.analysis.episodeCacheUnique)
        resultRow(
          "Files copied",
          summary.extraction.filesExtracted,
          suffix: " of \(summary.extraction.filesExpected.formatted())"
        )
        resultRow("Byte-count differences", summary.extraction.sizeDiscrepancyCount)
      }
      .padding(16)
      .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))

      VStack(alignment: .leading, spacing: 10) {
        Label("Recovered media references", systemImage: "photo.on.rectangle.angled")
          .font(.headline)
        Grid(alignment: .leading, horizontalSpacing: 28, verticalSpacing: 10) {
          resultRow("Image references", summary.report.imageCacheReferences)
          resultRow("Trailer references", summary.report.trailerReferences)
          resultRow("Media URLs", summary.report.mediaURLs)
        }
        Text(
          "These are private aggregate counts. Open a report to inspect the sanitized "
            + "reference tables."
        )
        .font(.callout)
        .foregroundStyle(.secondary)
      }
      .padding(16)
      .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))

      if summary.extraction.sizeDiscrepancyCount > 0 {
        VStack(alignment: .leading, spacing: 7) {
          Label(
            "\(summary.extraction.sizeDiscrepancyCount.formatted()) byte-count "
              + "differences recorded",
            systemImage: "exclamationmark.triangle"
          )
          .font(.headline)
          Text(
            "All expected selected files were copied. These differences are kept as "
              + "explicit salvage notes; review the Copy-size differences section in a "
              + "private report."
          )
          .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
        .padding(16)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
      }
    }
  }

  private var chartMetrics: [RecoveryChartMetric] {
    [
      RecoveryChartMetric(label: "Series records", value: summary.analysis.seriesLibrary),
      RecoveryChartMetric(label: "Watched movies", value: summary.analysis.watchedMovies),
      RecoveryChartMetric(label: "Saved movies", value: summary.analysis.movieWatchlist),
      RecoveryChartMetric(label: "Favorite shows", value: summary.analysis.favoriteShows),
      RecoveryChartMetric(label: "Favorite movies", value: summary.analysis.favoriteMovies),
      RecoveryChartMetric(label: "Watch events", value: summary.analysis.watchEvents),
      RecoveryChartMetric(label: "Cached episodes", value: summary.analysis.episodeCacheUnique),
    ]
  }

  private var hasRecoveredRecords: Bool {
    summary.analysis.hasRecoveredRecords
  }

  private var chartUpperBound: Int {
    let maximum = max(0, chartMetrics.map(\.value).max() ?? 0)
    guard maximum > 0 else {
      return 1
    }
    let padding = max(1, maximum / 7)
    let (upperBound, overflow) = maximum.addingReportingOverflow(padding)
    return overflow ? Int.max : upperBound
  }

  @ViewBuilder
  private func resultRow(_ label: String, _ value: Int, suffix: String = "") -> some View {
    GridRow {
      Text(label)
        .foregroundStyle(.secondary)
      Text(value.formatted() + suffix)
        .fontWeight(.medium)
        .monospacedDigit()
    }
    .accessibilityElement(children: .combine)
    .accessibilityLabel(label)
    .accessibilityValue(value.formatted() + suffix)
  }

  @ViewBuilder
  private func verificationRow(_ label: String, _ value: String) -> some View {
    GridRow {
      Text(label)
        .foregroundStyle(.secondary)
      Label(value, systemImage: "checkmark.circle.fill")
        .fontWeight(.medium)
        .foregroundStyle(.primary)
    }
    .accessibilityElement(children: .combine)
    .accessibilityLabel(label)
    .accessibilityValue(value)
  }
}
