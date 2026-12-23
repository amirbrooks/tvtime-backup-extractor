import Foundation
import Testing

@testable import TVTimeRecoveryCore

@Suite
struct BackupCatalogTests {
  @Test
  func testAChosenBackupIsReturnedByItself() throws {
    let root = try makeRoot()
    defer { try? FileManager.default.removeItem(at: root) }
    let backup = try makeBackup("synthetic-one", in: root, apps: ["com.tozelabs.tvshowtime"])

    let found = try BackupCatalog.backups(at: backup)

    expectEqual(found.count, 1)
    expectEqual(found.first?.url, backup.standardizedFileURL)
    expectEqual(found.first?.tvTime, .listed)
    expectEqual(found.first?.deviceName, "Synthetic Phone")
  }

  @Test
  func testNewestBackupWithTheAppComesFirst() throws {
    let root = try makeRoot()
    defer { try? FileManager.default.removeItem(at: root) }
    let app = "com.tozelabs.tvshowtime"
    _ = try makeBackup("newest-without", in: root, day: 9, apps: ["org.example.other"])
    _ = try makeBackup("older-with", in: root, day: 1, apps: [app])
    _ = try makeBackup("newer-with", in: root, day: 5, apps: [app])
    _ = try makeBackup("unlisted", in: root, day: 7, apps: nil)

    let names = try BackupCatalog.backups(at: root).map(\.url.lastPathComponent)

    expectEqual(names, ["newer-with", "older-with", "unlisted", "newest-without"])
  }

  @Test
  func testBackupsThatCannotBeReadComeLast() throws {
    let root = try makeRoot()
    defer { try? FileManager.default.removeItem(at: root) }
    let app = "com.tozelabs.tvshowtime"
    _ = try makeBackup("unencrypted", in: root, day: 9, apps: [app], encrypted: false)
    _ = try makeBackup("interrupted", in: root, day: 8, apps: [app], state: "uploading")
    _ = try makeBackup("complete", in: root, day: 2, apps: [app], encrypted: true)
    _ = try makeBackup("without-app", in: root, day: 1, apps: [], encrypted: true)

    let found = try BackupCatalog.backups(at: root)

    expectEqual(
      found.map(\.url.lastPathComponent),
      ["complete", "without-app", "unencrypted", "interrupted"]
    )
    expectEqual(found.map(\.readiness), [.ready, .ready, .notEncrypted, .unfinished])
  }

  @Test
  func testAnUnreadableAppListNeverHidesABackup() throws {
    let root = try makeRoot()
    defer { try? FileManager.default.removeItem(at: root) }
    let backup = try makeBackup("synthetic-one", in: root, apps: nil)
    try Data("not a property list".utf8).write(to: backup.appendingPathComponent("Info.plist"))

    let found = try BackupCatalog.backups(at: root)

    expectEqual(found.count, 1)
    expectEqual(found.first?.tvTime, .unknown)
    expectEqual(found.first?.deviceName, nil)
  }

  @Test
  func testOrdinaryFoldersAndLinksAreIgnored() throws {
    let root = try makeRoot()
    defer { try? FileManager.default.removeItem(at: root) }
    let outside = try makeRoot()
    defer { try? FileManager.default.removeItem(at: outside) }
    let target = try makeBackup("synthetic-target", in: outside, apps: nil)
    try FileManager.default.createDirectory(
      at: root.appendingPathComponent("ordinary", isDirectory: true),
      withIntermediateDirectories: false
    )
    try FileManager.default.createSymbolicLink(
      at: root.appendingPathComponent("linked"),
      withDestinationURL: target
    )

    let found = try BackupCatalog.backups(at: root)

    expectTrue(found.isEmpty)

    let linkedParent = outside.appendingPathComponent("linked-parent")
    try FileManager.default.createSymbolicLink(at: linkedParent, withDestinationURL: outside)
    let linkedFound = try BackupCatalog.backups(at: linkedParent)
    expectTrue(linkedFound.isEmpty)
  }

  private func makeRoot() throws -> URL {
    let root = FileManager.default.temporaryDirectory
      .appendingPathComponent("tvtime-catalog-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
    return root
  }

  private func makeBackup(
    _ name: String,
    in root: URL,
    day: Double = 1,
    apps: [String]?,
    encrypted: Bool = true,
    state: String = "finished"
  ) throws -> URL {
    let backup = root.appendingPathComponent(name, isDirectory: true)
    try FileManager.default.createDirectory(at: backup, withIntermediateDirectories: false)
    try Data("synthetic".utf8).write(to: backup.appendingPathComponent("Manifest.db"))
    try writePropertyList(["IsEncrypted": encrypted], to: "Manifest.plist", in: backup)
    try writePropertyList(["SnapshotState": state], to: "Status.plist", in: backup)
    var information: [String: Any] = [
      "Device Name": "Synthetic Phone",
      "Last Backup Date": Date(timeIntervalSince1970: day * 86_400),
    ]
    information["Installed Applications"] = apps
    try writePropertyList(information, to: "Info.plist", in: backup)
    return backup
  }

  private func writePropertyList(_ value: [String: Any], to name: String, in backup: URL) throws {
    let payload = try PropertyListSerialization.data(
      fromPropertyList: value,
      format: .xml,
      options: 0
    )
    try payload.write(to: backup.appendingPathComponent(name))
  }
}
