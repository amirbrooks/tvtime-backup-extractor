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
    apps: [String]?
  ) throws -> URL {
    let backup = root.appendingPathComponent(name, isDirectory: true)
    try FileManager.default.createDirectory(at: backup, withIntermediateDirectories: false)
    for file in ["Manifest.plist", "Manifest.db"] {
      try Data("synthetic".utf8).write(to: backup.appendingPathComponent(file))
    }
    var information: [String: Any] = [
      "Device Name": "Synthetic Phone",
      "Last Backup Date": Date(timeIntervalSince1970: day * 86_400),
    ]
    information["Installed Applications"] = apps
    let payload = try PropertyListSerialization.data(
      fromPropertyList: information,
      format: .xml,
      options: 0
    )
    try payload.write(to: backup.appendingPathComponent("Info.plist"))
    return backup
  }
}
