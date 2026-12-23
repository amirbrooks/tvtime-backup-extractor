import Darwin
import Foundation

/// One finished backup inside the folder that a person chose.
///
/// These values are for the screen only. They never go into diagnostics or a recovery package.
public struct BackupCandidate: Identifiable, Equatable, Sendable {
  public enum AppPresence: Equatable, Sendable {
    case listed
    case notListed
    case unknown
  }

  /// What the backup says about itself. Recovery refuses the last two, so they are tried last.
  public enum Readiness: Equatable, Sendable {
    case ready
    case unknown
    case notEncrypted
    case unfinished

    public var canBeRead: Bool { self == .ready || self == .unknown }
  }

  public let url: URL
  public let deviceName: String?
  public let backedUpAt: Date?
  public let tvTime: AppPresence
  public let readiness: Readiness

  public var id: URL { url }

  public init(
    url: URL,
    deviceName: String?,
    backedUpAt: Date?,
    tvTime: AppPresence,
    readiness: Readiness = .unknown
  ) {
    self.url = url
    self.deviceName = deviceName
    self.backedUpAt = backedUpAt
    self.tvTime = tvTime
    self.readiness = readiness
  }
}

/// Finds backups and says which one to try first.
///
/// The app list in `Info.plist` is a hint. Recovery itself still checks the backup, so a missing or
/// unusual list never hides a backup from the person who owns it.
public enum BackupCatalog {
  static let tvTimeBundleIdentifier = "com.tozelabs.tvshowtime"
  static let maximumInfoBytes = 64 * 1024 * 1024
  static let maximumBackups = 200

  /// Returns the chosen folder when it is a backup, or the backups directly inside it, best first.
  public static func backups(at chosen: URL) throws -> [BackupCandidate] {
    let folder = chosen.standardizedFileURL
    guard isOrdinaryDirectory(folder) else {
      return []
    }
    if isBackup(folder) {
      return [candidate(at: folder)]
    }
    let children = try FileManager.default.contentsOfDirectory(
      at: folder,
      includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
      options: [.skipsHiddenFiles]
    )
    let found = children.filter(isBackup).prefix(maximumBackups).map {
      candidate(at: $0.standardizedFileURL)
    }
    return sorted(found)
  }

  static func sorted(_ candidates: [BackupCandidate]) -> [BackupCandidate] {
    candidates.sorted { left, right in
      if left.readiness.canBeRead != right.readiness.canBeRead {
        return left.readiness.canBeRead
      }
      let leftRank = rank(left.tvTime)
      let rightRank = rank(right.tvTime)
      if leftRank != rightRank {
        return leftRank < rightRank
      }
      let leftDate = left.backedUpAt ?? .distantPast
      let rightDate = right.backedUpAt ?? .distantPast
      if leftDate != rightDate {
        return leftDate > rightDate
      }
      return left.url.path < right.url.path
    }
  }

  private static func rank(_ presence: BackupCandidate.AppPresence) -> Int {
    switch presence {
    case .listed: 0
    case .unknown: 1
    case .notListed: 2
    }
  }

  private static func readiness(of url: URL) -> BackupCandidate.Readiness {
    let encrypted = propertyList(named: "Manifest.plist", in: url)?["IsEncrypted"] as? Bool
    if encrypted == false {
      return .notEncrypted
    }
    let state = propertyList(named: "Status.plist", in: url)?["SnapshotState"] as? String
    if let state, state.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() != "finished" {
      return .unfinished
    }
    return encrypted == nil || state == nil ? .unknown : .ready
  }

  private static func candidate(at url: URL) -> BackupCandidate {
    let readiness = Self.readiness(of: url)
    guard let information = propertyList(named: "Info.plist", in: url) else {
      return BackupCandidate(
        url: url,
        deviceName: nil,
        backedUpAt: nil,
        tvTime: .unknown,
        readiness: readiness
      )
    }
    let presence: BackupCandidate.AppPresence
    if let applications = information["Installed Applications"] as? [String] {
      presence = applications.contains(tvTimeBundleIdentifier) ? .listed : .notListed
    } else {
      presence = .unknown
    }
    return BackupCandidate(
      url: url,
      deviceName: displayName(information["Device Name"] as? String),
      backedUpAt: information["Last Backup Date"] as? Date,
      tvTime: presence,
      readiness: readiness
    )
  }

  private static func displayName(_ value: String?) -> String? {
    guard let value else {
      return nil
    }
    let visible = value.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
    let name = String(String.UnicodeScalarView(visible))
      .trimmingCharacters(in: .whitespacesAndNewlines)
    return name.isEmpty ? nil : String(name.prefix(80))
  }

  private static func propertyList(named name: String, in backup: URL) -> [String: Any]? {
    let file = backup.appendingPathComponent(name, isDirectory: false)
    guard let payload = readBoundedRegularFile(file, maximumBytes: maximumInfoBytes) else {
      return nil
    }
    let value = try? PropertyListSerialization.propertyList(from: payload, format: nil)
    return value as? [String: Any]
  }

  private static func readBoundedRegularFile(_ url: URL, maximumBytes: Int) -> Data? {
    let descriptor = url.withUnsafeFileSystemRepresentation { path -> Int32 in
      guard let path else { return -1 }
      return Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    }
    guard descriptor >= 0 else {
      return nil
    }
    defer { Darwin.close(descriptor) }
    var fileStat = stat()
    guard Darwin.fstat(descriptor, &fileStat) == 0 else {
      return nil
    }
    guard (fileStat.st_mode & S_IFMT) == S_IFREG else {
      return nil
    }
    guard fileStat.st_size > 0, fileStat.st_size <= Int64(maximumBytes) else {
      return nil
    }
    var payload = Data()
    payload.reserveCapacity(Int(fileStat.st_size))
    var buffer = [UInt8](repeating: 0, count: 64 * 1024)
    while true {
      let count = buffer.withUnsafeMutableBytes { pointer -> Int in
        guard let base = pointer.baseAddress else { return -1 }
        return Darwin.read(descriptor, base, pointer.count)
      }
      if count < 0 {
        if errno == EINTR {
          continue
        }
        return nil
      }
      if count == 0 {
        break
      }
      if payload.count + count > maximumBytes {
        return nil
      }
      payload.append(contentsOf: buffer.prefix(count))
    }
    return payload.isEmpty ? nil : payload
  }

  private static func isOrdinaryDirectory(_ url: URL) -> Bool {
    guard
      let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
    else {
      return false
    }
    return values.isDirectory == true && values.isSymbolicLink != true
  }

  private static func isBackup(_ url: URL) -> Bool {
    guard isOrdinaryDirectory(url) else {
      return false
    }
    return ["Manifest.plist", "Manifest.db"].allSatisfy {
      isRegularFile(url.appendingPathComponent($0, isDirectory: false))
    }
  }

  private static func isRegularFile(_ url: URL) -> Bool {
    guard
      let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
    else {
      return false
    }
    return values.isRegularFile == true && values.isSymbolicLink != true
  }
}
