import Foundation
import Compression

/// Container kinds accepted by Esper's file import and Open-In pipeline.
public enum EsperImportedFileKind: Equatable, Sendable {
    case jpeg
    case mp4
    case zip
}

/// Typed fail-closed errors thrown when validating or extracting imported files and share archives.
public enum EsperImportError: Error, LocalizedError, Equatable {
    case fileNotFound
    case isDirectory
    case emptyFile
    case fileTooLarge(maxMegabytes: Int)
    case unsupportedHeic
    case unsupportedFileType
    case emptyArchive
    case multipleFilesInArchive
    case invalidArchive(String)

    public var errorDescription: String? {
        switch self {
        case .fileNotFound:
            return "This file could not be read."
        case .isDirectory:
            return "Folders aren’t supported. Choose a JPEG photo, MP4 video, or an Esper ZIP file."
        case .emptyFile:
            return "This file is empty."
        case .fileTooLarge(let maxMegabytes):
            return "This file is too large to verify (\(maxMegabytes) MB limit)."
        case .unsupportedHeic:
            return "HEIC photos aren’t supported. Esper verifies JPEG photos, MP4 videos, or Esper ZIP files."
        case .unsupportedFileType:
            return "Unsupported file type. Choose a JPEG photo, MP4 video, or an Esper ZIP file."
        case .emptyArchive:
            return "This ZIP file does not contain a supported photo or video."
        case .multipleFilesInArchive:
            return "This ZIP contains multiple files. Share one Esper photo or video per ZIP."
        case .invalidArchive:
            return "This ZIP file couldn’t be opened because it is damaged or unsupported."
        }
    }
}

/// Pure Swift IEEE 802.3 CRC-32 implementation (no `unsafe` pointers or external dependencies).
public enum EsperCRC32 {
    private static let table: [UInt32] = {
        (0..<256).map { i in
            var c = UInt32(i)
            for _ in 0..<8 {
                if (c & 1) != 0 {
                    c = 0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >>= 1
                }
            }
            return c
        }
    }()

    public static func initial() -> UInt32 {
        0xFFFF_FFFF
    }

    public static func update(_ crc: UInt32, data: Data) -> UInt32 {
        var value = crc
        for byte in data {
            let idx = Int((value ^ UInt32(byte)) & 0xFF)
            value = table[idx] ^ (value >> 8)
        }
        return value
    }

    public static func finalize(_ crc: UInt32) -> UInt32 {
        crc ^ 0xFFFF_FFFF
    }

    public static func compute(_ data: Data) -> UInt32 {
        finalize(update(initial(), data: data))
    }
}

/// Zero-dependency PKZIP writer (STORE, method 0) and fail-closed extractor (STORE + DEFLATE).
///
/// Esper records ~6 Mbps (`~46 MB/min`) video, so 2 hours is `~5.5 GB`. Because `verify_file`
/// in Rust currently reads the full file into memory, `maxImportBytes` is capped at `512 MiB`
/// (`~11 min` of footage) to avoid iOS Jetsam out-of-memory kills.
public enum EsperShareArchive {
    public static let maxImportBytes: UInt64 = 512 * 1024 * 1024
    public static let maxArchiveEntries: Int = 16
    private static let maxCentralDirectoryBytes: UInt64 = 1 * 1024 * 1024
    private static let chunkSize: Int = 64 * 1024

    private static let localFileHeaderSig: UInt32 = 0x0403_4B50
    private static let centralDirHeaderSig: UInt32 = 0x0201_4B50
    private static let endOfCentralDirSig: UInt32 = 0x0605_4B50
    private static let utf8Flag: UInt16 = 0x0800
    private static let encryptedFlag: UInt16 = 0x0001
    private static let unixRegularFileExternalAttr: UInt32 = 0o100644 << 16

    private struct CentralDirectoryEntry {
        let name: String
        let flags: UInt16
        let method: UInt16
        let crc32: UInt32
        let compressedSize: UInt32
        let uncompressedSize: UInt32
        let externalAttributes: UInt32
        let localHeaderOffset: UInt32
    }

    /// Generates a clean share filename such as `Esper_20261228_193000.jpg` or `.mp4`.
    public static func makeDisplayName(for mediaURL: URL, date: Date = Date()) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone.current
        formatter.dateFormat = "yyyyMMdd_HHmmss"
        let stamp = formatter.string(from: date)
        let ext = mediaURL.pathExtension.lowercased()
        let normalizedExt: String
        if ext == "jpg" || ext == "jpeg" {
            normalizedExt = "jpg"
        } else {
            normalizedExt = "mp4"
        }
        return "Esper_\(stamp).\(normalizedExt)"
    }

    /// Packages a single media file into a standard PKZIP archive (STORE method 0, exact CRC-32)
    /// directly at archive root with no extra wrapper directory.
    public static func createArchive(
        for mediaURL: URL,
        archiveEntryName: String? = nil,
        to zipURL: URL
    ) throws {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: mediaURL.path, isDirectory: &isDir) else {
            throw EsperImportError.fileNotFound
        }
        if isDir.boolValue {
            throw EsperImportError.isDirectory
        }
        let attrs = try fm.attributesOfItem(atPath: mediaURL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize > 0 else {
            throw EsperImportError.emptyFile
        }
        guard fileSize <= maxImportBytes, fileSize <= UInt64(UInt32.max) else {
            throw EsperImportError.fileTooLarge(maxMegabytes: Int(maxImportBytes / (1024 * 1024)))
        }

        let rawName = (archiveEntryName ?? mediaURL.lastPathComponent).trimmingCharacters(in: .whitespacesAndNewlines)
        let entryName = sanitizeArchiveEntryName(rawName.isEmpty ? makeDisplayName(for: mediaURL) : rawName)
        guard let nameData = entryName.data(using: .utf8), !nameData.isEmpty, nameData.count <= Int(UInt16.max) else {
            throw EsperImportError.invalidArchive("Invalid entry name")
        }

        // Pass 1: compute CRC-32 and exact byte count while streaming.
        let readHandle = try FileHandle(forReadingFrom: mediaURL)
        defer { try? readHandle.close() }
        var crc = EsperCRC32.initial()
        var countedSize: UInt64 = 0
        while true {
            let chunk = try readHandle.read(upToCount: chunkSize) ?? Data()
            if chunk.isEmpty { break }
            crc = EsperCRC32.update(crc, data: chunk)
            countedSize &+= UInt64(chunk.count)
            guard countedSize <= maxImportBytes else {
                throw EsperImportError.fileTooLarge(maxMegabytes: Int(maxImportBytes / (1024 * 1024)))
            }
        }
        guard countedSize == fileSize else {
            throw EsperImportError.invalidArchive("Source file changed while archiving")
        }
        let finalCRC = EsperCRC32.finalize(crc)
        let size32 = UInt32(fileSize)

        let dosStamp = makeDosDateTime(Date())

        // Pass 2: write Local File Header + stored payload + Central Directory + EOCD.
        if fm.fileExists(atPath: zipURL.path) {
            try fm.removeItem(at: zipURL)
        }
        var succeeded = false
        defer {
            if !succeeded {
                try? fm.removeItem(at: zipURL)
            }
        }
        fm.createFile(atPath: zipURL.path, contents: nil)
        let writeHandle = try FileHandle(forWritingTo: zipURL)
        defer { try? writeHandle.close() }

        var localHeader = Data(capacity: 30 + nameData.count)
        appendLE32(&localHeader, localFileHeaderSig)
        appendLE16(&localHeader, 20)                  // version needed (2.0)
        appendLE16(&localHeader, utf8Flag)            // general purpose bit flag
        appendLE16(&localHeader, 0)                   // compression method: STORE
        appendLE16(&localHeader, dosStamp.time)
        appendLE16(&localHeader, dosStamp.date)
        appendLE32(&localHeader, finalCRC)
        appendLE32(&localHeader, size32)
        appendLE32(&localHeader, size32)
        appendLE16(&localHeader, UInt16(nameData.count))
        appendLE16(&localHeader, 0)                   // extra field length
        localHeader.append(nameData)
        try writeHandle.write(contentsOf: localHeader)

        try readHandle.seek(toOffset: 0)
        while true {
            let chunk = try readHandle.read(upToCount: chunkSize) ?? Data()
            if chunk.isEmpty { break }
            try writeHandle.write(contentsOf: chunk)
        }

        let cdOffset = UInt32(localHeader.count) &+ size32

        var centralHeader = Data(capacity: 46 + nameData.count)
        appendLE32(&centralHeader, centralDirHeaderSig)
        appendLE16(&centralHeader, 0x0314)            // version made by: Unix + 2.0
        appendLE16(&centralHeader, 20)                // version needed: 2.0
        appendLE16(&centralHeader, utf8Flag)
        appendLE16(&centralHeader, 0)                 // compression method: STORE
        appendLE16(&centralHeader, dosStamp.time)
        appendLE16(&centralHeader, dosStamp.date)
        appendLE32(&centralHeader, finalCRC)
        appendLE32(&centralHeader, size32)
        appendLE32(&centralHeader, size32)
        appendLE16(&centralHeader, UInt16(nameData.count))
        appendLE16(&centralHeader, 0)                 // extra field length
        appendLE16(&centralHeader, 0)                 // file comment length
        appendLE16(&centralHeader, 0)                 // disk number start
        appendLE16(&centralHeader, 0)                 // internal file attributes
        appendLE32(&centralHeader, unixRegularFileExternalAttr)
        appendLE32(&centralHeader, 0)                 // local header offset
        centralHeader.append(nameData)
        try writeHandle.write(contentsOf: centralHeader)

        var eocd = Data(capacity: 22)
        appendLE32(&eocd, endOfCentralDirSig)
        appendLE16(&eocd, 0)                          // disk number
        appendLE16(&eocd, 0)                          // central dir start disk
        appendLE16(&eocd, 1)                          // entries on this disk
        appendLE16(&eocd, 1)                          // total entries
        appendLE32(&eocd, UInt32(centralHeader.count))
        appendLE32(&eocd, cdOffset)
        appendLE16(&eocd, 0)                          // comment length
        try writeHandle.write(contentsOf: eocd)

        EsperStorageManager.applySensitiveStorageAttributes(to: zipURL)
        succeeded = true
    }

    /// Extracted media file URL paired with its validated original archive entry filename.
    public struct ExtractedMedia: Equatable, Sendable {
        public let url: URL
        public let entryName: String

        public init(url: URL, entryName: String) {
            self.url = url
            self.entryName = entryName
        }
    }

    /// Extracts strictly one non-junk file from `zipURL` into `destinationDirectory` with strict
    /// fail-closed validation (STORE + DEFLATE, CRC-32, traversal/symlink/encryption/bomb guards).
    public static func extractSingleMedia(
        from zipURL: URL,
        to destinationDirectory: URL
    ) throws -> URL {
        try extractSingleMediaWithMetadata(from: zipURL, to: destinationDirectory).url
    }

    /// Extracts strictly one non-junk file from `zipURL` and preserves its original archive entry basename.
    public static func extractSingleMediaWithMetadata(
        from zipURL: URL,
        to destinationDirectory: URL
    ) throws -> ExtractedMedia {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: zipURL.path, isDirectory: &isDir) else {
            throw EsperImportError.fileNotFound
        }
        if isDir.boolValue {
            throw EsperImportError.isDirectory
        }
        let attrs = try fm.attributesOfItem(atPath: zipURL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize > 0 else {
            throw EsperImportError.emptyFile
        }
        guard fileSize <= maxImportBytes else {
            throw EsperImportError.fileTooLarge(maxMegabytes: Int(maxImportBytes / (1024 * 1024)))
        }
        guard fileSize >= 22 else {
            throw EsperImportError.invalidArchive("Archive shorter than EOCD")
        }

        let handle = try FileHandle(forReadingFrom: zipURL)
        defer { try? handle.close() }

        // Locate EOCD within the last min(fileSize, 65557) bytes.
        let tailLen = min(fileSize, 65557)
        let tailOffset = fileSize - tailLen
        try handle.seek(toOffset: tailOffset)
        let tailData = try handle.read(upToCount: Int(tailLen)) ?? Data()
        let tailBytes = [UInt8](tailData)

        var eocdIndex: Int?
        var scan = tailBytes.count - 22
        while scan >= 0 {
            if tailBytes[scan] == 0x50,
               tailBytes[scan + 1] == 0x4B,
               tailBytes[scan + 2] == 0x05,
               tailBytes[scan + 3] == 0x06 {
                let commentLen = Int(readLE16(tailBytes, at: scan + 20))
                if scan + 22 + commentLen == tailBytes.count {
                    eocdIndex = scan
                    break
                }
            }
            if scan == 0 { break }
            scan -= 1
        }
        guard let eocdPos = eocdIndex else {
            throw EsperImportError.invalidArchive("Missing EOCD")
        }

        let diskNumber = readLE16(tailBytes, at: eocdPos + 4)
        let cdDisk = readLE16(tailBytes, at: eocdPos + 6)
        let entriesOnDisk = readLE16(tailBytes, at: eocdPos + 8)
        let totalEntries = readLE16(tailBytes, at: eocdPos + 10)
        let cdSize = UInt64(readLE32(tailBytes, at: eocdPos + 12))
        let cdOffset = UInt64(readLE32(tailBytes, at: eocdPos + 16))

        guard diskNumber == 0, cdDisk == 0, entriesOnDisk == totalEntries else {
            throw EsperImportError.invalidArchive("Multi-disk ZIP unsupported")
        }
        if totalEntries == 0 {
            throw EsperImportError.emptyArchive
        }
        guard Int(totalEntries) <= maxArchiveEntries else {
            throw EsperImportError.invalidArchive("Too many archive entries")
        }
        guard cdSize <= maxCentralDirectoryBytes,
              cdOffset <= fileSize,
              cdSize <= fileSize - cdOffset else {
            throw EsperImportError.invalidArchive("Invalid central directory bounds")
        }

        try handle.seek(toOffset: cdOffset)
        let cdData = try handle.read(upToCount: Int(cdSize)) ?? Data()
        guard UInt64(cdData.count) == cdSize else {
            throw EsperImportError.invalidArchive("Truncated central directory")
        }
        let cdBytes = [UInt8](cdData)

        var offset = 0
        var candidates: [CentralDirectoryEntry] = []
        for _ in 0..<Int(totalEntries) {
            guard offset + 46 <= cdBytes.count else {
                throw EsperImportError.invalidArchive("Truncated central directory entry")
            }
            guard readLE32(cdBytes, at: offset) == centralDirHeaderSig else {
                throw EsperImportError.invalidArchive("Bad central directory signature")
            }
            let flags = readLE16(cdBytes, at: offset + 8)
            let method = readLE16(cdBytes, at: offset + 10)
            let crc32 = readLE32(cdBytes, at: offset + 16)
            let compSize = readLE32(cdBytes, at: offset + 20)
            let uncompSize = readLE32(cdBytes, at: offset + 24)
            let nameLen = Int(readLE16(cdBytes, at: offset + 28))
            let extraLen = Int(readLE16(cdBytes, at: offset + 30))
            let commentLen = Int(readLE16(cdBytes, at: offset + 32))
            let externalAttr = readLE32(cdBytes, at: offset + 38)
            let localOffset = readLE32(cdBytes, at: offset + 42)

            guard offset + 46 + nameLen + extraLen + commentLen <= cdBytes.count else {
                throw EsperImportError.invalidArchive("Truncated central directory metadata")
            }

            let nameSlice = Data(cdBytes[(offset + 46)..<(offset + 46 + nameLen)])
            guard let name = String(data: nameSlice, encoding: .utf8), !name.isEmpty else {
                throw EsperImportError.invalidArchive("Invalid UTF-8 entry name")
            }
            offset += 46 + nameLen + extraLen + commentLen

            // Reject unsafe paths before checking junk filters.
            if isUnsafeArchivePath(name) {
                throw EsperImportError.invalidArchive("Unsafe archive path")
            }
            // Reject encrypted entries.
            if (flags & encryptedFlag) != 0 {
                throw EsperImportError.invalidArchive("Encrypted ZIP unsupported")
            }
            // Reject symlinks.
            if ((externalAttr >> 16) & 0o170000) == 0o120000 {
                throw EsperImportError.invalidArchive("Symlink entry unsupported")
            }

            // Skip directory entries and macOS metadata junk.
            if name.hasSuffix("/") || isIgnoredMacOSJunk(name) {
                continue
            }

            guard method == 0 || method == 8 else {
                throw EsperImportError.invalidArchive("Unsupported compression method \(method)")
            }
            guard UInt64(uncompSize) <= maxImportBytes, UInt64(compSize) <= maxImportBytes else {
                throw EsperImportError.fileTooLarge(maxMegabytes: Int(maxImportBytes / (1024 * 1024)))
            }

            candidates.append(
                CentralDirectoryEntry(
                    name: name,
                    flags: flags,
                    method: method,
                    crc32: crc32,
                    compressedSize: compSize,
                    uncompressedSize: uncompSize,
                    externalAttributes: externalAttr,
                    localHeaderOffset: localOffset
                )
            )
        }

        guard !candidates.isEmpty else {
            throw EsperImportError.emptyArchive
        }
        guard candidates.count == 1 else {
            throw EsperImportError.multipleFilesInArchive
        }

        let entry = candidates[0]
        let localOffset64 = UInt64(entry.localHeaderOffset)
        guard localOffset64 <= fileSize, fileSize - localOffset64 >= 30 else {
            throw EsperImportError.invalidArchive("Local file header out of bounds")
        }
        try handle.seek(toOffset: localOffset64)
        let lfhData = try handle.read(upToCount: 30) ?? Data()
        guard lfhData.count == 30 else {
            throw EsperImportError.invalidArchive("Truncated local file header")
        }
        let lfhBytes = [UInt8](lfhData)
        guard readLE32(lfhBytes, at: 0) == localFileHeaderSig else {
            throw EsperImportError.invalidArchive("Bad local file header signature")
        }
        let localNameLen = UInt64(readLE16(lfhBytes, at: 26))
        let localExtraLen = UInt64(readLE16(lfhBytes, at: 28))
        let (hdrEnd, ovf1) = localOffset64.addingReportingOverflow(30 + localNameLen)
        guard !ovf1 else {
            throw EsperImportError.invalidArchive("Header offset overflow")
        }
        let (dataOffset, ovf2) = hdrEnd.addingReportingOverflow(localExtraLen)
        guard !ovf2 else {
            throw EsperImportError.invalidArchive("Data offset overflow")
        }
        let compSize64 = UInt64(entry.compressedSize)
        guard dataOffset <= fileSize, compSize64 <= fileSize - dataOffset else {
            throw EsperImportError.invalidArchive("Compressed payload out of bounds")
        }

        try fm.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)
        let extractedURL = destinationDirectory.appendingPathComponent("extract_\(UUID().uuidString).bin")
        var succeeded = false
        defer {
            if !succeeded {
                try? fm.removeItem(at: extractedURL)
            }
        }

        fm.createFile(atPath: extractedURL.path, contents: nil)
        let outHandle = try FileHandle(forWritingTo: extractedURL)
        defer { try? outHandle.close() }

        try handle.seek(toOffset: dataOffset)
        var crc = EsperCRC32.initial()
        var totalWritten: UInt64 = 0
        var remaining = compSize64

        if entry.method == 0 {
            while remaining > 0 {
                let toRead = Int(min(remaining, UInt64(chunkSize)))
                let chunk = try handle.read(upToCount: toRead) ?? Data()
                guard !chunk.isEmpty else {
                    throw EsperImportError.invalidArchive("Unexpected EOF in stored entry")
                }
                remaining -= UInt64(chunk.count)
                totalWritten &+= UInt64(chunk.count)
                guard totalWritten <= maxImportBytes else {
                    throw EsperImportError.fileTooLarge(maxMegabytes: Int(maxImportBytes / (1024 * 1024)))
                }
                crc = EsperCRC32.update(crc, data: chunk)
                try outHandle.write(contentsOf: chunk)
            }
        } else {
            var writeFailure: Error?
            let maxAllowed = min(maxImportBytes, UInt64(entry.uncompressedSize))
            let filter = try OutputFilter(.decompress, using: .zlib) { outputChunk in
                guard writeFailure == nil, let chunk = outputChunk, !chunk.isEmpty else { return }
                totalWritten &+= UInt64(chunk.count)
                if totalWritten > maxAllowed {
                    if totalWritten > maxImportBytes {
                        writeFailure = EsperImportError.fileTooLarge(
                            maxMegabytes: Int(maxImportBytes / (1024 * 1024))
                        )
                    } else {
                        writeFailure = EsperImportError.invalidArchive("Uncompressed size exceeds header")
                    }
                    return
                }
                crc = EsperCRC32.update(crc, data: chunk)
                do {
                    try outHandle.write(contentsOf: chunk)
                } catch {
                    writeFailure = error
                }
            }

            while remaining > 0 {
                let toRead = Int(min(remaining, UInt64(chunkSize)))
                let chunk = try handle.read(upToCount: toRead) ?? Data()
                guard !chunk.isEmpty else {
                    throw EsperImportError.invalidArchive("Unexpected EOF in deflated entry")
                }
                remaining -= UInt64(chunk.count)
                do {
                    try filter.write(chunk)
                } catch {
                    throw EsperImportError.invalidArchive("Decompression failed")
                }
                if let err = writeFailure {
                    throw err
                }
            }
            do {
                try filter.finalize()
            } catch {
                throw EsperImportError.invalidArchive("Decompression finalize failed")
            }
            if let err = writeFailure {
                throw err
            }
        }

        guard totalWritten == UInt64(entry.uncompressedSize) else {
            throw EsperImportError.invalidArchive("Uncompressed size mismatch")
        }
        guard EsperCRC32.finalize(crc) == entry.crc32 else {
            throw EsperImportError.invalidArchive("CRC-32 mismatch")
        }

        EsperStorageManager.applySensitiveStorageAttributes(to: extractedURL)
        succeeded = true
        return ExtractedMedia(
            url: extractedURL,
            entryName: sanitizeArchiveEntryName(entry.name)
        )
    }

    // MARK: - Helpers

    private static func sanitizeArchiveEntryName(_ raw: String) -> String {
        let leaf = (raw as NSString).lastPathComponent
        let cleaned = leaf.replacingOccurrences(of: "\\", with: "_").replacingOccurrences(of: "/", with: "_")
        return cleaned.isEmpty ? "Esper_Media.bin" : cleaned
    }

    private static func isUnsafeArchivePath(_ name: String) -> Bool {
        if name.hasPrefix("/") || name.contains("\\") || name.contains("\0") {
            return true
        }
        if name.count >= 2 {
            let chars = Array(name)
            if chars[1] == ":" { return true }
        }
        let parts = name.split(separator: "/", omittingEmptySubsequences: false)
        for part in parts where part == ".." || part == "." {
            return true
        }
        return false
    }

    private static func isIgnoredMacOSJunk(_ name: String) -> Bool {
        if name.hasPrefix("__MACOSX/") { return true }
        let base = (name as NSString).lastPathComponent
        if base == ".DS_Store" || base.hasPrefix("._") { return true }
        return false
    }

    private static func makeDosDateTime(_ date: Date) -> (time: UInt16, date: UInt16) {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone.current
        let comps = cal.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        let year = max(1980, min(2107, comps.year ?? 2026))
        let month = max(1, min(12, comps.month ?? 1))
        let day = max(1, min(31, comps.day ?? 1))
        let hour = max(0, min(23, comps.hour ?? 0))
        let minute = max(0, min(59, comps.minute ?? 0))
        let second = max(0, min(59, comps.second ?? 0))
        let dosTime = UInt16((hour << 11) | (minute << 5) | (second / 2))
        let dosDate = UInt16(((year - 1980) << 9) | (month << 5) | day)
        return (dosTime, dosDate)
    }

    private static func appendLE16(_ data: inout Data, _ value: UInt16) {
        let le = value.littleEndian
        withUnsafeBytes(of: le) { data.append(contentsOf: $0) }
    }

    private static func appendLE32(_ data: inout Data, _ value: UInt32) {
        let le = value.littleEndian
        withUnsafeBytes(of: le) { data.append(contentsOf: $0) }
    }

    private static func readLE16(_ bytes: [UInt8], at index: Int) -> UInt16 {
        UInt16(bytes[index]) | (UInt16(bytes[index + 1]) << 8)
    }

    private static func readLE32(_ bytes: [UInt8], at index: Int) -> UInt32 {
        UInt32(bytes[index])
            | (UInt32(bytes[index + 1]) << 8)
            | (UInt32(bytes[index + 2]) << 16)
            | (UInt32(bytes[index + 3]) << 24)
    }
}

/// Fail-closed 4-layer file validator preparing imported Files / Open-In items for verification.
public enum EsperImportValidator {
    private static let disallowedFtypBrands: Set<String> = [
        "heic", "heix", "hevc", "hevx", "heim", "heis", "hevm", "hevs",
        "mif1", "msf1", "avif", "avis"
    ]

    /// Detects the container format strictly from magic bytes (never trusting file extensions).
    public static func detectContainerKind(at url: URL) throws -> EsperImportedFileKind {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let header = try handle.read(upToCount: 12) ?? Data()
        if header.isEmpty {
            throw EsperImportError.emptyFile
        }
        let b = [UInt8](header)

        // JPEG: FF D8 FF
        if b.count >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF {
            return .jpeg
        }
        // ZIP local header: PK\x03\x04
        if b.count >= 4 && b[0] == 0x50 && b[1] == 0x4B && b[2] == 0x03 && b[3] == 0x04 {
            return .zip
        }
        // Empty ZIP EOCD: PK\x05\x06
        if b.count >= 4 && b[0] == 0x50 && b[1] == 0x4B && b[2] == 0x05 && b[3] == 0x06 {
            throw EsperImportError.emptyArchive
        }
        // ISO BMFF: bytes 4..7 == "ftyp"
        if b.count >= 12 && b[4] == 0x66 && b[5] == 0x74 && b[6] == 0x79 && b[7] == 0x70 {
            let brand = String(bytes: b[8..<12], encoding: .ascii)?.lowercased() ?? ""
            if disallowedFtypBrands.contains(brand) {
                throw EsperImportError.unsupportedHeic
            }
            return .mp4
        }

        throw EsperImportError.unsupportedFileType
    }

    /// Validated local media URL paired with its sanitized original filename for display.
    public struct PreparedImport: Equatable, Sendable {
        public let url: URL
        public let originalDisplayName: String

        public init(url: URL, originalDisplayName: String) {
            self.url = url
            self.originalDisplayName = originalDisplayName
        }
    }

    /// Sanitizes an incoming filename for UI display (strips path components, control characters,
    /// and internal staging names, capping length to 120 characters).
    public static func sanitizedDisplayFilename(_ rawName: String, fallbackIsPhoto: Bool) -> String {
        let leaf = (rawName as NSString).lastPathComponent
        let filteredScalars = leaf.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0) }
        var cleaned = String(String.UnicodeScalarView(filteredScalars))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = cleaned.lowercased()
        let fallback = fallbackIsPhoto ? "Shared Photo" : "Shared Video"
        if cleaned.isEmpty
            || lower.hasPrefix("verified_")
            || lower.hasPrefix("import_")
            || lower.hasPrefix("extract_") {
            return fallback
        }
        if cleaned.count > 120 {
            cleaned = String(cleaned.prefix(120))
        }
        return cleaned
    }

    /// Validates, safely copies, extracts (if `.zip`), re-validates magic bytes, and normalizes
    /// extension to `.jpg` or `.mp4` inside `directory`. Deletes temp files on any failure.
    public static func prepareForVerification(sourceURL: URL, into directory: URL) throws -> URL {
        try prepareForVerificationWithMetadata(sourceURL: sourceURL, into: directory).url
    }

    /// Same fail-closed import pipeline as `prepareForVerification`, preserving the sanitized original filename.
    public static func prepareForVerificationWithMetadata(sourceURL: URL, into directory: URL) throws -> PreparedImport {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: sourceURL.path, isDirectory: &isDir) else {
            throw EsperImportError.fileNotFound
        }
        if isDir.boolValue {
            throw EsperImportError.isDirectory
        }
        let attrs = try fm.attributesOfItem(atPath: sourceURL.path)
        if (attrs[.type] as? FileAttributeType) == .typeSymbolicLink {
            throw EsperImportError.unsupportedFileType
        }
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize > 0 else {
            throw EsperImportError.emptyFile
        }
        guard fileSize <= EsperShareArchive.maxImportBytes else {
            throw EsperImportError.fileTooLarge(
                maxMegabytes: Int(EsperShareArchive.maxImportBytes / (1024 * 1024))
            )
        }

        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        EsperStorageManager.applySensitiveStorageAttributes(to: directory)

        let stagedURL = directory.appendingPathComponent("import_\(UUID().uuidString).bin")
        var keepStaged = false
        var extractedURL: URL?
        defer {
            if !keepStaged {
                try? fm.removeItem(at: stagedURL)
            }
            if let extURL = extractedURL {
                try? fm.removeItem(at: extURL)
            }
        }

        try fm.copyItem(at: sourceURL, to: stagedURL)
        EsperStorageManager.applySensitiveStorageAttributes(to: stagedURL)

        let topKind = try detectContainerKind(at: stagedURL)
        let mediaSourceURL: URL
        let mediaKind: EsperImportedFileKind
        let rawDisplayName: String

        if topKind == .zip {
            let unpacked = try EsperShareArchive.extractSingleMediaWithMetadata(from: stagedURL, to: directory)
            extractedURL = unpacked.url
            let innerKind = try detectContainerKind(at: unpacked.url)
            guard innerKind == .jpeg || innerKind == .mp4 else {
                throw EsperImportError.unsupportedFileType
            }
            mediaSourceURL = unpacked.url
            mediaKind = innerKind
            let innerExt = (innerKind == .jpeg) ? "jpg" : "mp4"
            rawDisplayName = unpacked.entryName.isEmpty
                ? "\(sourceURL.deletingPathExtension().lastPathComponent).\(innerExt)"
                : unpacked.entryName
        } else {
            mediaSourceURL = stagedURL
            mediaKind = topKind
            rawDisplayName = sourceURL.lastPathComponent
        }

        let targetExt = (mediaKind == .jpeg) ? "jpg" : "mp4"
        let normalizedURL = directory.appendingPathComponent("verified_\(UUID().uuidString).\(targetExt)")
        try fm.moveItem(at: mediaSourceURL, to: normalizedURL)
        if topKind == .zip {
            extractedURL = nil
        } else {
            keepStaged = true
        }
        EsperStorageManager.applySensitiveStorageAttributes(to: normalizedURL)
        let displayName = sanitizedDisplayFilename(rawDisplayName, fallbackIsPhoto: mediaKind == .jpeg)
        return PreparedImport(url: normalizedURL, originalDisplayName: displayName)
    }
}

/// Minimal recipient verification instructions and activity-type routing for iOS Share Sheet exports.
public enum EsperShareMessage {
    public static let onlineVerifierURLString = "https://esper-project.github.io/EsperCam/#verify-file"

    public static let verificationInstructions = """
    Verify this Esper capture:
    1. iPhone: tap Share → Esper
    2. Online: unzip at \(onlineVerifierURLString)
    """

    /// Returns `false` for file-only / system targets that should receive only the raw media
    /// file (or would otherwise write an extra `.txt` file or fail to drop cleanly).
    public static func shouldAttachCaption(forActivityTypeRawValue rawValue: String?) -> Bool {
        guard let rawValue, !rawValue.isEmpty else { return true }
        if rawValue == "com.apple.UIKit.activity.AirDrop"
            || rawValue == "com.apple.UIKit.activity.SaveToCameraRoll"
            || rawValue == "com.apple.UIKit.activity.CopyToPasteboard"
            || rawValue == "com.apple.UIKit.activity.Print"
            || rawValue == "com.apple.UIKit.activity.AssignToContact"
        {
            return false
        }
        if rawValue.contains("SaveToFiles") || rawValue.contains("AddToiCloudDrive") {
            return false
        }
        return true
    }
}
