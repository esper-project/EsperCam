import Foundation

/// Self-contained uncompressed (STORE) ZIP writer with standard IEEE CRC-32.
enum ZipWriter {
    private struct Entry {
        let archivePath: String
        let fileURL: URL
    }

    private struct CentralRecord {
        let nameData: Data
        let crc: UInt32
        let size: UInt32
        let localOffset: UInt32
    }

    private static let crc32Table: [UInt32] = (0..<256).map { idx in
        var c = UInt32(idx)
        for _ in 0..<8 {
            c = (c & 1) != 0 ? (0xEDB8_8320 ^ (c >> 1)) : (c >> 1)
        }
        return c
    }

    private static func ieeeCrc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for b in data {
            crc = crc32Table[Int((crc ^ UInt32(b)) & 0xFF)] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }

    private static func appendLE16(_ value: UInt16, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private static func appendLE32(_ value: UInt32, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    static func writeZip(fromSessionDir sessionDir: URL, to zipURL: URL) throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: zipURL.path) {
            try fm.removeItem(at: zipURL)
        }
        fm.createFile(atPath: zipURL.path, contents: nil)
        let fh = try FileHandle(forWritingTo: zipURL)
        defer { try? fh.close() }

        let sessionName = sessionDir.lastPathComponent
        var entries: [Entry] = []
        if let enumerator = fm.enumerator(
            at: sessionDir,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        ) {
            let urls = enumerator.allObjects.compactMap { $0 as? URL }
                .sorted { $0.path < $1.path }
            for url in urls {
                let isRegular = (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) ?? false
                guard isRegular else { continue }
                let rel = url.path.replacingOccurrences(of: sessionDir.path + "/", with: "")
                entries.append(Entry(archivePath: "\(sessionName)/\(rel)", fileURL: url))
            }
        }

        var centralRecords: [CentralRecord] = []
        var offset: UInt64 = 0

        for entry in entries {
            let payload = try Data(contentsOf: entry.fileURL, options: .mappedIfSafe)
            let nameData = Data(entry.archivePath.utf8)
            let crc = ieeeCrc32(payload)
            let size = UInt32(clamping: payload.count)
            let localOffset = UInt32(clamping: offset)

            var header = Data()
            appendLE32(0x0403_4B50, to: &header)
            appendLE16(20, to: &header) // version needed
            appendLE16(0, to: &header)  // flags
            appendLE16(0, to: &header)  // STORE
            appendLE16(0, to: &header)
            appendLE16(0, to: &header)
            appendLE32(crc, to: &header)
            appendLE32(size, to: &header)
            appendLE32(size, to: &header)
            appendLE16(UInt16(clamping: nameData.count), to: &header)
            appendLE16(0, to: &header)
            header.append(nameData)

            try fh.write(contentsOf: header)
            try fh.write(contentsOf: payload)
            offset += UInt64(header.count) + UInt64(payload.count)

            centralRecords.append(
                CentralRecord(nameData: nameData, crc: crc, size: size, localOffset: localOffset)
            )
        }

        let cdOffset = UInt32(clamping: offset)
        var cdData = Data()
        for rec in centralRecords {
            appendLE32(0x0201_4B50, to: &cdData)
            appendLE16(20, to: &cdData)
            appendLE16(20, to: &cdData)
            appendLE16(0, to: &cdData)
            appendLE16(0, to: &cdData)
            appendLE16(0, to: &cdData)
            appendLE16(0, to: &cdData)
            appendLE32(rec.crc, to: &cdData)
            appendLE32(rec.size, to: &cdData)
            appendLE32(rec.size, to: &cdData)
            appendLE16(UInt16(clamping: rec.nameData.count), to: &cdData)
            appendLE16(0, to: &cdData)
            appendLE16(0, to: &cdData)
            appendLE16(0, to: &cdData)
            appendLE16(0, to: &cdData)
            appendLE32(0, to: &cdData)
            appendLE32(rec.localOffset, to: &cdData)
            cdData.append(rec.nameData)
        }

        var eocd = Data()
        let count = UInt16(clamping: centralRecords.count)
        appendLE32(0x0605_4B50, to: &eocd)
        appendLE16(0, to: &eocd)
        appendLE16(0, to: &eocd)
        appendLE16(count, to: &eocd)
        appendLE16(count, to: &eocd)
        appendLE32(UInt32(clamping: cdData.count), to: &eocd)
        appendLE32(cdOffset, to: &eocd)
        appendLE16(0, to: &eocd)

        try fh.write(contentsOf: cdData)
        try fh.write(contentsOf: eocd)
        try fh.synchronize()
    }
}
