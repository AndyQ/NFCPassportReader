//
//  ConnectionRecoveryTests.swift
//  NFCPassportReaderTests
//
//  Offline tests for connection recovery: which errors count as a dropped link, and TagReader carrying on
//  with a file from the offset it had reached once it has a new connection.
//

import XCTest
import CoreNFC
@testable import NFCPassportReader

final class ConnectionRecoveryTests: XCTestCase {

    func testLinkLossClassification() {
        XCTAssertTrue(isNFCLinkLoss(NFCReaderError(.readerTransceiveErrorTagResponseError)))
        XCTAssertTrue(isNFCLinkLoss(NFCReaderError(.readerTransceiveErrorTagConnectionLost)))
        XCTAssertTrue(isNFCLinkLoss(NFCReaderError(.readerTransceiveErrorTagNotConnected)))

        XCTAssertFalse(isNFCLinkLoss(NFCReaderError(.readerSessionInvalidationErrorUserCanceled)))
        XCTAssertFalse(isNFCLinkLoss(NFCReaderError(.readerSessionInvalidationErrorSessionTimeout)))
        XCTAssertFalse(isNFCLinkLoss(NFCPassportReaderError.ConnectionError))
        XCTAssertFalse(isNFCLinkLoss(NFCPassportReaderError.ResponseError("Security status not satisfied", 0x69, 0x82)))
    }

    /// The link drops part-way through a file. On the new connection the file is selected again and read
    /// from the offset already reached: no second header read, and the bytes come out whole.
    func testFileReadResumesFromOffsetAfterReconnect() async throws {
        let file = Self.makeFile(bodyLength: 300)        // 4-byte header + 300 bytes
        let first = ScriptedISO7816Tag(files: [[0x01, 0x02]: file], failAtCommand: 4)
        let tagReader = TagReader(tag: first)

        // Commands on the first tag: SELECT, header at 0, READ at 4, READ at 164 (fails).
        do {
            _ = try await tagReader.selectFileAndRead(tag: [0x01, 0x02])
            XCTFail("the read should have failed with a dropped link")
        } catch {
            XCTAssertTrue(isNFCLinkLoss(error), "\(error)")
        }
        XCTAssertEqual(first.readOffsets, [0, 4])

        let second = ScriptedISO7816Tag(files: [[0x01, 0x02]: file])
        tagReader.reconnected(to: second)
        let data = try await tagReader.selectFileAndRead(tag: [0x01, 0x02])

        XCTAssertEqual(data, file)
        XCTAssertEqual(second.selectedFiles, [[0x01, 0x02]])
        XCTAssertEqual(second.readOffsets, [164], "carries on from the offset reached, without re-reading the header")
    }

    /// Progress on one file isn't applied to another: a different file is read from the start.
    func testDifferentFileIsReadFromTheStart() async throws {
        let fileA = Self.makeFile(bodyLength: 300)
        let fileB = Self.makeFile(bodyLength: 20, fill: 0x42)
        let first = ScriptedISO7816Tag(files: [[0x01, 0x02]: fileA], failAtCommand: 3)
        let tagReader = TagReader(tag: first)
        _ = try? await tagReader.selectFileAndRead(tag: [0x01, 0x02])

        let second = ScriptedISO7816Tag(files: [[0x01, 0x02]: fileA, [0x01, 0x05]: fileB])
        tagReader.reconnected(to: second)
        let data = try await tagReader.selectFileAndRead(tag: [0x01, 0x05])

        XCTAssertEqual(data, fileB)
        XCTAssertEqual(second.readOffsets, [0, 4])
    }

    /// A completed file isn't resumed: reading it again starts from the header.
    func testCompletedFileIsReadAgainFromTheStart() async throws {
        let file = Self.makeFile(bodyLength: 50)
        let tag = ScriptedISO7816Tag(files: [[0x01, 0x02]: file])
        let tagReader = TagReader(tag: tag)
        _ = try await tagReader.selectFileAndRead(tag: [0x01, 0x02])
        _ = try await tagReader.selectFileAndRead(tag: [0x01, 0x02])
        XCTAssertEqual(tag.readOffsets, [0, 4, 0, 4])
    }

    func testReconnectedDiscardsSecureMessaging() {
        let tagReader = TagReader(tag: ScriptedISO7816Tag(files: [:]))
        tagReader.secureMessaging = SecureMessaging(ksenc: [UInt8](repeating: 1, count: 16), ksmac: [UInt8](repeating: 2, count: 16), ssc: [UInt8](repeating: 0, count: 8))
        tagReader.reconnected(to: ScriptedISO7816Tag(files: [:]))
        XCTAssertNil(tagReader.secureMessaging)
    }

    /// An elementary file: tag 0x75, a 3-byte length (0x82 hi lo) and `bodyLength` bytes.
    private static func makeFile(bodyLength: Int, fill: UInt8 = 0) -> [UInt8] {
        let body = (0..<bodyLength).map { fill == 0 ? UInt8($0 & 0xFF) : fill }
        return [0x75, 0x82, UInt8(bodyLength >> 8), UInt8(bodyLength & 0xFF)] + body
    }
}

/// A plain (no secure messaging) chip with a few elementary files: answers SELECT EF and READ BINARY, and
/// can fail one command as if the link dropped.
final class ScriptedISO7816Tag: NSObject, NFCISO7816Tag {
    private let files: [[UInt8]: [UInt8]]
    private let failAtCommand: Int?
    private var selected: [UInt8]?
    private var commands = 0

    private(set) var selectedFiles: [[UInt8]] = []
    private(set) var readOffsets: [Int] = []

    init(files: [[UInt8]: [UInt8]], failAtCommand: Int? = nil) {
        self.files = files
        self.failAtCommand = failAtCommand
        super.init()
    }

    func sendCommand(apdu: NFCISO7816APDU, completionHandler: @escaping (Data, UInt8, UInt8, Error?) -> Void) {
        commands += 1
        if commands == failAtCommand {
            completionHandler(Data(), 0, 0, NFCReaderError(.readerTransceiveErrorTagResponseError))
            return
        }
        switch apdu.instructionCode {
        case 0xA4:
            let id = [UInt8](apdu.data ?? Data())
            guard files[id] != nil else { completionHandler(Data(), 0x6A, 0x82, nil); return }
            selected = id
            selectedFiles.append(id)
            completionHandler(Data(), 0x90, 0x00, nil)
        case 0xB0:
            guard let id = selected, let file = files[id] else { completionHandler(Data(), 0x69, 0x86, nil); return }
            let offset = Int(apdu.p1Parameter) << 8 | Int(apdu.p2Parameter)
            readOffsets.append(offset)
            let end = min(offset + apdu.expectedResponseLength, file.count)
            completionHandler(Data(file[offset..<end]), 0x90, 0x00, nil)
        default:
            completionHandler(Data(), 0x6D, 0x00, nil)
        }
    }

    // MARK: Remaining NFCISO7816Tag / NFCTag / NFCNDEFTag requirements (unused by TagReader)

    var initialSelectedAID: String { "A0000002471001" }
    var identifier: Data { Data([0x08, 0x01, 0x02, 0x03]) }
    var historicalBytes: Data? { nil }
    var applicationData: Data? { nil }
    var proprietaryApplicationDataCoding: Bool { false }
    var supportsPACE: Bool { false }

    var type: __NFCTagType { .iso7816Compatible }
    weak var session: NFCReaderSessionProtocol? { nil }
    var isAvailable: Bool { true }
    func asNFCISO15693Tag() -> NFCISO15693Tag? { nil }
    func asNFCISO7816Tag() -> NFCISO7816Tag? { self }
    func asNFCFeliCaTag() -> NFCFeliCaTag? { nil }
    func asNFCMiFareTag() -> NFCMiFareTag? { nil }

    func queryNDEFStatus(completionHandler: @escaping (NFCNDEFStatus, Int, Error?) -> Void) { completionHandler(.notSupported, 0, nil) }
    func readNDEF(completionHandler: @escaping (NFCNDEFMessage?, Error?) -> Void) { completionHandler(nil, nil) }
    func writeNDEF(_ ndefMessage: NFCNDEFMessage, completionHandler: @escaping (Error?) -> Void) { completionHandler(nil) }
    func writeLock(completionHandler: @escaping (Error?) -> Void) { completionHandler(nil) }

    static var supportsSecureCoding: Bool { false }
    func encode(with coder: NSCoder) {}
    required init?(coder: NSCoder) { nil }
    func copy(with zone: NSZone? = nil) -> Any { self }
}
