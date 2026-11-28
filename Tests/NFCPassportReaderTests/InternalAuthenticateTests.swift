//
//  InternalAuthenticateTests.swift
//  NFCPassportReaderTests
//
//  INTERNAL AUTHENTICATE (Active Authentication) in extended mode: Le = 65535, so a compliant chip answers
//  the shorter signature with the warning 62 82 instead of 90 00 (seen on Czech eID cards, RSA-2048 AA key).
//

import XCTest
import CoreNFC

@testable import NFCPassportReader

final class InternalAuthenticateTests: XCTestCase {

    /// 256 placeholder bytes – the shape of an RSA-2048 signature, no real data.
    private let signature = Data(repeating: 0x00, count: 256)

    func testExtendedModeAcceptsEndOfDataWarning() async throws {
        let tag = CannedISO7816Tag(response: signature, sw1: 0x62, sw2: 0x82)
        let reader = TagReader(tag: tag)

        let response = try await reader.doInternalAuthentication(challenge: [UInt8](repeating: 0x11, count: 8), useExtendedMode: true)

        XCTAssertEqual(response.data.count, 256)
        XCTAssertEqual(response.sw1, 0x62)
        XCTAssertEqual(response.sw2, 0x82)
        XCTAssertEqual(tag.lastAPDU?.expectedResponseLength, 65535)
    }

    func testShortModeStillRejectsEndOfDataWarning() async throws {
        let tag = CannedISO7816Tag(response: signature, sw1: 0x62, sw2: 0x82)
        let reader = TagReader(tag: tag)

        do {
            _ = try await reader.doInternalAuthentication(challenge: [UInt8](repeating: 0x11, count: 8), useExtendedMode: false)
            XCTFail("62 82 must stay an error outside extended mode")
        } catch NFCPassportReaderError.ResponseError(_, let sw1, let sw2) {
            XCTAssertEqual(sw1, 0x62)
            XCTAssertEqual(sw2, 0x82)
        }
    }

    func testEndOfDataWarningWithoutDataIsStillAnError() async throws {
        let tag = CannedISO7816Tag(response: Data(), sw1: 0x62, sw2: 0x82)
        let reader = TagReader(tag: tag)

        do {
            _ = try await reader.doInternalAuthentication(challenge: [UInt8](repeating: 0x11, count: 8), useExtendedMode: true)
            XCTFail("62 82 without data must stay an error")
        } catch NFCPassportReaderError.ResponseError(_, let sw1, let sw2) {
            XCTAssertEqual(sw1, 0x62)
            XCTAssertEqual(sw2, 0x82)
        }
    }
}

/// Answers every APDU with the same canned response (no secure messaging).
final class CannedISO7816Tag: NSObject, NFCISO7816Tag {
    private let response: Data
    private let sw1: UInt8
    private let sw2: UInt8
    private(set) var lastAPDU: NFCISO7816APDU?

    init(response: Data, sw1: UInt8, sw2: UInt8) {
        self.response = response
        self.sw1 = sw1
        self.sw2 = sw2
        super.init()
    }

    func sendCommand(apdu: NFCISO7816APDU, completionHandler: @escaping (Data, UInt8, UInt8, Error?) -> Void) {
        lastAPDU = apdu
        completionHandler(response, sw1, sw2, nil)
    }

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
