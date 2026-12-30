//
//  ConnectionRecoveryLiveSimulatorTests.swift
//  NFCPassportReaderTests
//
//  End-to-end connection recovery against the PassportSim chip simulator: the link is dropped (DEBUG
//  simulateLinkLossAtCommands) at points spread across a whole read, and each read must reconnect, authenticate
//  again, finish, and pass Passive Authentication. Reconnecting opens a new apduServer connection, which gives a
//  fresh chip session, like a real chip that lost power.
//
//  Skipped unless PASSPORTSIM_PORT is set. To run:
//    (PassportSim)        ./gradlew :tools:apduServer
//    (NFCPassportReader)  TEST_RUNNER_PASSPORTSIM_PORT=9077 xcodebuild test -scheme NFCPassportReader \
//                           -destination 'platform=iOS Simulator,name=iPhone 17' \
//                           -only-testing:NFCPassportReaderTests/ConnectionRecoveryLiveSimulatorTests
//

import XCTest
import CoreNFC
@testable import NFCPassportReader

#if DEBUG
final class ConnectionRecoveryLiveSimulatorTests: XCTestCase {

    /// BAC only; BAC + Chip Authentication; PACE + Chip Authentication; PACE with the CAN.
    private let cases: [(preset: String, useCAN: Bool)] = [
        ("bac-photo", false), ("full", false), ("pace-full", false), ("pace-gm", true),
    ]

    /// Dropping the link at the first command, at the last, and at points between (so during authentication,
    /// Chip Authentication, and the start, middle and end of data groups) costs a reconnect, not the read.
    func testSingleDropAnywhereInTheReadRecovers() async throws {
        for (preset, useCAN) in cases {
            let commands = try await baseline(preset: preset, useCAN: useCAN).commands
            let dropPoints = Set([1, 2, commands / 5, commands / 3, commands / 2, (commands * 3) / 4, commands - 1, commands])
            for dropAt in dropPoints.sorted() where dropAt >= 1 {
                let result = try await read(preset: preset, useCAN: useCAN, dropAt: [dropAt])
                XCTAssertEqual(result.recoveries, 1, "\(preset) drop at \(dropAt)/\(commands)")
                assertVerified(result.passport, "\(preset) drop at \(dropAt)/\(commands)")
            }
        }
    }

    func testSeveralDropsInOneReadRecover() async throws {
        let commands = try await baseline(preset: "pace-full", useCAN: false).commands
        let result = try await read(preset: "pace-full", useCAN: false, dropAt: [commands / 4, commands / 2, (commands * 3) / 4])
        XCTAssertEqual(result.recoveries, 3)
        assertVerified(result.passport, "pace-full, three drops")
    }

    /// Chip Authentication done before the drop isn't redone, and is still reported as a success.
    func testChipAuthenticationStatusSurvivesRecovery() async throws {
        let commands = try await baseline(preset: "full", useCAN: false).commands
        let result = try await read(preset: "full", useCAN: false, dropAt: [(commands * 3) / 4])
        XCTAssertEqual(result.recoveries, 1)
        XCTAssertEqual(result.passport.chipAuthenticationStatus, .success)
    }

    func testRecoveryOffFailsAsBefore() async throws {
        let commands = try await baseline(preset: "pace-gm", useCAN: false).commands
        do {
            _ = try await read(preset: "pace-gm", useCAN: false, dropAt: [commands / 2], attempts: 0)
            XCTFail("the read should fail with recovery off")
        } catch {
            XCTAssertTrue(isNFCLinkLoss(error), "\(error)")
        }
    }

    /// Each recovery drops again on its first command: after the allowed number of attempts, the read fails.
    func testGivesUpAfterTheAllowedAttempts() async throws {
        let commands = try await baseline(preset: "bac-photo", useCAN: false).commands
        let start = commands / 2
        do {
            _ = try await read(preset: "bac-photo", useCAN: false, dropAt: [start, start + 1, start + 2], attempts: 2)
            XCTFail("the read should fail once its two attempts are used")
        } catch {
            XCTAssertTrue(isNFCLinkLoss(error), "\(error)")
        }
    }

    func testDropWithoutAWayToReconnectFails() async throws {
        let commands = try await baseline(preset: "bac-photo", useCAN: false).commands
        do {
            _ = try await read(preset: "bac-photo", useCAN: false, dropAt: [commands / 2], canReconnect: false)
            XCTFail("the read should fail without a reconnect closure")
        } catch {
            XCTAssertTrue(isNFCLinkLoss(error), "\(error)")
        }
    }

    // MARK: Helpers

    private func assertVerified(_ passport: NFCPassportModel, _ message: String) {
        XCTAssertFalse(passport.documentNumber.isEmpty, message)
        XCTAssertTrue(passport.documentSigningCertificateVerified, "\(message): SOD signature \(passport.verificationErrors)")
        XCTAssertTrue(passport.passportDataNotTampered, "\(message): DG hashes \(passport.verificationErrors)")
    }

    /// A read with no drops, to learn how many APDUs a full read of `preset` takes.
    private func baseline(preset: String, useCAN: Bool) async throws -> (passport: NFCPassportModel, commands: Int) {
        let result = try await read(preset: preset, useCAN: useCAN, dropAt: [])
        XCTAssertEqual(result.recoveries, 0)
        assertVerified(result.passport, "\(preset) baseline")
        return (result.passport, result.commands)
    }

    private func read(preset: String, useCAN: Bool, dropAt: Set<Int>, attempts: Int = 3, canReconnect: Bool = true)
        async throws -> (passport: NFCPassportModel, commands: Int, recoveries: Int) {
        let (host, port) = try simulatorAddress()
        let masterList = try masterListURL(host: host, port: port)

        let tag = try SocketISO7816Tag(host: host, port: port)
        let (mrzKey, can) = try tag.selectProfile(preset)
        let accessKey: PassportAccessKey = useCAN ? .can(try XCTUnwrap(can, preset)) : .mrz(mrzKey)

        let counter = EventCounter()
        let reader = PassportReader(masterListURL: masterList)
        reader.logConfiguration = PassportLogConfiguration(minimumLevel: .debug, enabledComponents: Set(PassportLogComponent.allCases))
        reader.logHandler = { event in counter.record(event) }
        reader.connectionRecoveryAttempts = attempts
        reader.simulateLinkLossAtCommands = dropAt

        let reconnect: (() async throws -> NFCISO7816Tag)? = canReconnect ? {
            let newTag = try SocketISO7816Tag(host: host, port: port)
            _ = try newTag.selectProfile(preset)
            return newTag
        } : nil

        let passport = try await reader.readPassport(tag: tag, accessKey: accessKey, reconnect: reconnect)
        return (passport, counter.commands, counter.recoveries)
    }

    private func simulatorAddress() throws -> (String, UInt16) {
        guard let port = ProcessInfo.processInfo.environment["PASSPORTSIM_PORT"].flatMap({ UInt16($0) }) else {
            throw XCTSkip("Set PASSPORTSIM_PORT (TEST_RUNNER_PASSPORTSIM_PORT for xcodebuild) and run PassportSim's apduServer")
        }
        return (ProcessInfo.processInfo.environment["PASSPORTSIM_HOST"] ?? "127.0.0.1", port)
    }

    private static var masterList: URL?

    private func masterListURL(host: String, port: UInt16) throws -> URL {
        if let url = Self.masterList { return url }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("passportsim-masterlist-recovery.pem")
        try SocketISO7816Tag(host: host, port: port).masterList().write(to: url, atomically: true, encoding: .utf8)
        Self.masterList = url
        return url
    }
}

/// Counts APDUs sent and recoveries from the reader's trace events (the log handler can be called off the main thread).
private final class EventCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var commandCount = 0
    private var recoveryCount = 0

    var commands: Int { lock.lock(); defer { lock.unlock() }; return commandCount }
    var recoveries: Int { lock.lock(); defer { lock.unlock() }; return recoveryCount }

    func record(_ event: PassportLogEvent) {
        lock.lock()
        defer { lock.unlock() }
        if event.kind == .command && !event.summary.hasPrefix("GET RESPONSE") {
            commandCount += 1
        }
        if event.summary.hasPrefix("Reconnected (attempt") {
            recoveryCount += 1
        }
    }
}
#endif
