//
//  PassportReader.swift
//  NFCTest
//
//  Created by Andy Qua on 11/06/2019.
//  Copyright © 2019 Andy Qua. All rights reserved.
//

import Foundation

#if !os(macOS)
import UIKit
import CoreNFC

@available(iOS 15, *)
public protocol PassportReaderTrackingDelegate: AnyObject {
    func nfcTagDetected()
    func readCardAccess(cardAccess: CardAccess)
    func paceStarted()
    func paceSucceeded()
    func paceFailed()
    func bacStarted()
    func bacSucceeded()
    func bacFailed()
    /// The link to the chip dropped and the read carried on after reconnecting (`attempt` counts from 1).
    func connectionRecovered(attempt: Int)
}

@available(iOS 15, *)
extension PassportReaderTrackingDelegate {
    func nfcTagDetected() { /* default implementation */ }
    func readCardAccess(cardAccess: CardAccess) { /* default implementation */ }
    func paceStarted() { /* default implementation */ }
    func paceSucceeded() { /* default implementation */ }
    func paceFailed() { /* default implementation */ }
    func bacStarted() { /* default implementation */ }
    func bacSucceeded() { /* default implementation */ }
    func bacFailed() { /* default implementation */ }
    public func connectionRecovered(attempt: Int) { /* default implementation */ }
}

@available(iOS 15, *)
public class PassportReader : NSObject {
    private typealias NFCCheckedContinuation = CheckedContinuation<NFCPassportModel, Error>
    private var nfcContinuation: NFCCheckedContinuation?

    public weak var trackingDelegate: PassportReaderTrackingDelegate?

    /// Receives all library log and protocol trace events for this reader. This is the library's only log
    /// output; nothing is logged when it is `nil`. Use `PassportLogHandlers.osLog()` for Console output.
    ///
    /// Called synchronously inside the APDU loop on the reader's thread — hand events off quickly and
    /// hop to the main queue before updating UI.
    public var logHandler: PassportLogHandler? {
        get { logger.handler }
        set { logger.handler = newValue }
    }

    /// Controls level, component, and sensitive-detail filtering for this reader.
    public var logConfiguration: PassportLogConfiguration {
        get { logger.configuration }
        set { logger.configuration = newValue }
    }

    /// Receives events logged outside a read, e.g. from `NFCPassportModel(from:)` or a direct
    /// `NFCPassportModel.verifyPassport` call.
    public static var defaultLogHandler: PassportLogHandler? {
        get { PassportLogger.shared.handler }
        set { PassportLogger.shared.handler = newValue }
    }

    /// Filtering applied to `defaultLogHandler`.
    public static var defaultLogConfiguration: PassportLogConfiguration {
        get { PassportLogger.shared.configuration }
        set { PassportLogger.shared.configuration = newValue }
    }

    private let logger = PassportLogger()
    private lazy var tracer = ReaderTracer(logger: logger)
    private var passport : NFCPassportModel = NFCPassportModel()
    
    private var readerSession: NFCTagReaderSession?
    private var currentlyReadingDataGroup : DataGroupId?
    
    private var dataGroupsToRead : [DataGroupId] = []
    private var readAllDatagroups = false
    private var skipSecureElements = true
    private var skipCA = false
    private var skipPACE = false
    /// If PACE is attempted and fails, fall back to BAC. Default true keeps existing behavior.
    public var allowBACFallback: Bool = true
    
    // Extended mode is used for reading eMRTD's that support extended length APDUs
    private var useExtendedMode = false

    private var bacHandler : BACHandler?
    private var paceHandler : PACEHandler?
    private var accessKey : PassportAccessKey = .mrz("")
    private var aaChallenge: [UInt8]?
    private var chipAuthChallengeProvider: ChipAuthChallengeProvider?
    private var dataAmountToReadOverride : Int? = nil
    
    private var scanCompletedHandler: ((NFCPassportModel?, NFCPassportReaderError?)->())!
    private var nfcViewDisplayMessageHandler: ((NFCViewDisplayMessage) -> String?)?
    private var masterListURL : URL?
    private var shouldNotReportNextReaderSessionInvalidationErrorUserCanceled : Bool = false

    // By default, Passive Authentication uses the new RFS5652 method to verify the SOD, but can be switched to use
    // the previous OpenSSL CMS verification if necessary
    public var passiveAuthenticationUsesOpenSSL : Bool = false

    /// How many times a read reconnects and carries on when the link to the chip drops mid-read (the document
    /// moved, or weak coupling between the phone and the chip). Each recovery restarts polling inside the same
    /// NFC session, authenticates again (PACE or BAC, whichever worked first) and resumes from the data group and
    /// offset it had reached. 0 ends the read on the first dropped link.
    public var connectionRecoveryAttempts : Int = 3

    /// How long a recovery waits for the document to be detected again.
    public var reconnectTimeout : TimeInterval = 10

    #if DEBUG
    /// 1-based APDU numbers, counted across the whole read, that fail as if the chip had stopped answering.
    /// Testing only: exercises connection recovery without having to move the document.
    public var simulateLinkLossAtCommands : Set<Int> = []
    #endif

    /// Gets a newly connected tag after the link dropped: restarts polling in the NFC session, or the
    /// `reconnect` closure given to readPassport(tag:...). Nil when the read can't reconnect.
    private var tagReconnector : (() async throws -> NFCISO7816Tag)?
    private var reconnectContinuation : CheckedContinuation<NFCISO7816Tag, Error>?
    private let reconnectLock = NSLock()

    public init( masterListURL: URL? = nil ) {
        super.init()
        
        self.masterListURL = masterListURL
    }
    
    public func setMasterListURL( _ masterListURL : URL ) {
        self.masterListURL = masterListURL
    }
    
    // This function allows you to override the amount of data the TagReader tries to read from the NFC
    // chip. NOTE - this really shouldn't be used for production but is useful for testing as different
    // passports support different data amounts.
    // It appears that the most reliable is 0xA0 (160 chars) but some will support arbitary reads (0xFF or 256)
    public func overrideNFCDataAmountToRead( amount: Int ) {
        dataAmountToReadOverride = amount
    }
    
    /// - Parameter customDisplayMessage: Return a replacement message, or `nil` to use the default description.
    @available(*, deprecated, renamed: "readPassport(accessKey:tags:aaChallenge:chipAuthChallengeProvider:skipSecureElements:skipCA:skipPACE:useExtendedMode:customDisplayMessage:)")
    public func readPassport( mrzKey : String, tags : [DataGroupId] = [], aaChallenge: [UInt8]? = nil, skipSecureElements : Bool = true, skipCA : Bool = false, skipPACE : Bool = false, useExtendedMode : Bool = false, customDisplayMessage : ((NFCViewDisplayMessage) -> String?)? = nil) async throws -> NFCPassportModel {
        try await readPassport(accessKey: .mrz(mrzKey), tags: tags, aaChallenge: aaChallenge, skipSecureElements: skipSecureElements, skipCA: skipCA, skipPACE: skipPACE, useExtendedMode: useExtendedMode, customDisplayMessage: customDisplayMessage)
    }

    /// Reads a passport over NFC, unlocking the chip with the MRZ or the CAN.
    ///
    /// With `.mrz`, PACE is tried first (when the chip supports it) and BAC is the fallback. With `.can`, only PACE
    /// can be used: a chip without PACE, `skipPACE`, a wrong CAN (`InvalidCAN`) or a chip that doesn't accept the
    /// CAN all end the read, as there is no MRZ for BAC.
    /// - Parameters:
    ///   - chipAuthChallengeProvider: Lets a backend verify Chip Authentication. When set, the built-in Chip
    ///     Authentication is skipped (whatever `skipCA` says) and DG14 and the SOD are read even if they aren't in
    ///     `tags`. The chip's answers are in `NFCPassportModel.chipAuthenticationProofResponses`.
    ///   - customDisplayMessage: Return a replacement message, or `nil` to use the default description.
    public func readPassport( accessKey : PassportAccessKey, tags : [DataGroupId] = [], aaChallenge: [UInt8]? = nil, chipAuthChallengeProvider: ChipAuthChallengeProvider? = nil, skipSecureElements : Bool = true, skipCA : Bool = false, skipPACE : Bool = false, useExtendedMode : Bool = false, customDisplayMessage : ((NFCViewDisplayMessage) -> String?)? = nil) async throws -> NFCPassportModel {
        prepareRead(accessKey: accessKey, tags: tags, aaChallenge: aaChallenge, chipAuthChallengeProvider: chipAuthChallengeProvider, skipSecureElements: skipSecureElements, skipCA: skipCA, skipPACE: skipPACE, useExtendedMode: useExtendedMode, customDisplayMessage: customDisplayMessage)
        tagReconnector = { [weak self] in
            guard let self else { throw NFCPassportReaderError.ConnectionError }
            return try await self.reconnectNFCTag()
        }

        guard NFCNDEFReaderSession.readingAvailable else {
            throw NFCPassportReaderError.NFCNotSupported
        }
        
        if NFCTagReaderSession.readingAvailable {
            readerSession = NFCTagReaderSession(pollingOption: [.iso14443], delegate: self, queue: nil)
            
            self.updateReaderSessionMessage( alertMessage: NFCViewDisplayMessage.requestPresentPassport )
            readerSession?.begin()
        }
        
        return try await withCheckedThrowingContinuation({ (continuation: NFCCheckedContinuation) in
            self.nfcContinuation = continuation
        })
    }

    /// Reads a passport from an already connected ISO 7816 tag, without starting an NFC reader session.
    /// Intended for testing against chip simulators (for example PassportSim's apduServer reached through a
    /// socket-backed NFCISO7816Tag); real passports are read with readPassport(accessKey:...).
    @available(*, deprecated, renamed: "readPassport(tag:accessKey:tags:aaChallenge:chipAuthChallengeProvider:skipSecureElements:skipCA:skipPACE:useExtendedMode:reconnect:)")
    public func readPassport( tag : NFCISO7816Tag, mrzKey : String, tags : [DataGroupId] = [], aaChallenge: [UInt8]? = nil, skipSecureElements : Bool = true, skipCA : Bool = false, skipPACE : Bool = false, useExtendedMode : Bool = false) async throws -> NFCPassportModel {
        try await readPassport(tag: tag, accessKey: .mrz(mrzKey), tags: tags, aaChallenge: aaChallenge, skipSecureElements: skipSecureElements, skipCA: skipCA, skipPACE: skipPACE, useExtendedMode: useExtendedMode)
    }

    /// Reads a passport from an already connected ISO 7816 tag, without starting an NFC reader session.
    /// Intended for testing against chip simulators; see readPassport(accessKey:...) for how the access key is used.
    /// - Parameter reconnect: Returns a newly connected tag after the link drops (for a simulator, a new
    ///   connection to the same chip), so connection recovery can be exercised. Nil: a dropped link ends the read.
    public func readPassport( tag : NFCISO7816Tag, accessKey : PassportAccessKey, tags : [DataGroupId] = [], aaChallenge: [UInt8]? = nil, chipAuthChallengeProvider: ChipAuthChallengeProvider? = nil, skipSecureElements : Bool = true, skipCA : Bool = false, skipPACE : Bool = false, useExtendedMode : Bool = false, reconnect : (() async throws -> NFCISO7816Tag)? = nil) async throws -> NFCPassportModel {
        prepareRead(accessKey: accessKey, tags: tags, aaChallenge: aaChallenge, chipAuthChallengeProvider: chipAuthChallengeProvider, skipSecureElements: skipSecureElements, skipCA: skipCA, skipPACE: skipPACE, useExtendedMode: useExtendedMode, customDisplayMessage: nil)
        tagReconnector = reconnect
        let tagReader = makeTagReader(tag: tag)
        tracer.emit(.info, "Tag connected (no NFC session)", detail: "Initially selected AID \(tag.initialSelectedAID)")
        do {
            return try await PassportLogger.withCurrent(logger) {
                try await startReading(tagReader: tagReader)
            }
        } catch let error as NFCPassportReaderError {
            tracer.emit(.error, "Read failed: \(error.value)")
            throw error
        }
    }

    private func prepareRead( accessKey : PassportAccessKey, tags : [DataGroupId], aaChallenge: [UInt8]?, chipAuthChallengeProvider: ChipAuthChallengeProvider?, skipSecureElements : Bool, skipCA : Bool, skipPACE : Bool, useExtendedMode : Bool, customDisplayMessage : ((NFCViewDisplayMessage) -> String?)?) {
        
        self.passport = NFCPassportModel()
        self.accessKey = accessKey
        self.aaChallenge = aaChallenge
        self.chipAuthChallengeProvider = chipAuthChallengeProvider
        self.skipCA = skipCA
        self.skipPACE = skipPACE
        self.useExtendedMode = useExtendedMode
        
        self.dataGroupsToRead.removeAll()
        self.dataGroupsToRead.append( contentsOf:tags)
        self.nfcViewDisplayMessageHandler = customDisplayMessage
        self.skipSecureElements = skipSecureElements
        self.currentlyReadingDataGroup = nil
        self.bacHandler = nil
        self.paceHandler = nil
        self.tagReconnector = nil

        // If no tags specified, read all
        if self.dataGroupsToRead.count == 0 {
            // Start off with .COM, will always read (and .SOD but we'll add that after), and then add the others from the COM
            self.dataGroupsToRead.append(contentsOf:[.COM, .SOD] )
            self.readAllDatagroups = true
        } else {
            // We are reading specific datagroups
            self.readAllDatagroups = false
        }
        
        tracer.startSession()
        tracer.emit(.info, "Session \(tracer.session): reading passport",
                    detail: "skipPACE=\(skipPACE) skipCA=\(skipCA) extendedMode=\(useExtendedMode) dataGroups=\(tags.isEmpty ? "all" : tags.map { $0.getName() }.joined(separator: ","))")

    }

    private func makeTagReader( tag : NFCISO7816Tag ) -> TagReader {
        let tagReader = TagReader(tag: tag)
        tagReader.tracer = tracer
        if let newAmount = dataAmountToReadOverride {
            tagReader.overrideDataAmountToRead(newAmount: newAmount)
        }
        #if DEBUG
        tagReader.simulateLinkLossAtCommands = simulateLinkLossAtCommands
        #endif
        return tagReader
    }
}

@available(iOS 15, *)
extension PassportReader : NFCTagReaderSessionDelegate {
    // MARK: - NFCTagReaderSessionDelegate
    public func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {
        // If necessary, you may perform additional operations on session start.
        // At this point RF polling is enabled.
        PassportLogger.withCurrent(logger) {
            PassportLog.passportReader.debug( "tagReaderSessionDidBecomeActive" )
        }
    }
    
    public func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        PassportLogger.withCurrent(logger) {
            // If necessary, you may handle the error. Note session is no longer valid.
            // You must create a new session to restart RF polling.
            PassportLog.passportReader.debug( "tagReaderSession:didInvalidateWithError - \(error.localizedDescription)" )
            self.readerSession?.invalidate()
            self.readerSession = nil

            // A recovery waiting for the document can't succeed now: let the read fail.
            self.resumeReconnect(.failure(error))

            if let readerError = error as? NFCReaderError, readerError.code == NFCReaderError.readerSessionInvalidationErrorUserCanceled
                && self.shouldNotReportNextReaderSessionInvalidationErrorUserCanceled {

                self.shouldNotReportNextReaderSessionInvalidationErrorUserCanceled = false
            } else {
                var userError = NFCPassportReaderError.UnexpectedError
                if let readerError = error as? NFCReaderError {
                    PassportLog.passportReader.error( "tagReaderSession:didInvalidateWithError - Got NFCReaderError - \(readerError.localizedDescription)" )
                    switch (readerError.code) {
                    case NFCReaderError.readerSessionInvalidationErrorUserCanceled:
                        PassportLog.passportReader.error( "     - User cancelled session" )
                        userError = NFCPassportReaderError.UserCanceled
                    case NFCReaderError.readerSessionInvalidationErrorSessionTimeout:
                        PassportLog.passportReader.error("     - Session timeout")
                        userError = NFCPassportReaderError.TimeOutError
                    default:
                        PassportLog.passportReader.error( "     - some other error - \(readerError.localizedDescription)" )
                        userError = NFCPassportReaderError.UnexpectedError
                    }
                } else {
                    PassportLog.passportReader.error( "tagReaderSession:didInvalidateWithError - Received error - \(error.localizedDescription)" )
                }
                nfcContinuation?.resume(throwing: userError)
                nfcContinuation = nil
            }
        }
    }
    
    public func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        PassportLogger.withCurrent(logger) {
            handleDetectedTags(session, tags: tags)
        }
    }

    private func handleDetectedTags(_ session: NFCTagReaderSession, tags: [NFCTag]) {
        PassportLog.passportReader.debug("NFC tags detected", content: "Count: \(tags.count)")
        if isAwaitingReconnect {
            handleReconnectedTags(session, tags: tags)
            return
        }
        if tags.count > 1 {
            PassportLog.passportReader.debug("Multiple NFC tags detected", content: "Count: \(tags.count)")

            let errorMessage = NFCViewDisplayMessage.error(.MoreThanOneTagFound)
            self.invalidateSession(errorMessage: errorMessage, error: NFCPassportReaderError.MoreThanOneTagFound)
            return
        }

        let tag = tags.first!
        var passportTag: NFCISO7816Tag
        switch tags.first! {
        case let .iso7816(tag):
            passportTag = tag
        default:
            PassportLog.passportReader.debug( "tagReaderSession:invalid tag detected!!!" )

            let errorMessage = NFCViewDisplayMessage.error(NFCPassportReaderError.TagNotValid)
            self.invalidateSession(errorMessage:errorMessage, error: NFCPassportReaderError.TagNotValid)
            return
        }
        
        Task { [passportTag] in
            await PassportLogger.withCurrent(self.logger) {
                do {
                    try await session.connect(to: tag)

                    PassportLog.passportReader.debug( "tagReaderSession:connected to tag - starting authentication" )
                    self.updateReaderSessionMessage( alertMessage: NFCViewDisplayMessage.authenticatingWithPassport(0) )

                    let tagReader = self.makeTagReader(tag: passportTag)
                    self.tracer.emit(.info, "Tag connected", detail: "Initially selected AID \(passportTag.initialSelectedAID)")

                    tagReader.progress = { (progress) in
                        if let dgId = self.currentlyReadingDataGroup {
                            self.updateReaderSessionMessage( alertMessage: NFCViewDisplayMessage.readingDataGroupProgress(dgId, progress) )
                        } else {
                            self.updateReaderSessionMessage( alertMessage: NFCViewDisplayMessage.authenticatingWithPassport(progress) )
                        }
                    }

                    let passportModel = try await self.startReading( tagReader : tagReader)
                    nfcContinuation?.resume(returning: passportModel)
                    nfcContinuation = nil
                } catch let error as NFCPassportReaderError {
                    let errorMessage = NFCViewDisplayMessage.error(error)
                    self.invalidateSession(errorMessage: errorMessage, error: error)
                } catch {
                    PassportLog.passportReader.debug( "tagReaderSession:failed to connect to tag - \(error.localizedDescription)" )

                    // .readerTransceiveErrorTagResponseError is thrown when a "connection lost" scenario is forced by moving the phone away from the NFC chip
                    // .readerTransceiveErrorTagConnectionLost is never thrown for this scenario, but added for the sake of completeness
                    if let nfcError = error as? NFCReaderError,
                       nfcError.errorCode == NFCReaderError.readerTransceiveErrorTagResponseError.rawValue ||
                        nfcError.errorCode == NFCReaderError.readerTransceiveErrorTagConnectionLost.rawValue {
                        let errorMessage = NFCViewDisplayMessage.error(NFCPassportReaderError.ConnectionError)
                        self.invalidateSession(errorMessage: errorMessage, error: NFCPassportReaderError.ConnectionError)
                    } else {
                        let errorMessage = NFCViewDisplayMessage.error(NFCPassportReaderError.Unknown(error))
                        self.invalidateSession(errorMessage: errorMessage, error: NFCPassportReaderError.Unknown(error))
                    }
                }
            }
        }
    }
    
    func updateReaderSessionMessage(alertMessage: NFCViewDisplayMessage ) {
        self.readerSession?.alertMessage = displayMessage(for: alertMessage)
    }

    private func displayMessage(for message: NFCViewDisplayMessage) -> String {
        return nfcViewDisplayMessageHandler?(message) ?? message.description
    }
}

// MARK: - Connection recovery

@available(iOS 15, *)
extension PassportReader {

    var isAwaitingReconnect : Bool {
        reconnectLock.lock()
        defer { reconnectLock.unlock() }
        return reconnectContinuation != nil
    }

    /// Completes a pending reconnect; later calls do nothing.
    func resumeReconnect(_ result: Result<NFCISO7816Tag, Error>) {
        reconnectLock.lock()
        let continuation = reconnectContinuation
        reconnectContinuation = nil
        reconnectLock.unlock()
        continuation?.resume(with: result)
    }

    /// NFC path: restarts polling in the still-open session (CoreNFC doesn't end it when the link drops) and
    /// waits for the document to be detected and connected again.
    func reconnectNFCTag() async throws -> NFCISO7816Tag {
        guard let session = readerSession, session.isReady else {
            throw NFCPassportReaderError.ConnectionError
        }
        var timeout: Task<Void, Error>?
        defer { timeout?.cancel() }
        return try await withCheckedThrowingContinuation { continuation in
            reconnectLock.lock()
            reconnectContinuation = continuation
            reconnectLock.unlock()

            let seconds = reconnectTimeout
            timeout = Task { [weak self] in
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                self?.resumeReconnect(.failure(NFCPassportReaderError.TimeOutError))
            }
            session.restartPolling()
        }
    }

    /// A tag found while recovering: connect and hand it to the waiting read. Anything other than a single
    /// ISO 7816 tag, or a failed connect, just polls again until the reconnect times out.
    func handleReconnectedTags(_ session: NFCTagReaderSession, tags: [NFCTag]) {
        guard tags.count == 1, case let .iso7816(passportTag) = tags[0] else {
            PassportLog.passportReader.debug("Reconnect: ignoring \(tags.count) tag(s) that aren't a single ISO 7816 tag, polling again")
            session.restartPolling()
            return
        }
        let tag = tags[0]
        Task {
            do {
                try await session.connect(to: tag)
                self.resumeReconnect(.success(passportTag))
            } catch {
                PassportLog.passportReader.debug("Reconnect: connect failed (\(error.localizedDescription)), polling again")
                if self.isAwaitingReconnect {
                    session.restartPolling()
                }
            }
        }
    }
}

@available(iOS 15, *)
extension PassportReader {

    func startReading(tagReader : TagReader) async throws -> NFCPassportModel {
        trackingDelegate?.nfcTagDetected()

        if case .can = accessKey, skipPACE {
            throw NFCPassportReaderError.InvalidDataPassed("The CAN can only be used with PACE, but skipPACE is set")
        }

        // A dropped link (error 102 etc.) doesn't end the read while recovery attempts remain: reconnect,
        // authenticate again and carry on. Data groups already read, Chip Authentication and the part of the
        // file read so far are kept, so only the remainder is read on the new connection.
        var recoveries = 0
        var authenticated = false
        while true {
            do {
                if authenticated {
                    try await reauthenticate(tagReader: tagReader)
                } else {
                    try await authenticate(tagReader: tagReader)
                    authenticated = true
                }
                try await readDataGroups(tagReader: tagReader)
                try await doActiveAuthenticationIfNeccessary(tagReader : tagReader)
                try await doBackendChipAuthenticationIfNeccessary(tagReader : tagReader)
                break
            } catch where isNFCLinkLoss(error) {
                recoveries += 1
                try await recoverConnection(tagReader: tagReader, attempt: recoveries, cause: error)
            }
        }

        self.updateReaderSessionMessage(alertMessage: NFCViewDisplayMessage.successfulRead)
        self.shouldNotReportNextReaderSessionInvalidationErrorUserCanceled = true
        self.readerSession?.invalidate()

        // If we have a masterlist url set then use that and verify the passport now
        self.passport.verifyPassport(masterListURL: self.masterListURL, useCMSVerification: self.passiveAuthenticationUsesOpenSSL)
        tracer.emit(.info, "Read complete",
                    detail: "password=\(accessKey.passwordName) PACE=\(passport.PACEStatus) BAC=\(passport.BACStatus) CA=\(passport.chipAuthenticationStatus) " +
                        "SOD signature=\(passport.documentSigningCertificateVerified) DSC chain=\(passport.passportCorrectlySigned) " +
                        "DG hashes=\(passport.passportDataNotTampered)")

        return self.passport
    }
    
    
    /// First authentication: PACE when the chip supports it (reading EF.CardAccess), otherwise BAC.
    /// A dropped link is passed straight up rather than treated as a PACE or BAC failure.
    func authenticate(tagReader : TagReader) async throws {
        if !skipPACE {
            do {
                trackingDelegate?.paceStarted()

                tracer.emit(.info, "PACE: reading EF.CardAccess")
                let data: [UInt8]
                do {
                    data = try await tagReader.readCardAccess()
                } catch where accessKey.mrzKey == nil && !isNFCLinkLoss(error) {
                    // No EF.CardAccess means no PACE, and BAC needs the MRZ.
                    throw NFCPassportReaderError.InvalidDataPassed("The CAN can only be used with PACE, and this document doesn't support PACE (no EF.CardAccess)")
                }
                PassportLog.passportReader.debug("EF.CardAccess read", content: ReaderTracer.hex(data))
                let cardAccess = try CardAccess(data)
                passport.cardAccess = cardAccess

                trackingDelegate?.readCardAccess(cardAccess: cardAccess)

                PassportLog.passportReader.info( "Starting Password Authenticated Connection Establishment (PACE)" )

                let paceHandler = try PACEHandler( cardAccess: cardAccess, tagReader: tagReader )
                self.paceHandler = paceHandler
                try await paceHandler.doPACE(accessKey: accessKey )
                passport.PACEStatus = .success
                tracer.emit(.info, "PACE succeeded")
                PassportLog.passportReader.debug( "PACE Succeeded" )

                trackingDelegate?.paceSucceeded()
            } catch where isNFCLinkLoss(error) {
                throw error
            } catch {
                trackingDelegate?.paceFailed()

                passport.PACEStatus = .failed
                let reason = (error as? NFCPassportReaderError)?.value ?? error.localizedDescription
                if accessKey.mrzKey == nil {
                    PassportLog.passportReader.error( "PACE with the CAN failed" )
                    tracer.emit(.error, "PACE failed: \(reason). BAC fallback not possible with the CAN")
                    throw error
                } else if allowBACFallback {
                    PassportLog.passportReader.error( "PACE Failed - falling back to BAC" )
                    tracer.emit(.error, "PACE failed, falling back to BAC: \(reason)")
                } else {
                    PassportLog.passportReader.error( "PACE Failed" )
                    tracer.emit(.error, "PACE failed: \(reason)")
                    throw error
                }
            }

            _ = try await tagReader.selectPassportApplication()
        }

        // If either PACE isn't supported, we failed whilst doing PACE or we didn't even attempt it, then fall back to BAC
        if passport.PACEStatus != .success {
            do {
                trackingDelegate?.bacStarted()
                try await doBACAuthentication(tagReader : tagReader)
                trackingDelegate?.bacSucceeded()
            } catch {
                if !isNFCLinkLoss(error) {
                    trackingDelegate?.bacFailed()
                }
                throw error
            }
        }
    }

    /// Authenticates again on a new connection after the link dropped, with the method that worked the
    /// first time. EF.CardAccess was already read, so PACE starts straight away.
    func reauthenticate(tagReader : TagReader) async throws {
        if passport.PACEStatus == .success, let paceHandler {
            tracer.emit(.info, "Reconnected: redoing PACE")
            _ = try await tagReader.selectMasterFile()
            try await paceHandler.doPACE(accessKey: accessKey)
            _ = try await tagReader.selectPassportApplication()
        } else {
            tracer.emit(.info, "Reconnected: redoing BAC")
            _ = try await tagReader.selectPassportApplication()
            try await doBACAuthentication(tagReader : tagReader)
        }
    }

    /// Gets a new connection to the chip after the link dropped, or rethrows `cause` when the read can't
    /// recover (recovery off, attempts used up, no way to reconnect, or the document didn't come back in time).
    func recoverConnection(tagReader : TagReader, attempt : Int, cause : Error) async throws {
        let reason = cause.localizedDescription
        guard attempt <= connectionRecoveryAttempts, let tagReconnector else {
            let why: String
            if connectionRecoveryAttempts == 0 {
                why = "connection recovery is off"
            } else if tagReconnector == nil {
                why = "this read can't reconnect"
            } else {
                why = "all \(connectionRecoveryAttempts) recovery attempts used"
            }
            tracer.emit(.error, "Link to the chip lost: \(reason)", detail: why)
            throw cause
        }

        PassportLog.passportReader.error( "Link to the chip lost (\(reason)) - reconnecting, attempt \(attempt) of \(connectionRecoveryAttempts)" )
        tracer.emit(.error, "Link to the chip lost: \(reason). Reconnecting (attempt \(attempt) of \(connectionRecoveryAttempts))",
                    detail: "Stopped in \(currentlyReadingDataGroup?.getName() ?? "authentication") after \(tagReader.commandCount) commands")
        updateReaderSessionMessage(alertMessage: NFCViewDisplayMessage.reconnecting(attempt))

        let newTag: NFCISO7816Tag
        do {
            newTag = try await tagReconnector()
        } catch {
            tracer.emit(.error, "Reconnect failed: \(error.localizedDescription)")
            throw cause
        }

        tagReader.reconnected(to: newTag)
        tracer.emit(.info, "Reconnected (attempt \(attempt))", detail: "Initially selected AID \(newTag.initialSelectedAID)")
        updateReaderSessionMessage(alertMessage: NFCViewDisplayMessage.authenticatingWithPassport(0))
        trackingDelegate?.connectionRecovered(attempt: attempt)
    }

    func doActiveAuthenticationIfNeccessary( tagReader : TagReader) async throws {
        guard self.passport.activeAuthenticationSupported else {
            return
        }
        self.updateReaderSessionMessage(alertMessage: NFCViewDisplayMessage.activeAuthentication)

        PassportLog.passportReader.info( "Performing Active Authentication" )

        let challenge = aaChallenge ?? generateRandomUInt8Array(8)
        PassportLog.passportReader.debug("Active Authentication challenge generated", content: ReaderTracer.hex(challenge))
        let response = try await tagReader.doInternalAuthentication(challenge: challenge, useExtendedMode: useExtendedMode)
        self.passport.verifyActiveAuthentication( challenge:challenge, signature:response.data )
        tracer.emit(self.passport.activeAuthenticationPassed ? .info : .error,
                    "Active Authentication \(self.passport.activeAuthenticationPassed ? "passed" : "FAILED")",
                    detail: "challenge=\(binToHexRep(challenge))")
    }
    

    /// Chip Authentication for a backend. Runs last: the new session keys are only known to the backend, so nothing else
    /// can be read afterwards on this connection.
    func doBackendChipAuthenticationIfNeccessary( tagReader : TagReader ) async throws {
        guard let chipAuthChallengeProvider else { return }

        guard let dg14 = passport.getDataGroup(.DG14) as? DataGroup14 else {
            tracer.emit(.info, "Backend Chip Authentication skipped: no DG14")
            return
        }
        let caHandler = ChipAuthenticationHandler(dg14: dg14, tagReader: tagReader)
        guard caHandler.isChipAuthenticationSupported else {
            tracer.emit(.info, "Backend Chip Authentication skipped: DG14 has no Chip Authentication key")
            return
        }

        tracer.emit(.info, "Backend Chip Authentication: requesting a challenge")
        let challenge = try await chipAuthChallengeProvider(passport)
        do {
            passport.chipAuthenticationProofResponses = try await caHandler.doChipAuthentication(with: challenge)
            tracer.emit(.info, "Backend Chip Authentication: proof received")
        } catch let error as NFCPassportReaderError {
            // The chip answered and refused. A dropped link is a CoreNFC error and is recovered in startReading.
            tracer.emit(.error, "Backend Chip Authentication failed: \(error.localizedDescription)")
            throw NFCPassportReaderError.ChipAuthenticationFailed
        }
    }

    func doBACAuthentication(tagReader : TagReader) async throws {
        self.currentlyReadingDataGroup = nil

        PassportLog.passportReader.info( "Starting Basic Access Control (BAC)" )
        tracer.emit(.info, "BAC started")
        
        self.passport.BACStatus = .failed

        guard let mrzKey = accessKey.mrzKey else {
            throw NFCPassportReaderError.InvalidDataPassed("BAC needs the MRZ; it can't be done with the CAN")
        }
        self.bacHandler = BACHandler( tagReader: tagReader )
        try await bacHandler?.performBACAndGetSessionKeys( mrzKey: mrzKey )
        PassportLog.passportReader.info( "Basic Access Control (BAC) - SUCCESS!" )
        tracer.emit(.info, "BAC succeeded")

        self.passport.BACStatus = .success
    }

    /// Starts a fresh secure messaging session after CA failed or the chip dropped the session: BAC with the MRZ,
    /// or PACE again with the CAN (there's no MRZ for BAC).
    func reestablishSecureMessaging(tagReader : TagReader) async throws {
        guard accessKey.mrzKey == nil, let paceHandler else {
            try await doBACAuthentication(tagReader : tagReader)
            return
        }
        tracer.emit(.info, "Re-establishing secure messaging with PACE (CAN)")
        tagReader.secureMessaging = nil
        _ = try await tagReader.selectMasterFile()
        try await paceHandler.doPACE(accessKey: accessKey)
        _ = try await tagReader.selectPassportApplication()
    }

    /// Reads COM, does Chip Authentication (via DG14) and reads the remaining data groups. Called again after
    /// a reconnect: anything already read, and Chip Authentication once attempted, is not repeated.
    func readDataGroups( tagReader: TagReader ) async throws {

        // Read COM
        var DGsToRead = [DataGroupId]()

        if let com = passport.dataGroupsRead[.COM] as? COM {
            self.addDatagroupsToRead(com: com, to: &DGsToRead)
        } else {
            self.updateReaderSessionMessage( alertMessage: NFCViewDisplayMessage.readingDataGroupProgress(.COM, 0) )

            if let com = try await readDataGroup(tagReader:tagReader, dgId:.COM) as? COM {
                self.passport.addDataGroup( .COM, dataGroup:com )
                self.addDatagroupsToRead(com: com, to: &DGsToRead)
            }
        }

        if DGsToRead.contains( .DG14 ) {

            if !skipCA && chipAuthChallengeProvider == nil {
                // If we have been explicitly asked to read DG14 and we will be remove it from the list as we are reading it now.
                DGsToRead.removeAll { $0 == .DG14 }

                // Do Chip Authentication (once: after a reconnect, secure messaging is re-established with PACE/BAC)
                if passport.chipAuthenticationStatus == .notDone {
                    var dg14 = passport.dataGroupsRead[.DG14] as? DataGroup14
                    if dg14 == nil, let read = try await readDataGroup(tagReader:tagReader, dgId:.DG14) as? DataGroup14 {
                        self.passport.addDataGroup( .DG14, dataGroup:read )
                        dg14 = read
                    }
                    if let dg14 {
                        try await doChipAuthentication(dg14: dg14, tagReader: tagReader)
                    }
                }
            }
        }

        // If we are skipping secure elements then remove .DG3 and .DG4
        if self.skipSecureElements {
            DGsToRead = DGsToRead.filter { $0 != .DG3 && $0 != .DG4 }
        }

        if self.readAllDatagroups != true {
            let neededByBackend : [DataGroupId] = chipAuthChallengeProvider == nil ? [] : [.SOD, .DG14]
            DGsToRead = DGsToRead.filter { dataGroupsToRead.contains($0) || neededByBackend.contains($0) }
        }
        for dgId in DGsToRead where passport.dataGroupsRead[dgId] == nil {
            self.updateReaderSessionMessage( alertMessage: NFCViewDisplayMessage.readingDataGroupProgress(dgId, 0) )
            if let dg = try await readDataGroup(tagReader:tagReader, dgId:dgId) {
                self.passport.addDataGroup( dgId, dataGroup:dg )
            }
        }
    }

    private func doChipAuthentication( dg14 : DataGroup14, tagReader : TagReader ) async throws {
        let caHandler = ChipAuthenticationHandler(dg14: dg14, tagReader: tagReader)
        guard caHandler.isChipAuthenticationSupported else { return }

        do {
            // Do Chip authentication and then continue reading datagroups
            tracer.emit(.info, "Chip Authentication started")
            try await caHandler.doChipAuthentication()

            // CA only authenticates the chip implicitly, by the new session keys working
            // (ICAO 9303-11, 6.2). The chip can accept MSE:Set KAT / GENERAL AUTHENTICATE and
            // still derive different keys, so prove them with one command before reporting success.
            tracer.emit(.info, "Chip Authentication: verifying the new session keys")
            _ = try await tagReader.selectFile(tag: [0x01, 0x1E])
            self.passport.chipAuthenticationStatus = .success
            tracer.emit(.info, "Chip Authentication succeeded")
        } catch where isNFCLinkLoss(error) {
            // The link dropped, CA didn't fail: it's tried again after reconnecting.
            throw error
        } catch {
            PassportLog.passportReader.info( "Chip Authentication failed - re-establishing secure messaging")
            tracer.emit(.error, "Chip Authentication failed, redoing \(accessKey.mrzKey == nil ? "PACE" : "BAC"): \(error.localizedDescription)")
            self.passport.chipAuthenticationStatus = .failed

            // Failed Chip Auth, need to re-establish secure messaging
            try await reestablishSecureMessaging(tagReader: tagReader)
        }
    }

    func readDataGroup( tagReader : TagReader, dgId : DataGroupId ) async throws -> DataGroup?  {

        self.currentlyReadingDataGroup = dgId
        PassportLog.passportReader.info( "Reading tag - \(dgId.getName())" )
        tracer.emit(.info, "Reading \(dgId.getName())")
        var readAttempts = 0
        var nfcPassportReaderError: NFCPassportReaderError
        
        self.updateReaderSessionMessage( alertMessage: NFCViewDisplayMessage.readingDataGroupProgress(dgId, 0) )

        repeat {
            do {
                let response = try await tagReader.readDataGroup(dataGroup:dgId)
                let dg = try DataGroupParser().parseDG(data: response)
                return dg
            } catch let error as NFCPassportReaderError {
                PassportLog.passportReader.error( "TagError reading tag - \(error)" )
                nfcPassportReaderError = error

                // OK we had an error - depending on what happened, we may want to try to re-read this
                // E.g. we failed to read the last Datagroup because its protected and we can't
                let errMsg = error.value
                PassportLog.passportReader.error( "ERROR - \(errMsg)" )
                var redoBAC = false
                if errMsg == "Session invalidated" || errMsg == "Class not supported" || errMsg == "Tag connection lost" || errMsg == "Tag response error / no response" {
                    // Can't recover on this connection. A dropped link reaches startReading as CoreNFC's own
                    // NFCReaderError (not caught here) and is recovered there by reconnecting.
                    throw error
                } else if errMsg == "Security status not satisfied" || errMsg == "File not found" {
                    // Can't read this element as we aren't allowed - remove it and return out so we re-do BAC
                    self.dataGroupsToRead.removeFirst()
                    redoBAC = true
                } else if errMsg == "SM data objects incorrect" || errMsg == "Class not supported" {
                    // Can't read this element security objects now invalid - and return out so we re-do BAC
                    redoBAC = true
                } else if errMsg.hasPrefix( "Wrong length" ) || errMsg.hasPrefix( "End of file" ) {  // Should now handle errors 0x6C xx, and 0x67 0x00
                    // OK passport can't handle max length so drop it down
                    tagReader.reduceDataReadingAmount()
                    redoBAC = true
                } else if errMsg == "UnsupportedDataGroup" {
                    // OK, this DataGroup is not supported, lets skip it
                    PassportLog.passportReader.debug("Unsupported DataGroup - \(dgId.rawValue)")
                    return nil
                }
                
                if redoBAC {
                    // Redo BAC (or PACE, with the CAN) and try again
                    try await reestablishSecureMessaging(tagReader : tagReader)
                } else {
                    // Some other error lets have another try
                }
            }
            readAttempts += 1
        } while ( readAttempts < 2 )

        // The error will be thrown after n attempts
        throw nfcPassportReaderError
    }

    func invalidateSession(errorMessage: NFCViewDisplayMessage, error: NFCPassportReaderError) {
        tracer.emit(.error, "Read failed: \(error.value)")
        // Mark the next 'invalid session' error as not reportable (we're about to cause it by invalidating the
        // session). The real error is reported back with the call to the completed handler
        self.shouldNotReportNextReaderSessionInvalidationErrorUserCanceled = true
        self.readerSession?.invalidate(errorMessage: displayMessage(for: errorMessage))
        nfcContinuation?.resume(throwing: error)
        nfcContinuation = nil
    }
    
    internal func addDatagroupsToRead(com: COM, to DGsToRead: inout [DataGroupId]) {
        DGsToRead += com.dataGroupsPresent.compactMap { DataGroupId.getIDFromName(name:$0) }
        DGsToRead.removeAll { $0 == .COM }
        
        // SOD should not be present in COM, but just in case we check before adding it so its not read twice
        if !DGsToRead.contains(.SOD) { DGsToRead.insert(.SOD, at: 0) }
    }
}
#endif
