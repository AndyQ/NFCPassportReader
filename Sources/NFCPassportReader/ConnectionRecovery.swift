//
//  ConnectionRecovery.swift
//  NFCPassportReader
//
//  Classifies the CoreNFC errors that mean the RF link to the chip dropped mid-read (weak coupling, the
//  document moved), as opposed to the chip refusing a command. A dropped link can be recovered by
//  reconnecting inside the same reader session (see PassportReader.connectionRecoveryAttempts).
//

import Foundation

#if !os(macOS)
import CoreNFC

/// True when `error` means the chip stopped answering, not that it answered with an error status word.
///
/// CoreNFC reports a lost link as `readerTransceiveErrorTagResponseError` (102) in practice, even when the
/// document is pulled away; `readerTransceiveErrorTagConnectionLost` (100) and
/// `readerTransceiveErrorTagNotConnected` are included for completeness.
@available(iOS 15, *)
func isNFCLinkLoss(_ error: Error) -> Bool {
    guard let readerError = error as? NFCReaderError else { return false }
    switch readerError.code {
    case .readerTransceiveErrorTagResponseError,
         .readerTransceiveErrorTagConnectionLost,
         .readerTransceiveErrorTagNotConnected:
        return true
    default:
        return false
    }
}
#endif
