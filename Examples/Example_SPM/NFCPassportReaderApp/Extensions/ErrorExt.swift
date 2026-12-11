//
//  ErrorExt.swift
//  NFCPassportReaderApp
//

import Foundation
import NFCPassportReader

extension Error {
    /// The error's description plus its domain, code and underlying error, so a failed read shows the real
    /// cause (e.g. NFCError 102 "Tag response error / no response" when the link to the chip dropped).
    var readFailureDescription: String {
        if let readerError = self as? NFCPassportReaderError {
            return readerError.localizedDescription
        }
        let nsError = self as NSError
        var text = "\(nsError.localizedDescription)\n(\(nsError.domain) \(nsError.code))"
        if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError {
            text += "\nUnderlying: \(underlying.domain) \(underlying.code)"
        }
        return text
    }
}
