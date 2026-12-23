//
//  TagHandler.swift
//  NFCTest
//
//  Created by Andy Qua on 09/06/2019.
//  Copyright © 2019 Andy Qua. All rights reserved.
//

import Foundation

#if !os(macOS)
import CoreNFC

@available(iOS 15, *)
public class TagReader {
    var tag : NFCISO7816Tag
    var secureMessaging : SecureMessaging?
    var maxDataLengthToRead : Int = 0xA0  // Should be able to use 256 to read arbitrary amounts of data at full speed BUT this isn't supported across all passports so for reliability just use the smaller amount.

    var progress : ((Int)->())?
    /// Receives an APDU-level trace when set (see PassportReader.traceHandler).
    var tracer : ReaderTracer?
    /// The last file selected, for READ BINARY trace summaries.
    private var currentFile : String?

    /// The file being read when the link last dropped, so a read on a new connection can carry on from the
    /// same offset instead of starting the file again. Cleared once the file has been read in full.
    private var partialRead : (fileTag: [UInt8], data: [UInt8], total: Int)?

    /// Number of APDUs sent on this reader, across reconnections (GET RESPONSE follow-ups not counted).
    private(set) var commandCount = 0

    #if DEBUG
    /// 1-based command numbers (see `commandCount`) that fail as if the chip had stopped answering,
    /// instead of being sent. Testing only: lets connection recovery be exercised without moving the document.
    var simulateLinkLossAtCommands : Set<Int> = []
    #endif

    init( tag: NFCISO7816Tag ) {
        self.tag = tag
    }

    /// Carries on with a newly connected tag after the link dropped. The chip has to be authenticated
    /// again (BAC or PACE), so the old secure messaging session is discarded.
    func reconnected( to newTag: NFCISO7816Tag ) {
        tag = newTag
        secureMessaging = nil
    }

    func overrideDataAmountToRead( newAmount : Int ) {
        maxDataLengthToRead = newAmount
    }
    
    func reduceDataReadingAmount() {
        if maxDataLengthToRead > 0xA0 {
            maxDataLengthToRead = 0xA0
        }
    }


    func readDataGroup( dataGroup: DataGroupId ) async throws -> [UInt8]  {
        guard let tag = dataGroup.getFileIDTag() else {
            throw NFCPassportReaderError.UnsupportedDataGroup
        }
        
        return try await selectFileAndRead(tag: tag )
    }
    
    func getChallenge() async throws -> ResponseAPDU{
        let cmd : NFCISO7816APDU = NFCISO7816APDU(instructionClass: 00, instructionCode: 0x84, p1Parameter: 0, p2Parameter: 0, data: Data(), expectedResponseLength: 8)
        
        return try await send( cmd: cmd )
    }
    
    func doInternalAuthentication( challenge: [UInt8], useExtendedMode: Bool ) async throws -> ResponseAPDU {
        let randNonce = Data(challenge)
        
        var responseLength = 256
        if useExtendedMode {
            responseLength = 65535
        }
        
        let cmd = NFCISO7816APDU(instructionClass: 00, instructionCode: 0x88, p1Parameter: 0, p2Parameter: 0, data: randNonce, expectedResponseLength: responseLength)

        return try await send( cmd: cmd, useExtendedMode: useExtendedMode )
    }

    func doMutualAuthentication( cmdData : Data ) async throws -> ResponseAPDU{
        let cmd : NFCISO7816APDU = NFCISO7816APDU(instructionClass: 00, instructionCode: 0x82, p1Parameter: 0, p2Parameter: 0, data: cmdData, expectedResponseLength: 256)

        return try await send( cmd: cmd )
    }
    
    /// The MSE KAT APDU, see EAC 1.11 spec, Section B.1.
    /// This command is sent in the "DESede" case.
    /// - Parameter keyData key data object (tag 0x91)
    /// - Parameter idData key id data object (tag 0x84), can be null
    /// - Parameter completed the complete handler - returns the success response or an error
    func sendMSEKAT( keyData : Data, idData: Data? ) async throws -> ResponseAPDU {
        
        var data = keyData
        if let idData = idData {
            data += idData
        }
        
        let cmd : NFCISO7816APDU = NFCISO7816APDU(instructionClass: 00, instructionCode: 0x22, p1Parameter: 0x41, p2Parameter: 0xA6, data: data, expectedResponseLength: 256)
        
        return try await send( cmd: cmd )
    }
    
    /// The  MSE Set AT for Chip Authentication.
    /// This command is the first command that is sent in the "AES" case.
    /// For Chip Authentication. We prefix 0x80 for OID and 0x84 for keyId.
    ///
    /// NOTE THIS IS CURRENTLY UNTESTED
    /// - Parameter oid the OID
    /// - Parameter keyId the keyId or {@code null}
    /// - Parameter completed the complete handler - returns the success response or an error
    func sendMSESetATIntAuth( oid: String, keyId: Int? ) async throws -> ResponseAPDU {
        
        let cmd : NFCISO7816APDU
        let oidBytes = oidToBytes(oid: oid, replaceTag: true)
        
        if let keyId = keyId, keyId != 0 {
            let keyIdBytes = wrapDO(b:0x84, arr:intToBytes(val:keyId, removePadding: true))
            let data = oidBytes + keyIdBytes
            
            cmd = NFCISO7816APDU(instructionClass: 00, instructionCode: 0x22, p1Parameter: 0x41, p2Parameter: 0xA4, data: Data(data), expectedResponseLength: 256)
            
        } else {
            cmd = NFCISO7816APDU(instructionClass: 00, instructionCode: 0x22, p1Parameter: 0x41, p2Parameter: 0xA4, data: Data(oidBytes), expectedResponseLength: 256)
        }
        
        return try await send( cmd: cmd )
    }
    
    func sendMSESetATMutualAuth( oid: String, keyType: UInt8, parameterId: Int? = nil ) async throws -> ResponseAPDU {
        
        let oidBytes = oidToBytes(oid: oid, replaceTag: true)
        let keyTypeBytes = wrapDO( b: 0x83, arr:[keyType])
        
        var data = oidBytes + keyTypeBytes
        if let parameterId {
            data += wrapDO(b: 0x84, arr: [UInt8(parameterId)])
        }

        let cmd = NFCISO7816APDU(instructionClass: 00, instructionCode: 0x22, p1Parameter: 0xC1, p2Parameter: 0xA4, data: Data(data), expectedResponseLength: -1)
        
        return try await send( cmd: cmd )
    }
    

    /// Sends a General Authenticate command.
    /// This command is the second command that is sent in the "AES" case.
    /// - Parameter data data to be sent, without the {@code 0x7C} prefix (this method will add it)
    /// - Parameter lengthExpected the expected length defaults to 256
    /// - Parameter isLast indicates whether this is the last command in the chain
    /// - Parameter completed the complete handler - returns the dynamic authentication data without the {@code 0x7C} prefix (this method will remove it) or an error
    func sendGeneralAuthenticate( data : [UInt8], lengthExpected : Int = 256, isLast: Bool) async throws -> ResponseAPDU {

        let wrappedData = wrapDO(b:0x7C, arr:data)
        let commandData = Data(wrappedData)
            
         // NOTE: Support of Protocol Response Data is CONDITIONAL:
         // It MUST be provided for version 2 but MUST NOT be provided for version 1.
         // So, we are expecting 0x7C (= tag), 0x00 (= length) here.
        
        // 0x10 is class command chaining
        let instructionClass : UInt8 = isLast ? 0x00 : 0x10
        let INS_BSI_GENERAL_AUTHENTICATE : UInt8 = 0x86
        
        let cmd : NFCISO7816APDU = NFCISO7816APDU(instructionClass: instructionClass, instructionCode: INS_BSI_GENERAL_AUTHENTICATE, p1Parameter: 0x00, p2Parameter: 0x00, data: commandData, expectedResponseLength: lengthExpected)
        var response : ResponseAPDU
        do {
            response = try await send( cmd: cmd )
            response.data = try unwrapDO( tag:0x7c, wrappedData:response.data)
        } catch {
            // If wrong length error
            if case NFCPassportReaderError.ResponseError(_, let sw1, let sw2) = error,
               sw1 == 0x67, sw2 == 0x00 {
                
                // Resend
                let cmd : NFCISO7816APDU = NFCISO7816APDU(instructionClass: instructionClass, instructionCode: INS_BSI_GENERAL_AUTHENTICATE, p1Parameter: 0x00, p2Parameter: 0x00, data: commandData, expectedResponseLength: 256)
                response = try await send( cmd: cmd )
                response.data = try unwrapDO( tag:0x7c, wrappedData:response.data)
            } else {
                throw error
            }
        }
        return response
    }
    

    func selectFileAndRead( tag: [UInt8]) async throws -> [UInt8] {
        var resp = try await selectFile(tag: tag )

        var remaining : Int
        var amountRead : Int
        var data : [UInt8]

        if let partial = partialRead, partial.fileTag == tag {
            // The link dropped part-way through this file: the bytes already read are still valid, so carry on
            // from where we stopped (the file has just been selected again under the new secure messaging session).
            data = partial.data
            amountRead = data.count
            remaining = partial.total - amountRead
            tracer?.emit(.info, "Resuming \(currentFile ?? "file") at offset \(amountRead) of \(partial.total)")
        } else {
            partialRead = nil

            // Read first 4 bytes of header to see how big the data structure is
            guard let readHeaderCmd = NFCISO7816APDU(data:Data([0x00, 0xB0, 0x00, 0x00, 0x00, 0x00,0x04])) else {
                throw NFCPassportReaderError.UnexpectedError
            }
            resp = try await self.send( cmd: readHeaderCmd )

            // Header looks like:  <tag><length of data><nextTag> e.g.60145F01 -
            // the total length is the 2nd value plus the two header 2 bytes
            // We've read 4 bytes so we now need to read the remaining bytes from offset 4
            let (len, o) = try! asn1Length([UInt8](resp.data[1..<4]))
            remaining = Int(len)
            amountRead = o + 1

            data = [UInt8](resp.data[..<amountRead])
            partialRead = (fileTag: tag, data: data, total: amountRead + remaining)
        }

        PassportLog.tagReader.debug( "TagReader - Number of data bytes to read - \(remaining)" )
        
        var readAmount : Int = maxDataLengthToRead
        while remaining > 0 {
            if maxDataLengthToRead != 256 && remaining < maxDataLengthToRead {
                readAmount = remaining
            }

            self.progress?( Int(Float(amountRead) / Float(remaining+amountRead ) * 100))
            let offset = intToBin(amountRead, pad:4)

            PassportLog.tagReader.debug( "TagReader - data bytes remaining: \(remaining), will read : \(readAmount)" )
            let cmd = NFCISO7816APDU(
                instructionClass: 00,
                instructionCode: 0xB0,
                p1Parameter: offset[0],
                p2Parameter: offset[1],
                data: Data(),
                expectedResponseLength: readAmount
            )
            resp = try await self.send( cmd: cmd )

            PassportLog.tagReader.debug(
                "Data group response",
                content: "Data: \(ReaderTracer.hex(resp.data))\nSW1: 0x\(binToHexRep(resp.sw1))\nSW2: 0x\(binToHexRep(resp.sw2))",
                sensitive: true,
                redactedMessage: "Data group response received"
            )
            data += resp.data
            partialRead?.data = data

            remaining -= resp.data.count
            amountRead += resp.data.count
            PassportLog.tagReader.debug( "TagReader - Amount of data left to read - \(remaining)" )
        }

        partialRead = nil
        return data
    }


    func readCardAccess() async throws -> [UInt8]{
        // Info provided by @smulu
        // By default NFCISO7816Tag requirers a list of ISO/IEC 7816 applets (AIDs). Upon discovery of NFC tag the first found applet from this list is automatically selected (and you have no way of changing this).
        // This is a problem for PACE protocol becaues it requires reading parameters from file EF.CardAccess which lies outside of eMRTD applet (AID: A0000002471001) in the master file.
        
        // Now, the ICAO 9303 standard does specify command for selecting master file by sending SELECT APDU with P1=0x00, P2=0x0C and empty data field (see part 10 page 8). But after some testing I found out this command doesn't work on some passports (European passports) and although receiving success (sw=9000) from passport the master file is not selected.
        
        // After a bit of researching standard ISO/IEC 7816 I found there is an alternative SELECT command for selecting master file. The command doesn't differ much from the command specified in ICAO 9303 doc with only difference that data field is set to: 0x3F00. See section 6.11.3 of ISO/IEC 7816-4.
        // By executing above SELECT command (with data=0x3F00) master file should be selected and you should be able to read EF.CardAccess from passport.
        
        // First select master file
        _ = try await selectMasterFile()

        // Now read EC.CardAccess
        let data = try await self.selectFileAndRead(tag: [0x01,0x1C])
        return data
    }
    
    /// SELECT MF (3F00), ISO/IEC 7816-4 6.11.3: where EF.CardAccess lives and PACE starts.
    func selectMasterFile() async throws -> ResponseAPDU {
        let cmd : NFCISO7816APDU = NFCISO7816APDU(instructionClass: 0x00, instructionCode: 0xA4, p1Parameter: 0x00, p2Parameter: 0x0C, data: Data([0x3f,0x00]), expectedResponseLength: -1)
        return try await send( cmd: cmd)
    }

    func selectPassportApplication() async throws -> ResponseAPDU {
        // Finally reselect the eMRTD application so the rest of the reading works as normal
        PassportLog.tagReader.debug( "Re-selecting eMRTD Application" )
        let cmd : NFCISO7816APDU = NFCISO7816APDU(instructionClass: 0x00, instructionCode: 0xA4, p1Parameter: 0x04, p2Parameter: 0x0C, data: Data([0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01]), expectedResponseLength: -1)
        
        let response = try await self.send( cmd: cmd)
        return response
    }
    
    func selectFile( tag: [UInt8] ) async throws -> ResponseAPDU {
        
        let data : [UInt8] = [0x00, 0xA4, 0x02, 0x0C, 0x02] + tag
        let cmd = NFCISO7816APDU(data:Data(data))!
        
        return try await send( cmd: cmd )
    }

    func send( cmd: NFCISO7816APDU, useExtendedMode : Bool = false ) async throws -> ResponseAPDU {
        PassportLog.tagReader.debug(
            "Sending APDU",
            content: ReaderTracer.hex(encode(cmd)),
            sensitive: true,
            redactedMessage: "APDU command sent"
        )
        var toSend = cmd
        if let sm = secureMessaging {
            toSend = try sm.protect(apdu:cmd, useExtendedMode: useExtendedMode)
            PassportLog.tagReader.debug(
                "Protected APDU",
                content: ReaderTracer.hex(encode(toSend)),
                sensitive: true,
                redactedMessage: "Secure-messaging APDU protected"
            )
        }
        tracer?.emit(.command, describe(cmd), wire: encode(toSend), plain: secureMessaging != nil ? encode(cmd) : nil,
                     component: .tagReader, sensitive: true)

        let (data, sw1, sw2) = try await transmit( toSend )

        var rep = ResponseAPDU(data: [UInt8](data), sw1: sw1, sw2: sw2)
        let wireResponse = [UInt8](data) + [sw1, sw2]

        if let sm = self.secureMessaging {
            do {
                rep = try sm.unprotect(rapdu:rep)
            } catch {
                tracer?.emit(.response, ReaderTracer.describe(sw1: sw1, sw2: sw2), wire: wireResponse,
                             component: .tagReader, sensitive: true)
                tracer?.emit(.error, "Secure messaging: \(error.localizedDescription)")
                throw error
            }
            tracer?.emit(.response, ReaderTracer.describe(sw1: rep.sw1, sw2: rep.sw2) + " (SM)" + (rep.data.isEmpty ? "" : " \(rep.data.count) bytes"),
                         wire: wireResponse, plain: rep.data + [rep.sw1, rep.sw2], component: .tagReader, sensitive: true)
            PassportLog.tagReader.debug(
                "Secure-messaging response unprotected",
                content: "Data: \(ReaderTracer.hex(rep.data))\nSW1: 0x\(binToHexRep(rep.sw1))\nSW2: 0x\(binToHexRep(rep.sw2))",
                sensitive: true,
                redactedMessage: "Secure-messaging response unprotected"
            )
        } else {
            PassportLog.tagReader.debug(
                "APDU response received",
                content: "Data: \(ReaderTracer.hex(rep.data))\nSW1: 0x\(binToHexRep(rep.sw1))\nSW2: 0x\(binToHexRep(rep.sw2))",
                sensitive: true,
                redactedMessage: "APDU response received"
            )
            tracer?.emit(.response, ReaderTracer.describe(sw1: rep.sw1, sw2: rep.sw2) + (rep.data.isEmpty ? "" : " \(rep.data.count) bytes"),
                         wire: wireResponse, component: .tagReader, sensitive: true)

        }
        
        if rep.sw1 != 0x90 || rep.sw2 != 0x00 {
            PassportLog.tagReader.error( "Error reading tag: sw1 - 0x\(binToHexRep(sw1)), sw2 - 0x\(binToHexRep(sw2))" )
            let tagError: NFCPassportReaderError
            if (rep.sw1 == 0x63 && rep.sw2 == 0x00) {
                tagError = NFCPassportReaderError.InvalidMRZKey
            } else {
                let errorMsg = self.decodeError(sw1: rep.sw1, sw2: rep.sw2)
                PassportLog.tagReader.error( "reason: \(errorMsg)" )
                tagError = NFCPassportReaderError.ResponseError( errorMsg, sw1, sw2 )
            }
            throw tagError
        }

        return rep
    }

    /// Sends a command as it is and returns the whole response, without applying secure messaging.
    private func transmit( _ cmd : NFCISO7816APDU ) async throws -> (Data, UInt8, UInt8) {
        commandCount += 1
        var (data, sw1, sw2): (Data, UInt8, UInt8)
        do {
            #if DEBUG
            if simulateLinkLossAtCommands.contains(commandCount) {
                tracer?.emit(.error, "Simulating link loss at command \(commandCount)")
                throw NFCReaderError(.readerTransceiveErrorTagResponseError)
            }
            #endif
            (data, sw1, sw2) = try await tag.sendCommand(apdu: cmd)
        } catch {
            tracer?.emit(.error, "Transmit failed: \(error.localizedDescription)")
            throw error
        }
        PassportLog.tagReader.debug( "TagReader - Received response, size \(data.count)b" )

        // Some commands may have bigger response than expected. Read the whole response using INS 0xC0 (GET RESPONSE).
        while (sw1 == 0x61) {
            let getResponseCmd = NFCISO7816APDU(instructionClass: 0x0, instructionCode: 0xC0, p1Parameter: 0x0, p2Parameter: 0x0, data: Data(), expectedResponseLength: Int(sw2))
            let nextSegment: Data
            // Overwrite sw1 and sw2.
            tracer?.emit(.command, "GET RESPONSE Le=\(sw2)", wire: encode(getResponseCmd), component: .tagReader)
            (nextSegment, sw1, sw2) = try await tag.sendCommand(apdu: getResponseCmd)
            PassportLog.tagReader.debug("Read remaining data. Accumulated: \(data.count + nextSegment.count)b. Last batch \(nextSegment.count)b. Still remaining: \(sw2)b")
            data += nextSegment
        }

        return (data, sw1, sw2)
    }

    /// Sends a command that is already protected with session keys this reader doesn't have. The response is returned
    /// as received, data followed by SW1 SW2, whatever the status word is.
    func sendRaw( apdu : [UInt8] ) async throws -> [UInt8] {
        guard let cmd = NFCISO7816APDU(data: Data(apdu)) else {
            throw NFCPassportReaderError.InvalidDataPassed( "Not a valid command APDU" )
        }
        tracer?.emit(.command, "\(describe(cmd)) (protected by the backend)", wire: encode(cmd), component: .tagReader, sensitive: true)

        let (data, sw1, sw2) = try await transmit( cmd )
        let response = [UInt8](data) + [sw1, sw2]
        tracer?.emit(.response, ReaderTracer.describe(sw1: sw1, sw2: sw2) + (data.isEmpty ? "" : " \(data.count) bytes"),
                     wire: response, component: .tagReader, sensitive: true)
        return response
    }

    private func decodeError( sw1: UInt8, sw2:UInt8 ) -> String {

        let errors : [UInt8 : [UInt8:String]] = [
            0x62: [0x00:"No information given",
                   0x81:"Part of returned data may be corrupted",
                   0x82:"End of file/record reached before reading Le bytes",
                   0x83:"Selected file invalidated",
                   0x84:"FCI not formatted according to ISO7816-4 section 5.1.5"],
            
            0x63: [0x81:"File filled up by the last write",
                   0x82:"Card Key not supported",
                   0x83:"Reader Key not supported",
                   0x84:"Plain transmission not supported",
                   0x85:"Secured Transmission not supported",
                   0x86:"Volatile memory not available",
                   0x87:"Non Volatile memory not available",
                   0x88:"Key number not valid",
                   0x89:"Key length is not correct",
                   0xC:"Counter provided by X (valued from 0 to 15) (exact meaning depending on the command)"],
            0x65: [0x00:"No information given",
                   0x81:"Memory failure"],
            0x67: [0x00:"Wrong length"],
            0x68: [0x00:"No information given",
                   0x81:"Logical channel not supported",
                   0x82:"Secure messaging not supported",
                   0x83:"Last command of the chain expected",
                   0x84:"Command chaining not supported"],
            0x69: [0x00:"No information given",
                   0x81:"Command incompatible with file structure",
                   0x82:"Security status not satisfied",
                   0x83:"Authentication method blocked",
                   0x84:"Referenced data invalidated",
                   0x85:"Conditions of use not satisfied",
                   0x86:"Command not allowed (no current EF)",
                   0x87:"Expected SM data objects missing",
                   0x88:"SM data objects incorrect"],
            0x6A: [0x00:"No information given",
                   0x80:"Incorrect parameters in the data field",
                   0x81:"Function not supported",
                   0x82:"File not found",
                   0x83:"Record not found",
                   0x84:"Not enough memory space in the file",
                   0x85:"Lc inconsistent with TLV structure",
                   0x86:"Incorrect parameters P1-P2",
                   0x87:"Lc inconsistent with P1-P2",
                   0x88:"Referenced data not found"],
            0x6B: [0x00:"Wrong parameter(s) P1-P2]"],
            0x6D: [0x00:"Instruction code not supported or invalid"],
            0x6E: [0x00:"Class not supported"],
            0x6F: [0x00:"No precise diagnosis"],
            0x90: [0x00:"Success"] //No further qualification
        ]
        
        // Special cases - where sw2 isn't an error but contains a value
        if sw1 == 0x61 {
            return "SW2 indicates the number of response bytes still available - (\(sw2) bytes still available)"
        } else if sw1 == 0x64 {
            return "State of non-volatile memory unchanged (SW2=00, other values are RFU)"
        } else if sw1 == 0x6C {
            return "Wrong length Le: SW2 indicates the exact length - (exact length :\(sw2))"
        }

        if let dict = errors[sw1], let errorMsg = dict[sw2] {
            return errorMsg
        }
        
        return "Unknown error - sw1: 0x\(binToHexRep(sw1)), sw2 - 0x\(binToHexRep(sw2)) "
    }
}


// MARK: - Trace helpers
@available(iOS 15, *)
extension TagReader {
    /// ISO 7816-4 encoding of a command (short, or extended when needed).
    func encode(_ apdu: NFCISO7816APDU) -> [UInt8] {
        let data = [UInt8](apdu.data ?? Data())
        let le = apdu.expectedResponseLength
        var out: [UInt8] = [apdu.instructionClass, apdu.instructionCode, apdu.p1Parameter, apdu.p2Parameter]
        let extended = data.count > 255 || le > 256
        if !data.isEmpty {
            out += extended ? [0x00, UInt8(data.count >> 8), UInt8(data.count & 0xFF)] : [UInt8(data.count)]
            out += data
        }
        if le > 0 {
            if extended {
                if data.isEmpty { out.append(0x00) }
                let v = le >= 65536 ? 0 : le
                out += [UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
            } else {
                out.append(le >= 256 ? 0x00 : UInt8(le))
            }
        }
        return out
    }

    /// One-line description of a (plain) command, e.g. "SELECT DG2" or "READ BINARY DG2 offset=160 len=160".
    func describe(_ apdu: NFCISO7816APDU) -> String {
        let data = [UInt8](apdu.data ?? Data())
        let le = apdu.expectedResponseLength
        let chained = apdu.instructionClass & 0x10 != 0 ? " (chained)" : ""
        switch apdu.instructionCode {
            case 0xA4:
                if apdu.p1Parameter == 0x04 {
                    currentFile = nil
                    return data == [0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01] ? "SELECT eMRTD application" : "SELECT AID \(binToHexRep(data))"
                }
                let name = data.isEmpty ? "MF" : ReaderTracer.fileName(data)
                currentFile = name
                return "SELECT \(name)"
            case 0xB0:
                let offset = (Int(apdu.p1Parameter & 0x7F) << 8) | Int(apdu.p2Parameter)
                return "READ BINARY \(currentFile ?? "?") offset=\(offset) len=\(le > 0 ? String(le) : "-")"
            case 0x84: return "GET CHALLENGE"
            case 0x82: return "EXTERNAL AUTHENTICATE"
            case 0x88: return "INTERNAL AUTHENTICATE"
            case 0xC0: return "GET RESPONSE"
            case 0x22:
                switch (apdu.p1Parameter, apdu.p2Parameter) {
                    case (0xC1, 0xA4): return "MSE:Set AT (PACE)"
                    case (0x41, 0xA4): return "MSE:Set AT (CA)"
                    case (0x41, 0xA6): return "MSE:Set KAT (CA)"
                    default: return String(format: "MSE %02X%02X", apdu.p1Parameter, apdu.p2Parameter)
                }
            case 0x86: return "GENERAL AUTHENTICATE" + chained
            default: return String(format: "INS %02X", apdu.instructionCode)
        }
    }
}

#endif
