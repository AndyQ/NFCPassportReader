//
//  SecureMessaging.swift
//  NFCTest
//
//  Created by Andy Qua on 09/06/2019.
//  Copyright © 2019 Andy Qua. All rights reserved.
//

import Foundation

public enum SecureMessagingSupportedAlgorithms {
    case DES
    case AES
}

#if !os(macOS)
import CoreNFC


/// This class implements the secure messaging protocol.
/// The class is a new layer that comes between the reader and the iso7816.
/// It gives a new transmit method that takes an APDU object formed by the iso7816 layer,
/// ciphers it following the doc9303 specification, sends the ciphered APDU to the reader
/// layer and returns the unciphered APDU.
@available(iOS 13, *)
public class SecureMessaging {
    private var ksenc : [UInt8]
    private var ksmac : [UInt8]
    private var ssc : [UInt8]
    private let algoName : SecureMessagingSupportedAlgorithms
    private let padLength : Int
    // Collect operation intermediates into one redacted trace event when debug logging is enabled.
    private var debugTrace: [String]?
        
    public init( encryptionAlgorithm : SecureMessagingSupportedAlgorithms = .DES, ksenc : [UInt8], ksmac : [UInt8], ssc : [UInt8]) {
        self.ksenc = ksenc
        self.ksmac = ksmac
        self.ssc = ssc
        self.algoName = encryptionAlgorithm
        self.padLength = algoName == .DES ? 8 : 16
    }

    private func beginDebugTrace() {
        debugTrace = PassportLog.secureMessaging.isDebugEnabled ? [] : nil
    }

    private func recordDebugValue(_ title: String, bytes: [UInt8]) {
        guard debugTrace != nil else { return }
        debugTrace?.append("\(title): \(ReaderTracer.hex(bytes))")
    }

    private func recordDebugValue(_ line: String) {
        debugTrace?.append(line)
    }

    private func finishDebugTrace(_ title: String, redactedMessage: String) {
        guard let debugTrace = debugTrace else { return }
        self.debugTrace = nil
        PassportLog.secureMessaging.debug(
            title,
            content: debugTrace.joined(separator: "\n"),
            sensitive: true,
            redactedMessage: redactedMessage
        )
    }

    /// Protect the apdu following the doc9303 specification
    func protect(apdu : NFCISO7816APDU, useExtendedMode: Bool = false ) throws -> NFCISO7816APDU {
        beginDebugTrace()
        defer { finishDebugTrace("Protect secure-messaging command", redactedMessage: "Command details redacted") }

        recordDebugValue("SSC before command", bytes: self.ssc)
        self.ssc = self.incSSC()
        let paddedSSC = algoName == .DES ? self.ssc : [UInt8](repeating: 0, count: 8) + ssc

        let cmdHeader = self.maskClassAndPad(apdu: apdu)
        var do87 : [UInt8] = []
        var do97 : [UInt8] = []
        
        var tmp = "Concatenate CmdHeader"
        if apdu.data != nil {
            tmp += " and DO87"
            do87 = try self.buildD087(apdu: apdu)
        }
        
        let isMSE = apdu.instructionCode == 0x22
        if apdu.expectedResponseLength > 0 && (isMSE ? apdu.expectedResponseLength < 256 : true) {
            tmp += " and DO97"
            do97 = try self.buildD097(apdu: apdu)
        }
        
        let M = cmdHeader + do87 + do97
        recordDebugValue("Command objects: \(tmp)")
        recordDebugValue("M", bytes: M)
        
        let N = pad(paddedSSC + M, blockSize:padLength)
        recordDebugValue("N (MAC input)", bytes: N)

        var CC = mac(algoName: algoName, key: self.ksmac, msg: N)
        if CC.count > 8 {
            CC = [UInt8](CC[0..<8])
        }
        recordDebugValue("CC (command MAC)", bytes: CC)
        
        let do8e = self.buildD08E(mac: CC)
        
        // If dataSize > 255 then it will be encoded in 3 bytes with the first byte being 0x00
        // otherwise its a single byte of size
        let size = do87.count + do97.count + do8e.count
        var dataSize: [UInt8]
        if size > 255 || (useExtendedMode && apdu.expectedResponseLength > 231) {
            dataSize = [0x00] + intToBin(size, pad: 4)
        } else {
            dataSize = intToBin(size)
        }
        var protectedAPDU = [UInt8](cmdHeader[0..<4]) + dataSize
        protectedAPDU += do87 + do97 + do8e
            
        // If the data is more that 255, specify the we are using extended length (0x00, 0x00)
        // Thanks to @filom for the fix!
        if size > 255 || (useExtendedMode && apdu.expectedResponseLength > 231) {
            protectedAPDU += [0x00,0x00]
        } else {
            protectedAPDU += [0x00]
        }
        recordDebugValue("Protected APDU", bytes: protectedAPDU)
        
        let newAPDU = NFCISO7816APDU(data:Data(protectedAPDU))!
        return newAPDU
    }

    /// Unprotect the APDU following the iso7816 specification
    func unprotect(rapdu : ResponseAPDU ) throws -> ResponseAPDU {
        beginDebugTrace()
        defer { finishDebugTrace("Unprotect secure-messaging response", redactedMessage: "Response details redacted") }

        var needCC = false
        var do87 : [UInt8] = []
        var do87Data : [UInt8] = []
        var do99 : [UInt8] = []
        //var do8e : [UInt8] = []
        var offset = 0
        
        recordDebugValue("SSC before response", bytes: self.ssc)
        self.ssc = self.incSSC()
        let paddedSSC = algoName == .DES ? self.ssc : [UInt8](repeating: 0, count: 8) + ssc
                
        // Check for a SM error.
        // A warning (SW1 = 62, e.g. 62 82 "end of file reached before reading Le bytes") can still carry a complete
        // secure-messaging response (DO'87'/DO'99'/DO'8E'). It has to be verified and decrypted like 90 00;
        // the warning is then reported from DO'99'.
        let isWarningWithSMData = rapdu.sw1 == 0x62 && !rapdu.data.isEmpty && [0x85, 0x87, 0x99].contains(rapdu.data[0])
        if (rapdu.sw1 != 0x90 || rapdu.sw2 != 0x00) && !isWarningWithSMData {
            recordDebugValue("Response status: \(binToHexRep(rapdu.sw1)) \(binToHexRep(rapdu.sw2))")
            return rapdu
        }

        let rapduBin = rapdu.data + [rapdu.sw1, rapdu.sw2]
        recordDebugValue("Protected RAPDU", bytes: rapduBin)
        
        // DO'87'
        // Mandatory if data is returned, otherwise absent
        if rapduBin[0] == 0x87 {
            let (encDataLength, o) = try asn1Length([UInt8](rapduBin[1...]))
            offset = 1 + o
            
            if rapduBin[offset] != 0x1 {
                throw NFCPassportReaderError.D087Malformed
            }
            
            do87 = [UInt8](rapduBin[0 ..< offset + Int(encDataLength)])
            do87Data = [UInt8](rapduBin[offset+1 ..< offset + Int(encDataLength)])
            offset += Int(encDataLength)
            needCC = true
            recordDebugValue("DO'87'", bytes: do87)
        }
        
        //DO'99'
        // Mandatory, only absent if SM error occurs
        guard rapduBin.count >= offset + 5 else {
            PassportLog.secureMessaging.error("size error")
            let returnSw1 = (rapduBin.count >= offset+3) ? rapduBin[offset+2] : 0;
            let returnSw2 = (rapduBin.count >= offset+4) ? rapduBin[offset+3] : 0;
            return ResponseAPDU(data: [], sw1: returnSw1, sw2: returnSw2);
        }

        do99 = [UInt8](rapduBin[offset..<offset+4])
        let sw1 = rapduBin[offset+2]
        let sw2 = rapduBin[offset+3]
        offset += 4
        needCC = true
        recordDebugValue("DO'99'", bytes: do99)
        
        if do99[0] != 0x99 && do99[1] != 0x02 {
            //SM error, return the error code
            return ResponseAPDU(data: [], sw1: sw1, sw2: sw2)
        }
        
        // DO'8E'
        //Mandatory if DO'87' and/or DO'99' is present
        if rapduBin[offset] == 0x8E {
            let ccLength : Int = Int(binToHex(rapduBin[offset+1]))
            let CC = [UInt8](rapduBin[offset+2 ..< offset+2+ccLength])
            recordDebugValue("DO'8E'", bytes: [UInt8](rapduBin[offset ..< offset+2+ccLength]))
            // do8e = [UInt8](rapduBin[offset ..< offset+2+ccLength])
            
            // CheckCC
            var tmp = ""
            if do87.count > 0 {
                tmp += " DO'87"
            }
            if do99.count > 0 {
                tmp += " DO'99"
            }
            recordDebugValue("MAC input objects:\(tmp)")
            let K = pad(paddedSSC + do87 + do99, blockSize:padLength)
            recordDebugValue("K (MAC input)", bytes: K)
            var CCb = mac(algoName: algoName, key: self.ksmac, msg: K)
            if CCb.count > 8 {
                CCb = [UInt8](CCb[0..<8])
            }
            recordDebugValue("CC expected", bytes: CCb)
            
            let res = (CC == CCb)
            recordDebugValue("CC received", bytes: CC)
            recordDebugValue("MAC matches: \(res)")
            
            if !res {
                throw NFCPassportReaderError.InvalidResponseChecksum
            }
        }
        else if needCC {
            throw NFCPassportReaderError.MissingMandatoryFields
        }
        
        var data : [UInt8] = []
        if do87Data.count > 0 {
            
            let dec : [UInt8]
            if algoName == .DES {
                dec = tripleDESDecrypt(key: self.ksenc, message: do87Data, iv: [0,0,0,0,0,0,0,0])
            } else {
                // for AES the IV is the ssc with AES/EBC/NOPADDING
                let paddedssc = [UInt8](repeating: 0, count: 8) + ssc
                let iv = AESECBEncrypt(key: ksenc, message: paddedssc)
                dec = AESDecrypt(key: self.ksenc, message: do87Data, iv: iv)
            }

            // There is a payload
            data = unpad(dec)
            recordDebugValue("Decrypted response data", bytes: data)
        }
        
        recordDebugValue("Unprotected response data", bytes: data)
        recordDebugValue("Response status: \(binToHexRep(sw1)) \(binToHexRep(sw2))")
        return ResponseAPDU(data: data, sw1: sw1, sw2: sw2)
    }

    func maskClassAndPad(apdu : NFCISO7816APDU ) -> [UInt8] {
        let res = pad([0x0c, apdu.instructionCode, apdu.p1Parameter, apdu.p2Parameter], blockSize: padLength)
        recordDebugValue("Padded command header", bytes: res)
        return res
    }
    
    func buildD087(apdu : NFCISO7816APDU) throws -> [UInt8] {
        let cipher = [0x01] + self.padAndEncryptData(apdu)
        let res = try [0x87] + toAsn1Length(cipher.count) + cipher
        recordDebugValue("DO'87'", bytes: res)
        return res
    }
    
    func padAndEncryptData(_ apdu : NFCISO7816APDU) -> [UInt8] {
        // Pad the data, encrypt data with KSenc and build DO'87
        let data = [UInt8](apdu.data!)
        let paddedData = pad( data, blockSize: padLength )
        
        let enc : [UInt8]
        if algoName == .DES {
            enc = tripleDESEncrypt(key: self.ksenc, message: paddedData, iv: [0,0,0,0,0,0,0,0])
        } else {
            // for AES the IV is the ssc with AES/EBC/NOPADDING
            let paddedssc = [UInt8](repeating: 0, count: 8) + ssc
            let iv = AESECBEncrypt(key: ksenc, message: paddedssc)
            enc = AESEncrypt(key: self.ksenc, message: paddedData, iv: iv)
        }
        
        recordDebugValue("Padded command data", bytes: paddedData)
        recordDebugValue("Encrypted command data", bytes: enc)
        return enc
    }
    
    func incSSC() -> [UInt8] {
        let val = binToHex(self.ssc) + 1
        
        // This needs to be fully zero padded - to 8 bytes = i.e. if SSC is 1 it should return [0x0,0x0,0x0,0x0,0x0,0x0,0x0,0x1]
        // NOT [0x1]
        let updatedSSC = withUnsafeBytes(of: val.bigEndian, Array.init)
        recordDebugValue("SSC", bytes: updatedSSC)
        return updatedSSC
    }
    
    func buildD08E(mac : [UInt8]) -> [UInt8] {
        let res : [UInt8] = [0x8E, UInt8(mac.count)] + mac
        recordDebugValue("DO'8E'", bytes: res)
        return res
    }

    func buildD097(apdu : NFCISO7816APDU) throws -> [UInt8] {
        let le = apdu.expectedResponseLength
        var binLe = intToBin(le)
        if (le == 256 || le == 65536) {
            binLe = [0x00] + (le > 256 ? [0x00] : [])
        }
        
        let res : [UInt8] = try [0x97] + toAsn1Length(binLe.count) + binLe
        recordDebugValue("DO'97'", bytes: res)
        return res
    }
    
}
#endif
