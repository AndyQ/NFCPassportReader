//
//  ChipAuthChallenge.swift
//  NFCPassportReader
//

import Foundation

/// Gets a Chip Authentication challenge from a backend that verifies the chip itself.
///
/// Called once the data groups are read. DG14 and the SOD are always among them (when the chip has them), so the
/// backend can check that the SOD signs DG14 before it hands out a challenge.
///
/// The chip stays connected while this runs and iOS ends the connection after about 20 seconds, so answer quickly.
/// If the link to the chip drops, the read reconnects and calls this again: return a new challenge every time.
/// An error thrown here ends the read.
public typealias ChipAuthChallengeProvider = (NFCPassportModel) async throws -> ChipAuthChallenge

/// A Chip Authentication challenge whose ephemeral private key and session keys stay on a backend.
public struct ChipAuthChallenge {
    /// Chip Authentication protocol OID from DG14, e.g. `0.4.0.127.0.7.2.2.3.2.2` (id-CA-ECDH-AES-CBC-CMAC-128).
    public let protocolOid : String

    /// Key ID of the DG14 public key the challenge was made for, or `nil` if DG14 gives none.
    public let keyId : Int?

    /// The backend's ephemeral public key: an uncompressed point for ECDH, the public value for DH.
    public let ephemeralPublicKey : [UInt8]

    /// Complete command APDUs, already protected with the new session keys. Sent unchanged and in this order.
    public let proofCommands : [[UInt8]]

    public init( protocolOid : String, keyId : Int?, ephemeralPublicKey : [UInt8], proofCommands : [[UInt8]] ) {
        self.protocolOid = protocolOid
        self.keyId = keyId
        self.ephemeralPublicKey = ephemeralPublicKey
        self.proofCommands = proofCommands
    }
}
