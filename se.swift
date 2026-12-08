// What seals vault keys when Inkan is not installed: a Secure Enclave key that needs
// Touch ID, asked for in the system's own prompt. Exported to Go through a C ABI (se.go).
//
// A key's dataRepresentation is an opaque handle only this Mac's Secure Enclave can use.
// The Secure Enclave, not this process, checks Touch ID when the private key is used.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

private let info = Data("ffsop-vault-v1".utf8)


private func give(_ d: Data, _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ len: UnsafeMutablePointer<Int>) {
    let p = malloc(max(d.count, 1))!.assumingMemoryBound(to: UInt8.self)
    d.copyBytes(to: p, count: d.count)
    out.pointee = p
    len.pointee = d.count
}

/// 2 if nobody approved (cancelled, failed, or could not be asked), 1 for any other error.
private func fail(_ e: Error, _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ len: UnsafeMutablePointer<Int>) -> Int32 {
    give(Data("\(e)".utf8), out, len)
    var ns: NSError? = e as NSError
    while let n = ns {
        if n.domain == LAErrorDomain { return 2 }
        if n.domain == NSOSStatusErrorDomain && [errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed].contains(OSStatus(n.code)) { return 2 }
        ns = n.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    return 1
}

private struct Bad: Error, CustomStringConvertible {
    var description: String
}

private func access() throws -> SecAccessControl {
    var e: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &e) else {
        throw e!.takeRetainedValue() as Error
    }
    return ac
}

private func kek(_ shared: SharedSecret, _ ephPub: Data, _ sePub: Data) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: ephPub + sePub, sharedInfo: info, outputByteCount: 32)
}

/// What is sealed is bound to its place (account and vault): opening it as another vault's fails.
private struct Seal: Codable {
    var place: Data
    var key: Data = Data()    // the Secure Enclave key's handle
    var blob: Data = Data()   // to seal: the vault's key. sealed: ephemeral public key (65 bytes), AES-GCM box
}

/// JSON [Seal] in, sealed, to a key made here for them alone. Never prompts.
@_cdecl("se_seal")
public func se_seal(_ req: UnsafePointer<UInt8>, _ reqLen: Int,
                    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    do {
        guard SecureEnclave.isAvailable else { throw Bad(description: "this Mac has no Secure Enclave") }
        var seals = try JSONDecoder().decode([Seal].self, from: Data(bytes: req, count: reqLen))
        let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access())
        let sePub = se.publicKey.x963Representation
        for i in seals.indices {
            let eph = P256.KeyAgreement.PrivateKey()
            let ephPub = eph.publicKey.x963Representation
            let shared = try eph.sharedSecretFromKeyAgreement(with: se.publicKey)
            let box = try AES.GCM.seal(seals[i].blob, using: kek(shared, ephPub, sePub), authenticating: seals[i].place)
            seals[i].key = se.dataRepresentation
            seals[i].blob = ephPub + box.combined!
        }
        give(try JSONEncoder().encode(seals), out, outLen)
        return 0
    } catch {
        return fail(error, out, outLen)
    }
}

/// JSON [Seal] in, the same opened out, after one Touch ID whose prompt shows reason.
@_cdecl("se_open")
public func se_open(_ req: UnsafePointer<UInt8>, _ reqLen: Int, _ reason: UnsafePointer<CChar>,
                    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    do {
        var seals = try JSONDecoder().decode([Seal].self, from: Data(bytes: req, count: reqLen))
        let ctx = LAContext()
        ctx.localizedReason = String(cString: reason)
        // Approve the use once, with the keys' own rules: each key use below is then satisfied by ctx.
        let done = DispatchSemaphore(value: 0)
        var refusal: Error?
        ctx.evaluateAccessControl(try access(), operation: .useKeyKeyExchange, localizedReason: ctx.localizedReason) { ok, e in
            if !ok { refusal = e ?? LAError(.authenticationFailed) }
            done.signal()
        }
        done.wait()
        if let refusal { throw refusal }
        for i in seals.indices {
            let b = seals[i].blob
            guard b.count > 65 else { throw Bad(description: "a stored vault key is truncated") }
            let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: seals[i].key, authenticationContext: ctx)
            let ephPub = Data(b.prefix(65))
            let shared = try se.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephPub))
            seals[i].blob = try AES.GCM.open(AES.GCM.SealedBox(combined: Data(b.dropFirst(65))), using: kek(shared, ephPub, se.publicKey.x963Representation), authenticating: seals[i].place)
        }
        give(try JSONEncoder().encode(seals), out, outLen)
        return 0
    } catch {
        return fail(error, out, outLen)
    }
}
