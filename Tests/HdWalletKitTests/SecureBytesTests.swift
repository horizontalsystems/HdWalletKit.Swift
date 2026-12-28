import HdWalletKit
import HsCryptoKit
import XCTest

class SecureBytesTests: XCTestCase {
    private let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".wordsList
    private let passphrases = ["", "TREZOR"]

    private func secure(_ string: String) -> SecureBytes {
        Data(string.utf8).withUnsafeBytes { SecureBytes(copying: $0) }
    }

    private func data(_ bytes: SecureBytes?) -> Data? {
        bytes?.withUnsafeBytes { Data($0) }
    }

    private func mnemonicUtf8() -> SecureBytes {
        secure(words.joined(separator: " "))
    }

    func testSeed() {
        for passphrase in passphrases {
            let seed = data(Mnemonic.seed(mnemonicUtf8: mnemonicUtf8(), passphraseUtf8: secure(passphrase)))

            XCTAssertNotNil(seed)
            XCTAssertEqual(seed, Mnemonic.seed(mnemonic: words, passphrase: passphrase))
        }

        XCTAssertEqual(data(Mnemonic.seed(mnemonicUtf8: mnemonicUtf8())), Mnemonic.seed(mnemonic: words))
        XCTAssertEqual(
            data(Mnemonic.seed(mnemonicUtf8: mnemonicUtf8(), passphraseUtf8: secure("TREZOR")))?.hex,
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        )
    }

    func testSeedNonStandard() {
        for passphrase in passphrases {
            let seed = data(Mnemonic.seedNonStandard(mnemonicUtf8: mnemonicUtf8(), passphraseUtf8: secure(passphrase)))

            XCTAssertNotNil(seed)
            XCTAssertEqual(seed, Mnemonic.seedNonStandard(mnemonic: words, passphrase: passphrase))
        }
    }

    func testSeedRejectsNonAscii() {
        let nonAsciiMnemonic = secure("superbe volume dénuder caribou donjon navire médaille réitérer instinct heureux ventouse barrage")

        XCTAssertNil(Mnemonic.seed(mnemonicUtf8: nonAsciiMnemonic))
        XCTAssertNil(Mnemonic.seedNonStandard(mnemonicUtf8: nonAsciiMnemonic))
        XCTAssertNil(Mnemonic.seed(mnemonicUtf8: mnemonicUtf8(), passphraseUtf8: secure("pässword")))
        XCTAssertNil(Mnemonic.seed(mnemonicUtf8: mnemonicUtf8(), prefix: "é"))
    }

    func testDerivedKey() throws {
        let paths: [(DerivationCurve, [String])] = [
            (.secp256k1, ["m", "m/44'/0'/0'", "m/44'/0'/0'/0/0", "m/84'/0'/0'/1/15", "44'/60'/0'/0/0"]),
            (.ed25519, ["m", "m/44'/501'/0'", "m/44'/501'/0'/0'", "m/44'/607'/0'"]),
        ]

        for passphrase in passphrases {
            let seedData = Mnemonic.seed(mnemonic: words, passphrase: passphrase)!
            let seed = Mnemonic.seed(mnemonicUtf8: mnemonicUtf8(), passphraseUtf8: secure(passphrase))!

            for (curve, paths) in paths {
                let keychain = HDKeychain(seed: seedData, xPrivKey: HDExtendedKeyVersion.xprv.rawValue, curve: curve)

                for path in paths {
                    let key = try data(HDPrivateKey.derivedKey(seed: seed, path: path, curve: curve))

                    XCTAssertEqual(key?.count, 32)
                    XCTAssertEqual(key, try keychain.derivedKey(path: path).raw, "\(curve) \(path)")
                }
            }
        }
    }

    func testDerivedKeyErrors() {
        let seed = Mnemonic.seed(mnemonicUtf8: mnemonicUtf8())!

        XCTAssertThrowsError(try HDPrivateKey.derivedKey(seed: seed, path: "m/44'/501'/0'/0", curve: .ed25519))
        XCTAssertThrowsError(try HDPrivateKey.derivedKey(seed: seed, path: "m/a/0"))
        XCTAssertThrowsError(try HDPrivateKey.derivedKey(seed: seed, path: "m/2147483648"))
    }
}
