import Foundation
import HsCryptoKit

public enum Mnemonic {
    public enum WordCount: Int, CaseIterable {
        case twelve = 12
        case fifteen = 15
        case eighteen = 18
        case twentyOne = 21
        case twentyFour = 24

        var bitLength: Int {
            rawValue / 3 * 32
        }

        var checksumLength: Int {
            rawValue / 3
        }
    }

    public enum Language: CaseIterable {
        case english
        case japanese
        case korean
        case spanish
        case simplifiedChinese
        case traditionalChinese
        case french
        case italian
        case czech
        case portuguese
    }

    public enum ValidationError: Error {
        case invalidWords(count: Int)
        case invalidWord(index: Int)
        case invalidChecksum
    }

    enum MnemonicError: Error {
        case randomBytesError
    }

    public static func generate(wordCount: WordCount = .twelve, language: Language = .english) throws -> [String] {
        let byteCount = wordCount.bitLength / 8
        var bytes = Data(count: byteCount)

        let status = bytes.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, byteCount, $0.baseAddress!.assumingMemoryBound(to: UInt8.self))
        }

        guard status == errSecSuccess else { throw MnemonicError.randomBytesError }
        return generate(entropy: bytes, language: language)
    }

    public static func generate(entropy: Data, language: Language = .english) -> [String] {
        let list = wordList(for: language)
        var bin = String(entropy.flatMap { ("00000000" + String($0, radix: 2)).suffix(8) })

        let hash = Crypto.sha256(entropy)
        let bits = entropy.count * 8
        let cs = bits / 32

        let hashbits = String(hash.flatMap { ("00000000" + String($0, radix: 2)).suffix(8) })
        let checksum = String(hashbits.prefix(cs))
        bin += checksum

        var mnemonic = [String]()
        for i in 0 ..< (bin.count / 11) {
            let wi = Int(bin[bin.index(bin.startIndex, offsetBy: i * 11) ..< bin.index(bin.startIndex, offsetBy: (i + 1) * 11)], radix: 2)!
            mnemonic.append(String(list[wi]))
        }
        return mnemonic
    }

    public static func seed(mnemonic m: [String], prefix: String = "mnemonic", passphrase: String = "", iterations: Int = 2048) -> Data? {
        let mnemonic = m.joined(separator: " ").decomposedStringWithCompatibilityMapping
        let salt = (prefix + passphrase).decomposedStringWithCompatibilityMapping.data(using: .utf8)!
        let seed = Crypto.deriveKey(password: mnemonic, salt: salt, iterations: iterations, keyLength: 64)
        return seed
    }

    public static func seedNonStandard(mnemonic m: [String], passphrase: String = "") -> Data? {
        let mnemonic = m.joined(separator: " ")
        let salt = ("mnemonic" + passphrase).decomposedStringWithCompatibilityMapping.data(using: .utf8)!
        let seed = Crypto.deriveKeyNonStandard(password: mnemonic, salt: salt, iterations: 2048, keyLength: 64)
        return seed
    }

    /// Derives the BIP39 seed from the UTF-8 bytes of the mnemonic (words joined by single spaces) without creating
    /// `String` or `Data` copies of the secret.
    ///
    /// Only ASCII input is supported, because it needs no NFKD normalization. Returns `nil` if the mnemonic, the
    /// passphrase or the prefix contains non-ASCII bytes: use `seed(mnemonic:prefix:passphrase:iterations:)` then.
    public static func seed(mnemonicUtf8: SecureBytes, passphraseUtf8: SecureBytes = SecureBytes(count: 0), prefix: String = "mnemonic", iterations: Int = 2048) -> SecureBytes? {
        let prefix = Array(prefix.utf8)

        guard isAscii(mnemonicUtf8), isAscii(passphraseUtf8), prefix.allSatisfy({ $0 < 0x80 }) else {
            return nil
        }

        let salt = SecureBytes(count: prefix.count + passphraseUtf8.count)
        salt.withUnsafeMutableBytes { saltBytes in
            saltBytes.copyBytes(from: prefix)
            passphraseUtf8.withUnsafeBytes { passphraseBytes in
                UnsafeMutableRawBufferPointer(rebasing: saltBytes[prefix.count...]).copyMemory(from: passphraseBytes)
            }
        }

        return Crypto.deriveKey(password: mnemonicUtf8, salt: salt, iterations: iterations, keyLength: 64)
    }

    /// Buffer-based counterpart of `seedNonStandard(mnemonic:passphrase:)`. The non-standard seed differs from the
    /// standard one only for non-ASCII mnemonics, so for the ASCII input supported here the result is the same as
    /// `seed(mnemonicUtf8:passphraseUtf8:)`. Returns `nil` for non-ASCII input.
    public static func seedNonStandard(mnemonicUtf8: SecureBytes, passphraseUtf8: SecureBytes = SecureBytes(count: 0)) -> SecureBytes? {
        seed(mnemonicUtf8: mnemonicUtf8, passphraseUtf8: passphraseUtf8)
    }

    private static func isAscii(_ bytes: SecureBytes) -> Bool {
        bytes.withUnsafeBytes { $0.allSatisfy { $0 < 0x80 } }
    }

    private static func seedBits(words: [String], list: [String]) throws -> String {
        var seedBits = ""
        try words.enumerated().forEach { index, word in
            guard let listIndex = list.firstIndex(of: word) else {
                throw ValidationError.invalidWord(index: index)
            }

            let binaryString = String(listIndex, radix: 2).pad(toSize: 11)

            seedBits.append(contentsOf: binaryString)
        }
        return seedBits
    }

    private static func seedBitsForLanguage(words: [String]) throws -> String {
        var wrongWordIndex = 0

        for language in (Language.allCases.map { wordList(for: $0).map(String.init) }) {
            do {
                return try seedBits(words: words, list: language)
            } catch {
                if case let ValidationError.invalidWord(index) = error {
                    wrongWordIndex = wrongWordIndex < index ? index : wrongWordIndex
                }
            }
        }

        throw ValidationError.invalidWord(index: wrongWordIndex)
    }

    public static func validate(words: [String]) throws {
        guard let wordCount = WordCount(rawValue: words.count) else {
            throw ValidationError.invalidWords(count: words.count)
        }

        let seedBits = try seedBitsForLanguage(words: words)
        let checksumLength = wordCount.checksumLength
        let dataBitsLength = seedBits.count - checksumLength

        let dataBits = String(seedBits.prefix(dataBitsLength))
        let checksumBits = String(seedBits.suffix(checksumLength))

        guard let dataBytes = dataBits.bitStringToBytes() else {
            throw ValidationError.invalidChecksum
        }

        let hash = Crypto.sha256(dataBytes)
        let hashBits = hash.toBitArray().joined(separator: "").prefix(checksumLength)

        guard hashBits == checksumBits else {
            throw ValidationError.invalidChecksum
        }
    }

    public static func isValid(words: [String]) -> Bool {
        do {
            try validate(words: words)
            return true
        } catch {
            return false
        }
    }

    public static func wordList(for language: Language) -> [String.SubSequence] {
        switch language {
        case .english:
            return WordList.english
        case .japanese:
            return WordList.japanese
        case .korean:
            return WordList.korean
        case .spanish:
            return WordList.spanish
        case .simplifiedChinese:
            return WordList.simplifiedChinese
        case .traditionalChinese:
            return WordList.traditionalChinese
        case .french:
            return WordList.french
        case .italian:
            return WordList.italian
        case .czech:
            return WordList.czech
        case .portuguese:
            return WordList.portuguese
        }
    }

    public static func language(words: [String]) -> Mnemonic.Language? {
        for language in Language.allCases {
            do {
                _ = try seedBits(words: words, list: wordList(for: language).map(String.init))
                return language
            } catch {}
        }

        return nil
    }
}
