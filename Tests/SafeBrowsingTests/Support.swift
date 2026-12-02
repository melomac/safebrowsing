import CryptoKit
import Foundation

/**
 SHA-256 of an expression.
 */
func hash(_ expression: String) -> [UInt8] {
    Array(SHA256.hash(data: Data(expression.utf8)))
}
