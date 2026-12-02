/**
 Safe Browsing lookups using the SafariSafeBrowsing private framework, the way the `ASBSOracle` of `xprotectd` does.

 Each lookup is written to the unified log: subsystem `asbs`, category `lookup`.
 A result is at the debug level, an error at the error level.
 */

import Foundation
import os

private let logger = Logger(subsystem: "asbs", category: "lookup")

private let frameworkPath = "/System/Library/PrivateFrameworks/SafariSafeBrowsing.framework/SafariSafeBrowsing"

// MARK: Private classes

// The framework has no header: each protocol declares the selectors in use of the class of the same name,
// and an instance is cast to it.

@objc private protocol SSBLookupContext {
    @objc(_forceLookUpURL:completionHandler:)
    func forceLookUp(_ url: URL, completionHandler: @escaping @Sendable (AnyObject?, NSError?) -> Void)
}

@objc private protocol SSBLookupResult {
    var serviceLookupResults: [AnyObject] { get }
}

@objc private protocol SSBServiceLookupResult {
    var provider: String { get }
    var isPhishing: Bool { get }
    var isMalware: Bool { get }
    var isUnwantedSoftware: Bool { get }
    var isKnownToBeUnsafe: Bool { get }
    var isGlobalCache: Bool { get }
}

private func sharedLookupContext() throws -> any SSBLookupContext {
    guard
        dlopen(frameworkPath, RTLD_LAZY) != nil,
        let lookupContext = NSClassFromString("SSBLookupContext") as? NSObject.Type,
        let shared = lookupContext.perform(NSSelectorFromString("sharedLookupContext"))?.takeUnretainedValue(),
        shared.responds(to: NSSelectorFromString("_forceLookUpURL:completionHandler:"))
    else {
        throw LookupError.unavailable
    }

    return unsafeBitCast(shared, to: (any SSBLookupContext).self)
}

// MARK: Apple Intelligence

// `xprotectd` leaves out the answer of this provider unless this feature flag is on.
private let appleIntelligenceProvider = "SSBProviderAppleIntelligence"
private let isAppleIntelligenceEnabled = isFeatureEnabled("ASBSAppleIntelligence", domain: "XProtect")

/**
 Whether the answer of a provider is kept, the way `xprotectd` decides it.
 */
func keeps(provider: String, appleIntelligence: Bool) -> Bool {
    provider != appleIntelligenceProvider || appleIntelligence
}

private extension LookupResult {
    init(url: URL, milliseconds: Int, _ result: AnyObject) {
        self.url = url
        self.milliseconds = milliseconds
        self.services = unsafeBitCast(result, to: (any SSBLookupResult).self).serviceLookupResults.compactMap {
            let service = unsafeBitCast($0, to: (any SSBServiceLookupResult).self)

            guard keeps(provider: service.provider, appleIntelligence: isAppleIntelligenceEnabled) else {
                return nil
            }

            return ServiceLookupResult(
                provider: service.provider,
                isPhishing: service.isPhishing,
                isMalware: service.isMalware,
                isUnwantedSoftware: service.isUnwantedSoftware,
                isKnownToBeUnsafe: service.isKnownToBeUnsafe,
                isGlobalCache: service.isGlobalCache,
            )
        }
    }
}

// MARK: - Lookup

/**
 Look up a URL with the Safe Browsing service of the system.

 ```swift
 let result = try await lookUp(url)
 result.services.contains { $0.isPhishing }      // true
 print(try result.json())                        // {"milliseconds":…,"services":[…],"url":"…"}
 ```
 */
public func lookUp(_ url: URL) async throws -> LookupResult {
    do {
        let context = try sharedLookupContext()
        let start = ContinuousClock.now
        let result: LookupResult = try await withCheckedThrowingContinuation { continuation in
            context.forceLookUp(url) { result, error in
                let milliseconds = Int((ContinuousClock.now - start) / .milliseconds(1))

                if let error {
                    continuation.resume(throwing: error)
                } else if let result {
                    continuation.resume(returning: LookupResult(url: url, milliseconds: milliseconds, result))
                } else {
                    continuation.resume(throwing: LookupError.noResult)
                }
            }
        }
        let providers = result.services.filter(\.isKnownToBeUnsafe).map(\.provider).joined(separator: ", ")

        logger.debug("Look up \(url.absoluteString, privacy: .public): \(providers.isEmpty ? "not flagged" : "flagged by \(providers)", privacy: .public), \(result.milliseconds) ms")

        return result
    } catch {
        logger.error("Look up \(url.absoluteString, privacy: .public): error: \(error.localizedDescription, privacy: .public)")
        throw error
    }
}

/**
 Look up a domain name or a URL, normalized with the URL parser of curl first, the way `xprotectd` does.

 The scheme is guessed when there is none: `example.com/path` is looked up as `http://example.com/path`.
 */
public func lookUp(_ string: String) async throws -> LookupResult {
    guard let normalized = normalize(string), let url = URL(string: normalized) else {
        throw LookupError.invalidURL(string)
    }

    return try await lookUp(url)
}
