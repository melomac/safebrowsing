/**
 Safe Browsing lookups using the SafariSafeBrowsing private framework, the way the `ASBSOracle` of `xprotectd` does.

 Each lookup is written to the unified log: subsystem `asbs`, category `lookup`.
 A result is at the debug level, an error at the error level.
 */

import Foundation
import os

private let logger = Logger(subsystem: "asbs", category: "lookup")

// MARK: Private classes

// The framework has no header. Each protocol declares what is used of the class of the same name:
// a required member is assumed to be there, an optional one can be missing on some macOS.
// An object is checked against its protocol before it is cast to it.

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

    // New in macOS 15.
    @objc optional var isGlobalCache: Bool { get }
}

/**
 Whether an object has what an Objective-C protocol declares.

 The object must have each required method of the protocol. An optional method can be missing.
 A method the object has must take and return the same types as in the protocol:

 ```
 protocol                                class of the object
 ──────────────────────────────────      ────────────────────────
 required   isPhishing      B16@0:8      isPhishing      B16@0:8      same types: fine
 required   isMalware       B16@0:8      isMalware       @16@0:8      other types: no
 required   provider        @16@0:8      missing                      no
 optional   isGlobalCache   B16@0:8      missing                      fine, it reads as nil
 ```

 The types are the ones of the runtime: `B` is a Boolean and `@` an object, of any class.
 */
func responds(_ object: AnyObject, to protocol: Protocol) -> Bool {
    for isRequired in [true, false] {
        var count: UInt32 = 0
        let methods = protocol_copyMethodDescriptionList(`protocol`, isRequired, true, &count)

        defer { free(methods) }
        for description in UnsafeBufferPointer(start: methods, count: Int(count)) {
            guard
                let name = description.name,
                let types = description.types
            else {
                return false
            }

            if let method = class_getInstanceMethod(object_getClass(object), name) {
                guard
                    let found = method_getTypeEncoding(method),
                    strcmp(found, types) == 0
                else {
                    return false
                }
            } else if isRequired {
                return false
            }
        }
    }

    return true
}

/**
 The shared `SSBLookupContext` of the framework, as it is: an object to check against a protocol before it is cast to it.

 - Throws: `LookupError.unavailable` when the framework could not be loaded, or does not have this object.
 */
func sharedLookupContextObject() throws -> AnyObject {
    let selector = NSSelectorFromString("sharedLookupContext")

    guard
        Library.isSafariSafeBrowsingLoaded,
        let lookupContext = NSClassFromString("SSBLookupContext") as? NSObject.Type,
        lookupContext.responds(to: selector),
        let shared = lookupContext.perform(selector)?.takeUnretainedValue()
    else {
        throw LookupError.unavailable
    }

    return shared
}

private func sharedLookupContext() throws -> any SSBLookupContext {
    let shared = try sharedLookupContextObject()

    guard responds(shared, to: (any SSBLookupContext).self) else {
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

extension LookupResult {
    /**
     The result of the framework, with the verdict of each provider.

     - Throws: `LookupError.unavailable` when the result, or one of its providers, does not have what its protocol declares.
     */
    init(url: URL, milliseconds: Int, _ result: AnyObject) throws {
        guard responds(result, to: (any SSBLookupResult).self) else {
            throw LookupError.unavailable
        }

        self.url = url
        self.milliseconds = milliseconds
        // The framework does not say which expression of the URL matched.
        self.expression = nil
        self.services = try unsafeBitCast(result, to: (any SSBLookupResult).self).serviceLookupResults.compactMap {
            guard responds($0, to: (any SSBServiceLookupResult).self) else {
                throw LookupError.unavailable
            }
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
                    continuation.resume(with: Result { try LookupResult(url: url, milliseconds: milliseconds, result) })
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
    try await lookUp(normalizedURL(string))
}
