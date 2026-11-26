import Foundation

/**
 Whether a feature flag of the system is on, the way `os_feature_enabled` reads it.

 The function has no public header: it is found by its name.
 A feature the system doesn't define is off.
 */
func isFeatureEnabled(_ feature: String, domain: String) -> Bool {
    typealias FeatureEnabled = @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>) -> Bool

    // RTLD_DEFAULT, a macro that Swift does not import.
    guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "_os_feature_enabled_impl") else {
        return false
    }

    return unsafeBitCast(symbol, to: FeatureEnabled.self)(domain, feature)
}
