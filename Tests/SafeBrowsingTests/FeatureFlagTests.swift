import Foundation
@testable import SafeBrowsing
import Testing

struct FeatureFlagTests {
    @Test func `feature the system does not define is off`() {
        #expect(!isFeatureEnabled("NoSuchFeature", domain: "XProtect"))
        #expect(!isFeatureEnabled("NoSuchFeature", domain: "NoSuchDomain"))
    }

    @Test func `answer of Apple Intelligence is kept only with its feature flag`() {
        #expect(!keeps(provider: "SSBProviderAppleIntelligence", appleIntelligence: false))
        #expect(keeps(provider: "SSBProviderAppleIntelligence", appleIntelligence: true))
        #expect(keeps(provider: "SSBProviderApple", appleIntelligence: false))
    }
}
