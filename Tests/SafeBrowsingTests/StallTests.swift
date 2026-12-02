import Foundation
@testable import SafeBrowsing
import Testing

struct StallTests {
    /**
     The URL of the lookups.
     */
    func url() throws -> URL {
        try #require(URL(string: "http://example.com/"))
    }

    /**
     A lookup that takes each of these times in turn, in milliseconds, then the last one again,
     and the number of lookups made so far.
     */
    func lookup(taking milliseconds: [Int]) throws -> (() -> LookupResult, () -> Int) {
        let url = try self.url()
        var calls = 0

        return ({
            let time = milliseconds[min(calls, milliseconds.count - 1)]

            calls += 1
            return LookupResult(url: url, services: [ServiceLookupResult(provider: "SSBProviderApple")], milliseconds: time)
        }, { calls })
    }

    @Test func `lookup is stalled when it took the 5 seconds the service gives a provider`() throws {
        let url = try self.url()
        let flagged = [ServiceLookupResult(provider: "SSBProviderGoogle", isMalware: true, isKnownToBeUnsafe: true)]

        #expect(!LookupResult(url: url, services: [], milliseconds: 0).isStalled)
        #expect(!LookupResult(url: url, services: [], milliseconds: 4999).isStalled)
        #expect(LookupResult(url: url, services: [], milliseconds: 5000).isStalled)
        // A provider can flag the URL while another one does not answer: the wait is needed all the same.
        #expect(LookupResult(url: url, services: flagged, milliseconds: 5445).isStalled)
    }

    @Test func `lookup that is answered in time is made once, with no wait`() async throws {
        let (lookup, calls) = try self.lookup(taking: [27])
        var waits = [Duration]()
        let result = try await lookUp(self.url(), retry: 3, wait: .seconds(60), willWait: { waits.append($0) }, lookup: lookup)

        #expect(!result.isStalled)
        #expect(calls() == 1)
        #expect(waits.isEmpty)
    }

    @Test func `stalled lookup is made again after a wait, until a provider answers`() async throws {
        let (lookup, calls) = try self.lookup(taking: [5445, 5721, 27])
        var waits = [Duration]()
        let result = try await lookUp(self.url(), retry: 4, wait: .milliseconds(1), willWait: { waits.append($0) }, lookup: lookup)

        #expect(!result.isStalled)
        #expect(result.milliseconds == 27)
        #expect(calls() == 3)
        // One wait after each stall.
        #expect(waits == [.milliseconds(1), .milliseconds(1)])
    }

    @Test func `lookup that stalls every time is given up, and the wait follows the last one too`() async throws {
        let (lookup, calls) = try self.lookup(taking: [5445])
        var waits = 0
        let result = try await lookUp(self.url(), retry: 2, wait: .milliseconds(1), willWait: { _ in waits += 1 }, lookup: lookup)

        #expect(result.isStalled)
        #expect(calls() == 3)
        // The lookup of the next name must not land in the time the service asks its provider nothing.
        #expect(waits == 3)
    }

    @Test func `error of a lookup is thrown as is`() async throws {
        await #expect(throws: LookupError.noResult) {
            try await lookUp(self.url(), retry: 3, wait: .milliseconds(1), willWait: nil) {
                throw LookupError.noResult
            }
        }
    }
}
