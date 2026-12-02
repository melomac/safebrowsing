import Foundation
import notify
import os
@testable import SafeBrowsing
import Testing

struct DatabaseUpdateTests {
    /**
     How many times the listening was stopped.
     */
    let stops = OSAllocatedUnfairLock(initialState: 0)

    /**
     What listens to a service that is done with these providers as soon as it is listened to.
     */
    func observe(_ providers: String...) -> (@escaping @Sendable (String) -> Void) -> @Sendable () -> Void {
        { [stops] handler in
            providers.forEach(handler)

            return { stops.withLock { $0 += 1 } }
        }
    }

    @Test func `update is over when the service is done with each provider`() async throws {
        let result = try await updateDatabases(
            timeout: .seconds(60),
            settleTime: .seconds(60),
            providers: ["google", "apple"],
            forceUpdate: { $0(nil) },
            observe: self.observe("apple", "google", "google"),
        )

        #expect(result.isComplete)
        #expect(result == DatabaseUpdateResult(updated: ["apple", "google"], notUpdated: []))
        #expect(result.description == "apple updated, google updated")
        #expect(self.stops.withLock { $0 } == 1)
    }

    @Test func `provider that is done later is waited for`() async throws {
        let result = try await updateDatabases(timeout: .seconds(60), settleTime: .seconds(60), providers: ["google", "apple"], forceUpdate: { $0(nil) }) { handler in
            handler("apple")
            Task {
                try? await Task.sleep(for: .milliseconds(5))
                handler("google")
            }

            return {}
        }

        #expect(result.isComplete)
    }

    @Test func `provider the service says nothing of reads as not updated when the time is over`() async throws {
        let result = try await updateDatabases(
            timeout: .seconds(60),
            settleTime: .milliseconds(3),
            providers: ["google", "apple"],
            forceUpdate: { $0(nil) },
            observe: self.observe("apple"),
        )

        #expect(!result.isComplete)
        #expect(result == DatabaseUpdateResult(updated: ["apple"], notUpdated: ["google"]))
        #expect(result.description == "apple updated, google not updated")
        #expect(self.stops.withLock { $0 } == 1)
    }

    @Test func `provider that is not waited for is updated when the service says so`() async throws {
        let result = try await updateDatabases(
            timeout: .seconds(60),
            settleTime: .seconds(60),
            providers: ["google"],
            forceUpdate: { $0(nil) },
            observe: self.observe("tencent", "google"),
        )

        #expect(result == DatabaseUpdateResult(updated: ["google", "tencent"], notUpdated: []))
    }

    @Test func `error of the service, or of the request, is thrown as is and the listening is stopped`() async throws {
        let failure = NSError(domain: "SSBErrorDomain", code: 2)

        await #expect(throws: failure) {
            try await updateDatabases(
                timeout: .seconds(60),
                settleTime: .seconds(60),
                providers: ["google"],
                forceUpdate: { $0(failure) },
                observe: self.observe(),
            )
        }
        #expect(self.stops.withLock { $0 } == 1)

        await #expect(throws: DatabaseError.updateIsUnavailable) {
            try await updateDatabases(
                timeout: .seconds(60),
                settleTime: .seconds(60),
                providers: ["google"],
                forceUpdate: { _ in throw DatabaseError.updateIsUnavailable },
                observe: self.observe(),
            )
        }
        #expect(self.stops.withLock { $0 } == 2)
    }

    @Test func `update the service says nothing of times out, and what it says late is left aside`() async throws {
        var completion: (@Sendable (NSError?) -> Void)?
        var notification: (@Sendable (String) -> Void)?

        await #expect(throws: DatabaseError.updateTimedOut(.milliseconds(5))) {
            try await updateDatabases(timeout: .milliseconds(5), settleTime: .seconds(60), providers: ["google"], forceUpdate: { completion = $0 }) { handler in
                notification = handler

                return self.observe()(handler)
            }
        }
        #expect(self.stops.withLock { $0 } == 1)

        // Late: the wait is over.
        completion?(NSError(domain: "SSBErrorDomain", code: 2))
        notification?("google")
    }

    @Test func `result names each provider in order, with what the service said`() {
        let result = DatabaseUpdateResult(updated: ["apple", "tencent"], notUpdated: ["google"])

        #expect(!result.isComplete)
        #expect(result.description == "apple updated, google not updated, tencent updated")
    }

    @Test func `providers to wait for are Google, then the ones the framework says the service consults`() {
        let providers = updatedProviders()

        #expect(providers.first == "google")
        #expect(Set(providers).isSubset(of: ["google", "tencent", "apple"]))
        #expect(Set(providers).count == providers.count)
    }

    @Test func `notifications are listened to, with their provider, until the listening is stopped`() async throws {
        // Names of this test alone: the ones of the service are not posted here.
        let prefix = "asbs.tests.\(UUID().uuidString).DidFinish"
        let (providers, continuation) = AsyncStream<String>.makeStream()
        let stop = observeDatabaseUpdates(prefix: prefix) { continuation.yield($0) }
        // A notification that is lost ends the stream, so the test does not wait for it forever.
        let end = Task {
            try await Task.sleep(for: .seconds(5))
            continuation.finish()
        }
        var iterator = providers.makeAsyncIterator()

        for provider in ["Apple", "Google", "Tencent"] {
            notify_post("\(prefix)\(provider)DatabaseUpdate")

            let notified = await iterator.next()

            #expect(notified == provider.lowercased())
        }

        stop()
        notify_post("\(prefix)AppleDatabaseUpdate")
        try await Task.sleep(for: .milliseconds(50))
        continuation.finish()
        end.cancel()

        let notified = await iterator.next()

        #expect(notified == nil)
    }

    @Test func `errors of an update say what happened`() {
        #expect(DatabaseError.updateIsUnavailable.localizedDescription == "Database update is not available")
        #expect(DatabaseError.updateTimedOut(.seconds(60)).localizedDescription == "Databases not updated after 60.0 seconds")
    }
}
