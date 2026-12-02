/**
 Lookups that a provider did not answer, and the wait that follows them.

 Each stall is written to the unified log: subsystem `asbs`, category `stall`.
 A stall is at the notice level, a lookup that is given up at the warning level.
 */

import Foundation
import os

private let logger = Logger(subsystem: "asbs", category: "stall")

public extension LookupResult {
    /**
     Time the service gives a provider to answer. After it, the service reads the URL as not flagged by this provider.
     */
    static let requestTimeout: Duration = .seconds(5)

    /**
     Time to wait after a provider did not answer.

     The service then sends this provider no request for its backoff interval, 15 to 30 seconds:
     it answers each lookup at once, as not flagged. One more second is past the longest interval.
     */
    static let stallWait: Duration = .seconds(31)

    /**
     Whether a provider did not answer: the lookup took all the time the service gives it.

     A provider that answers does so in tens or hundreds of milliseconds, whatever it says,
     and the service answers in about a millisecond when it asks no one.
     */
    var isStalled: Bool {
        .milliseconds(self.milliseconds) >= Self.requestTimeout
    }
}

/**
 Look up a domain name or a URL, wait when a provider did not answer, and look it up again.

 The service gives a provider 5 seconds. A provider that says nothing in that time reads as not flagged,
 and the service then asks it nothing for 15 to 30 seconds: every lookup in that time reads as not flagged too.
 So a stalled lookup is not a verdict, and neither are the ones that would follow it at once.

 ```
 lookup ───▶ answered in time: done
   ▲  │
   │  └──▶ took 5 seconds: stalled ───▶ wait 31 seconds ───▶ retries left: look up again
   │                                                    │
   └────────────────────────────────────────────────────┘    none left: done, still stalled
 ```

 The wait follows every stall, the last one too: the next lookup is then asked of the provider.

 ```swift
 let result = try await lookUp("example.com", retry: 3) { wait in
     print("no answer from a provider, wait \(wait)")
 }

 result.isStalled        // true when no lookup was answered
 ```

 - Parameters:
   - retry: The most times to look the URL up again.
   - willWait: Called before each wait, with the time to wait.
 */
public func lookUp(_ string: String, retry: Int, willWait: ((Duration) -> Void)? = nil) async throws -> LookupResult {
    let url = try normalizedURL(string)

    return try await lookUp(url, retry: retry, wait: LookupResult.stallWait, willWait: willWait) {
        try await lookUp(url)
    }
}

/**
 The result of a lookup, made again after a wait while a provider does not answer.

 - Parameters:
   - wait: Time to wait after a stall.
   - lookup: The lookup to make, each time.
 */
func lookUp(
    _ url: URL,
    retry: Int,
    wait: Duration,
    willWait: ((Duration) -> Void)?,
    lookup: () async throws -> LookupResult,
) async throws -> LookupResult {
    var result = try await lookup()
    var retried = 0

    while result.isStalled {
        logger.notice("No answer from a provider: \(url.absoluteString, privacy: .public) took \(result.milliseconds) ms, retry \(retried) of \(retry). Wait \(wait, privacy: .public).")
        willWait?(wait)
        // A sleep without a tolerance ends late, by some 4% of its time.
        try await Task.sleep(for: wait, tolerance: wait / 100)

        guard retried < retry else {
            break
        }
        result = try await lookup()
        retried += 1
    }

    if result.isStalled {
        logger.warning("No answer from a provider after \(retried) retries: \(url.absoluteString, privacy: .public). Result is unknown.")
    } else if retried > 0 {
        logger.notice("Answered at retry \(retried): \(url.absoluteString, privacy: .public), \(result.milliseconds) ms.")
    }

    return result
}
