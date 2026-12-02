/**
 Update of the databases of the Safe Browsing service, asked for with the SafariSafeBrowsing private framework.

 Each update is written to the unified log: subsystem `asbs`, category `update`.
 A result is at the debug level, an error at the error level.
 */

import Foundation
import notify
import os

private let logger = Logger(subsystem: "asbs", category: "update")

// MARK: Private classes

// What an update uses of the `SSBLookupContext` of the framework.
// The object is checked against this protocol before it is cast to it.

@objc private protocol SSBDatabaseUpdateContext {
    @objc(_forceDatabaseUpdateWithCompletionHandler:)
    func forceDatabaseUpdate(completionHandler: @escaping @Sendable (NSError?) -> Void)
}

// What an update uses of `SSBAvailability`. These are class methods: the class is the object that is checked and asked.

@objc private protocol SSBAvailability {
    var isAppleEnabled: Bool { get }
    var isTencentSafeBrowsingEnabled: Bool { get }
}

public extension BrowsingDatabases {
    /**
     Longest time to wait for the service to say that it is done with a first provider.
     */
    static let updateTimeout: Duration = .seconds(60)
}

extension BrowsingDatabases {
    /**
     Longest time to wait for the other providers, once the service is done with the first one.
     */
    static let updateSettleTime: Duration = .seconds(5)
}

// MARK: - DatabaseUpdateResult

/**
 What the service said of each provider after an update that was asked for.
 */
public struct DatabaseUpdateResult: Sendable, Equatable, CustomStringConvertible {
    /**
     The providers the service said it was done with, sorted: `apple`, `google` or `tencent`.
     */
    public let updated: [String]

    /**
     The providers it said nothing of in time, sorted. Their update failed, or took longer.
     */
    public let notUpdated: [String]

    /**
     Whether the service was done with each provider.
     */
    public var isComplete: Bool {
        self.notUpdated.isEmpty
    }

    /**
     Each provider with what the service said, e.g. `apple updated, google not updated`.
     */
    public var description: String {
        (self.updated.map { ($0, "updated") } + self.notUpdated.map { ($0, "not updated") })
            .sorted { $0.0 < $1.0 }
            .map { "\($0.0) \($0.1)" }
            .joined(separator: ", ")
    }
}

// MARK: - Request

/**
 Ask the Safe Browsing service of the system to update its databases now, with
 `-[SSBLookupContext _forceDatabaseUpdateWithCompletionHandler:]`.

 The framework calls the handler once:

 - with nil, when the first provider is done. The other providers can still be at work;
 - with an error, when it loses the service.

 It does not call the handler when no provider is updated, e.g. without a network.

 The request, and what the handler is called with, are written to the unified log with the time the service took:
 the log has nothing after the request when the handler is never called.

 - Throws: `LookupError.unavailable` when the framework can't be used,
   `DatabaseError.updateIsUnavailable` when it does not have this request.
 */
func forceDatabaseUpdate(completionHandler: @escaping @Sendable (NSError?) -> Void) throws {
    let start = ContinuousClock.now

    do {
        let shared = try sharedLookupContextObject()

        guard responds(shared, to: (any SSBDatabaseUpdateContext).self) else {
            throw DatabaseError.updateIsUnavailable
        }
        logger.debug("Force database update: ask the service")
        unsafeBitCast(shared, to: (any SSBDatabaseUpdateContext).self).forceDatabaseUpdate { error in
            let milliseconds = Int((ContinuousClock.now - start) / .milliseconds(1))

            if let error {
                logger.error("Force database update: error: \(error.localizedDescription, privacy: .public), \(milliseconds) ms")
            } else {
                logger.debug("Force database update: first provider done, \(milliseconds) ms")
            }
            completionHandler(error)
        }
    } catch {
        logger.error("Force database update: error: \(error.localizedDescription, privacy: .public)")
        throw error
    }
}

// MARK: - Providers

/**
 The providers the service updates: Google, and the ones `SSBAvailability` says it consults.

 Google alone when the framework can't tell.
 */
func updatedProviders() -> [String] {
    // The class is in the framework, which the shared lookup context loads.
    // As an object, it is the class of Objective-C: a Swift metatype is not always that pointer.
    guard
        (try? sharedLookupContextObject()) != nil,
        let availability = NSClassFromString("SSBAvailability") as AnyObject?,
        responds(availability, to: (any SSBAvailability).self)
    else {
        return ["google"]
    }
    let flags = unsafeBitCast(availability, to: (any SSBAvailability).self)

    return ["google"] + (flags.isTencentSafeBrowsingEnabled ? ["tencent"] : []) + (flags.isAppleEnabled ? ["apple"] : [])
}

/**
 Listen to the notifications the service posts when it is done with a provider:
 `com.apple.Safari.SafeBrowsing.DidFinishGoogleDatabaseUpdate`, and the same for Tencent and Apple.

 They are the ones the framework listens to. The service posts none for a provider whose update failed.

 - Parameters:
   - prefix: What the name of each notification starts with, before the provider.
   - handler: Called with the provider each time, `google`, `tencent` or `apple`.
 - Returns: What stops the listening.
 */
func observeDatabaseUpdates(
    prefix: String = "com.apple.Safari.SafeBrowsing.DidFinish",
    _ handler: @escaping @Sendable (String) -> Void,
) -> @Sendable () -> Void {
    let tokens = ["google", "tencent", "apple"].compactMap { provider -> Int32? in
        var token: Int32 = 0
        let name = "\(prefix)\(provider.capitalized)DatabaseUpdate"
        let status = notify_register_dispatch(name, &token, .global()) { _ in
            handler(provider)
        }

        return status == NOTIFY_STATUS_OK ? token : nil
    }

    return {
        for token in tokens {
            notify_cancel(token)
        }
    }
}

// MARK: - Update

/**
 What can happen while an update is waited for.
 */
private enum UpdateEvent: Sendable {
    case updated(String)
    case failed(NSError)
    case timedOut
    case settled
}

/**
 Ask the Safe Browsing service of the system to update its databases now, and wait for it.

 The service does not wait for the next polling time of its databases: it asks each of its providers for an update,
 and posts a notification when it is done with one.

 ```
 listen ───▶ ask ───▶ a first provider is done ───▶ each provider is done: done
                       or 60 seconds have passed:    or 5 more seconds have passed: done,
                       the update timed out          the others are not updated
 ```

 The service says nothing of a provider whose update failed: it reads as not updated.
 It says nothing at all when no provider was updated, e.g. without a network, and the wait then times out.

 ```swift
 let update = try await updateDatabases()
 print(update)               // apple updated, google updated
 update.isComplete           // true
 ```

 - Parameter timeout: Longest time to wait for the service to say that it is done with a first provider.
 - Throws: `DatabaseError.updateTimedOut` when the service said nothing in that time,
   `DatabaseError.updateIsUnavailable` when it can't be asked. An error of the service is thrown as is.
 */
@discardableResult
public func updateDatabases(timeout: Duration = BrowsingDatabases.updateTimeout) async throws -> DatabaseUpdateResult {
    try await updateDatabases(
        timeout: timeout,
        settleTime: BrowsingDatabases.updateSettleTime,
        providers: updatedProviders(),
        forceUpdate: forceDatabaseUpdate(completionHandler:),
        observe: { observeDatabaseUpdates($0) },
    )
}

/**
 What the service said of each provider after an update that was asked for, and waited for.

 - Parameters:
   - timeout: Longest time to wait for a first provider.
   - settleTime: Longest time to wait for the other providers, once a first one is done.
   - providers: The providers to wait for.
   - forceUpdate: The request for an update, with the handler to call when it is done.
   - observe: What listens to the service, with the handler to call with each provider it is done with. It returns what stops it.
 */
func updateDatabases(
    timeout: Duration,
    settleTime: Duration,
    providers: [String],
    forceUpdate: (@escaping @Sendable (NSError?) -> Void) throws -> Void,
    observe: (@escaping @Sendable (String) -> Void) -> @Sendable () -> Void,
) async throws -> DatabaseUpdateResult {
    let (events, continuation) = AsyncStream<UpdateEvent>.makeStream()

    logger.debug("Update databases: wait for \(providers.joined(separator: ", "), privacy: .public), \(timeout, privacy: .public) at most")

    // Listen before the request: a provider can be done in a tenth of a second.
    let stop = observe { continuation.yield(.updated($0)) }

    defer {
        stop()
        continuation.finish()
    }
    // Without an error, the handler says that a first provider is done: its notification says so too.
    try forceUpdate { error in
        if let error {
            continuation.yield(.failed(error))
        }
    }

    // A sleep without a tolerance ends late, by some 4% of its time.
    let timer = Task {
        try await Task.sleep(for: timeout, tolerance: timeout / 100)
        continuation.yield(.timedOut)
    }
    var settle: Task<Void, any Error>?
    var updated = Set<String>()

    defer {
        timer.cancel()
        settle?.cancel()
    }
    loop: for await event in events {
        switch event {
        case let .updated(provider):
            updated.insert(provider)
            if updated.isSuperset(of: providers) {
                break loop
            }
            if settle == nil {
                timer.cancel()
                settle = Task {
                    try await Task.sleep(for: settleTime, tolerance: settleTime / 100)
                    continuation.yield(.settled)
                }
            }
        case let .failed(error):
            // The error of the request is in the log already.
            throw error
        case .timedOut where updated.isEmpty:
            logger.error("Update databases: error: \(DatabaseError.updateTimedOut(timeout).localizedDescription, privacy: .public)")
            throw DatabaseError.updateTimedOut(timeout)
        case .timedOut:
            break
        case .settled:
            break loop
        }
    }

    let result = DatabaseUpdateResult(updated: updated.sorted(), notUpdated: providers.filter { !updated.contains($0) }.sorted())

    logger.debug("Update databases: \(result.description, privacy: .public)")

    return result
}
