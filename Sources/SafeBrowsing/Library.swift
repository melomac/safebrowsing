import Foundation

/**
 The libraries of the system whose private parts are used.

 Each one is loaded once, the first time it is needed, and what needs it asks here whether it is there.
 Nothing is loaded before that: not to print the help, nor to refuse an option.
 */
enum Library {
    /**
     Whether the SafariSafeBrowsing private framework is loaded. The lookups, the updates and the hashes of the framework need it.
     */
    static let isSafariSafeBrowsingLoaded = dlopen("/System/Library/PrivateFrameworks/SafariSafeBrowsing.framework/SafariSafeBrowsing", RTLD_LAZY) != nil

    /**
     Whether CFNetwork is loaded. Its check of a top-level domain needs it.
     */
    static let isCFNetworkLoaded = dlopen("/System/Library/Frameworks/CFNetwork.framework/CFNetwork", RTLD_LAZY) != nil

    /**
     A function that has no public header, found by its name in the libraries that are loaded. Nil when none has it.
     */
    static func symbol(_ name: String) -> UnsafeMutableRawPointer? {
        // RTLD_DEFAULT
        dlsym(UnsafeMutableRawPointer(bitPattern: -2), name)
    }
}
