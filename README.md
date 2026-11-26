# safebrowsing

`asbs` looks up domain names and URLs with the Safe Browsing service of macOS, the one behind the fraudulent website warning of Safari, and prints what each provider says.
The package also has a library, `SafeBrowsing`, to do the same from another program.

## ASBS and xprotectd

macOS keeps its Safe Browsing service behind the `SafariSafeBrowsing` private framework.
Safari isn't the only client: the daemon of XProtect `xprotectd` has an `ASBSOracle` that asks the same service about URLs.
`asbs` takes its name from it, and looks up a URL the same way:

- the name is made a URL by the URL parser of `curl`, with the same options: `example.com` becomes `http://example.com/`, and an IPv6 address gets its brackets;
- the URL is looked up with `-[SSBLookupContext _forceLookUpURL:completionHandler:]`, which skips the check of the Safari setting;
- each provider answers with the flags of `SSBServiceLookupResult`: `isPhishing`, `isMalware`, `isUnwantedSoftware`, `isKnownToBeUnsafe` and `isGlobalCache`;
- the answer of the `SSBProviderAppleIntelligence` provider is left out unless the `ASBSAppleIntelligence` feature flag of the `XProtect` domain is on. As of macOS 27.2, the framework has no such provider and the flag is not defined.

Two things that `xprotectd` does are not done here:
it gives up on a lookup after a timeout,
and it names the user the lookup is made for (`_setSafeBrowsingEffectiveUID:`).

The framework is private, so nothing says that it will stay as it is.
This was written and tested on macOS 27.

## Install

The project is hosted on [Codeberg][] and mirrored on [GitHub][].
A signed and notarized binary is available with Homebrew 🍻

```sh
brew tap melomac/tap https://codeberg.org/melomac/homebrew-tap
brew trust melomac/tap
brew install melomac/tap/asbs
```

The tap is mirrored on [GitHub][melomac/tap], so one line is enough: `brew install melomac/tap/asbs`

## Build and use

Swift 6.2 and macOS 14 or newer are required.

```sh
git clone https://codeberg.org/melomac/safebrowsing
cd safebrowsing
swift build -c release
.build/release/asbs example.com
.build/release/asbs testsafebrowsing.appspot.com/s/malware.html
.build/release/asbs --quiet example.com example.org
.build/release/asbs --json example.com
```

One line is printed for each name:

```
http://testsafebrowsing.appspot.com/s/malware.html -> 2 services: SSBProviderGoogle{phishing=false malware=true unwanted=false unsafe=true cache=false} SSBProviderApple{phishing=false malware=false unwanted=false unsafe=false cache=false} [42ms]
```

- `unsafe` is true when one of `phishing`, `malware` and `unwanted` is. `cache` is the `isGlobalCache` flag of the framework.
- The time is what the service took: about a millisecond when it answers from its database or its cache, more when it asks a provider.
- In a terminal, the URL and the provider that flagged it are printed in red. No color is written to a pipe, when `TERM` is `dumb`, or when [`NO_COLOR`][NO_COLOR] is set.
- `--quiet` prints each name as it was given and nothing else, in red when it is flagged.
- `--json` prints one JSON object for each name, with the names of the framework as keys. `--readable` indents it.
- A name that is neither a domain name nor a URL is reported on standard error, and the next one is looked up.
- `asbs --version` prints the version of the tool.

**Not flagged does not mean safe.** The service confirms a match with its provider.
When it can't, without a network or after too many lookups in a short time, the URL reads as not flagged and no error is raised.
`--throttle` sets the seconds to wait between two lookups, 1 by default: keep it above zero for a long list.

### With make

The Makefile gives one name to each common task:

```sh
make debug     # swift build
make test      # swift test
make lint      # check the format; `make format` writes it
make           # the release build, made by Xcode
make install   # copy it to /usr/local/bin, or to INSTALL_PATH=…
make zip       # /tmp/asbs.zip: the tool and LICENSE
```

The signing identity is not in git.
Xcode reads it from `local.xcconfig` when this file is there:

```
CODE_SIGN_IDENTITY = Developer ID Application
CODE_SIGN_STYLE = Manual
DEVELOPMENT_TEAM = …
```

## Use it in another program

The package has a library, `SafeBrowsing`, beside the tool:

```swift
import SafeBrowsing

let result = try await lookUp("example.com/path")

print(result.url)                   // http://example.com/path
print(result.isKnownToBeUnsafe)     // false
for service in result.services {
    print(service.provider, service.isPhishing, service.isMalware)
}
print(try result.json(pretty: true))
```

`lookUp` also takes a `URL`, which it looks up as it is.

To add the package, name it in the `Package.swift` of the other project:

```swift
dependencies: [
    .package(url: "https://codeberg.org/melomac/safebrowsing", branch: "main"),
],
targets: [
    .executableTarget(
        name: "example",
        dependencies: [.product(name: "SafeBrowsing", package: "safebrowsing")],
    ),
]
```

## Tests

```sh
swift test
```

- Unit tests for the URL parsing and for the output.
- The lookup tests ask the Safe Browsing service of the system about the [test pages][] of Google Safe Browsing.
  They need a network, and they can fail while the service holds back its lookups.
- The [GitHub test][] action runs the lookup tests in a step of their own, whose failures do not fail the run.

## License

`safebrowsing` is licensed under the [GNU General Public License version 3][LICENSE].

The binary includes [swift-argument-parser][], under Apache-2.0 with the Runtime Library Exception.

[Codeberg]: https://codeberg.org/melomac/safebrowsing "Codeberg: melomac/safebrowsing"
[GitHub]: https://github.com/melomac/safebrowsing "GitHub: melomac/safebrowsing"
[GitHub test]: https://github.com/melomac/safebrowsing/actions/workflows/test.yml "GitHub: melomac/safebrowsing test action"
[melomac/tap]: https://github.com/melomac/homebrew-tap "GitHub: melomac/homebrew-tap"

[LICENSE]: LICENSE

[NO_COLOR]: https://no-color.org "NO_COLOR: disabling ANSI color output by default"
[test pages]: https://testsafebrowsing.appspot.com "Google Safe Browsing testing links"
[swift-argument-parser]: https://github.com/apple/swift-argument-parser "GitHub: apple/swift-argument-parser"
