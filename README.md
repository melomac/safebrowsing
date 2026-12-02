# Safe Browsing service

`asbs` asks the Safe Browsing service of macOS, the one behind Safari's
fraudulent website warning, about domain names and URLs, and prints what each
provider answers. It is named after the `ASBSOracle` of `xprotectd`, the
XProtect daemon, which [asks the same service](#asbs-and-xprotectd).

The package also has a library, `SafeBrowsing`, to
[do the same from another program](#use-it-in-another-program).

## Install

The project is hosted on [Codeberg][] and mirrored on [GitHub][]. A signed and
notarized binary is available with Homebrew 🍻

```sh
brew tap melomac/tap https://codeberg.org/melomac/homebrew-tap
brew trust melomac/tap
brew install melomac/tap/asbs
```

The tap is mirrored on [GitHub][melomac/tap] so one line is enough:
`brew install melomac/tap/asbs`

To build it instead, see [Build](#build).

## Usage

Give it a domain name or a URL:

```sh
asbs example.com                    # a domain name
asbs https://example.com/sign-in    # or a URL
asbs example.com example.org        # several names
asbs < names.txt                    # or one on each line of standard input

asbs --local example.com            # search the databases on disk, ask no one
asbs --quiet example.com            # the URL only, in red when flagged
asbs --unsafe < names.txt           # the unsafe names only
asbs --json example.com             # JSON, indented with --readable

asbs --update example.com           # update the databases first
```

One line is printed for each name:

```console
$ asbs http://testsafebrowsing.appspot.com/s/malware.html
http://testsafebrowsing.appspot.com/s/malware.html -> 2 services:
  SSBProviderGoogle{phishing=false malware=true unwanted=false unsafe=true cache=false}
  SSBProviderApple{phishing=false malware=false unwanted=false unsafe=false cache=false} [42ms]

$ asbs --local http://testsafebrowsing.appspot.com/s/malware.html
testsafebrowsing.appspot.com/s/malware.html -> google,malware,osx,url_expression{hashPrefix=5b0b8975}

$ asbs --json --readable http://testsafebrowsing.appspot.com/s/malware.html
```

```json
{
  "expression" : "testsafebrowsing.appspot.com/s/malware.html",
  "milliseconds" : 4,
  "services" : [
    {
      "isGlobalCache" : false,
      "isKnownToBeUnsafe" : true,
      "isMalware" : true,
      "isPhishing" : false,
      "isUnwantedSoftware" : false,
      "provider" : "SSBProviderGoogle"
    },
    {
      "isGlobalCache" : false,
      "isKnownToBeUnsafe" : false,
      "isMalware" : false,
      "isPhishing" : false,
      "isUnwantedSoftware" : false,
      "provider" : "SSBProviderApple"
    }
  ],
  "url" : "http://testsafebrowsing.appspot.com/s/malware.html"
}
```

* `unsafe` is true when one of `phishing`, `malware` and `unwanted` is. `cache`
  is the `isGlobalCache` flag of the framework, new in macOS 15: it is not
  printed before.
* The time is the lookup duration: about a millisecond when the service answers
  from its databases or its cache, more when it asks a provider.
* In a terminal, the URL and the provider that flagged it are printed in red. No
  color is written to a pipe, when `TERM` is `dumb`, or when
  [`NO_COLOR`][NO_COLOR] is set.
* `--json` prints one object for each name, with the names of the framework as
  keys. `expression` is not one of them: it is the expression of a flagged URL
  that matched, the host or a parent domain with the path, a part of it, or
  none. The service does not say which one, so `asbs` reads it in the databases.
* `--quiet` prints the URL only: the name, as the URL parser of `curl` made it.
* A name that is neither a domain name nor a URL is reported on standard error,
  and the next one is looked up.
* `asbs --help` lists the options, and `asbs --version` prints the version.

### Not flagged does not mean safe

The service keeps the databases of its providers on disk. For privacy reasons, a
database holds no URL: it has the hash prefix of each listed URL. So a lookup
has two steps:

```
name ───▶ search the databases ───▶ match ───▶ check the full hash ───▶ flagged
          of the service              │        with the provider        or not flagged
                                      │
                                      └──▶ no match: not flagged
```

For a match, the service asks the provider of the database for the full hash.
The URL itself is never sent.

When the service can't ask, it fails silently: the name reads as not flagged,
and no error is raised. This happens without a network, and for 15 to 30 seconds
after a provider did not answer.

### Stalled lookups

The service reaches Apple through a random relay from `networkserviceproxy`, the
iCloud Private Relay daemon. Depending on the relay, a lookup can stall now and
then: the request is never sent, and the service gives up after 5 seconds.

This only happens when one of these settings is on:

* **Private Relay**, in System Settings, in the iCloud settings of the Apple
  Account;
* **Limit IP address tracking**, in System Settings, Network, in the details of
  the network interface.

A stalled lookup reads as not flagged, and so do the ones that follow. `asbs`
doesn't take that for an answer: a lookup that takes more than 5 seconds is a
stall, so it waits 31 seconds and looks the name up again, 3 times at most. The
wait is reported to standard error:

```
example.com: no answer from a provider, wait 31s
example.com: no answer from a provider after 3 retries, give up: result is unknown
```

A stall that began before the run can't be seen: the lookups come back at once,
not flagged. Other clients, like `xprotectd`, have no way to tell either.

### Local databases only

`--local` directly searches the databases of the service for each name:

```console
$ asbs --local https://adobestats.com/a
adobestats.com/ -> apple,social_engineering,any_platform,url_expression{hashPrefix=0d8aac90}
```

* The string on the left is the expression that matched: the host or a parent
  domain, with the path, a part of it, or none. With no match, it is the name
  without its scheme.
* A match is not a verdict: only the service can check the full hash with the
  provider.
* Nothing is sent anywhere, and it is fast: 80,000 names take about two seconds.

To find the listed names of a long list, search the databases first, then ask
the service about the matches only:

```sh
asbs --local --quiet --unsafe < names.txt | asbs
```

With `--local`, `--unsafe` keeps the names that match a database of threats, an
allowlist aside, and `--quiet` prints the expressions that matched. So the
service is asked about what is listed, and nothing else.

### Update the databases

The service asks each provider for an update of its databases every half an hour
or so. `--update` triggers one now, with
`-[SSBLookupContext _forceDatabaseUpdateWithCompletionHandler:]`, before
anything is looked up:

```
databases: apple updated, google updated
```

* The line is written to standard error, with each provider the service updates:
  Google, Apple or Tencent, according to the framework configuration.
* The service posts a notification when it is done with a provider. `asbs` waits
  for each of them, 5 seconds at most after the first one.
* A provider is `not updated` when its update failed, or took longer than that.
* The service says nothing when no provider was updated, e.g. without a network.
  `asbs` gives up after 60 seconds, and the run ends with an error.
* Run `asbs --update` with no name to update the databases and nothing else.

### Logging

`asbs` writes what it does to the unified log:

```sh
# As it goes: each lookup and each update, with what the framework says of them.
log stream --debug --process asbs

# Afterwards: each stalled lookup, how its retries ended, and the errors.
log show --last 1h --predicate 'subsystem = "asbs"'
```

## ASBS and xprotectd

macOS keeps its Safe Browsing service behind the private `SafariSafeBrowsing`
framework. Safari is not its only client: `xprotectd` has an `ASBSOracle` that
asks the same service about URLs. `asbs` looks a name up in a similar way:

1. The name is made a URL by the URL parser of `curl`, with the same options:
   `example.com` becomes `http://example.com/`, and an IPv6 address gets its
   brackets.
2. The URL is looked up with
   `-[SSBLookupContext _forceLookUpURL:completionHandler:]`, which skips the
   check of the Safari setting.
3. Each provider answers with the flags that `SSBServiceLookupResult` has on
   this macOS: `isPhishing`, `isMalware`, `isUnwantedSoftware`,
   `isKnownToBeUnsafe`, and `isGlobalCache` from macOS 15.

The answer of the `SSBProviderAppleIntelligence` provider is left out unless the
`ASBSAppleIntelligence` feature flag of the `XProtect` domain is on.

Two things differ from `xprotectd`:

* `xprotectd` gives up on a lookup after one second. `asbs` waits for the answer
  of the service, and looks a name up again when a provider did not answer.
* `asbs` also reads the databases that the service keeps on disk, to search them
  without asking the service.

The framework is private: nothing says that it will stay as it is. This was
written and tested on macOS 27.

## Use it in another program

```swift
import SafeBrowsing

// Ask the service. A string is parsed like the names of the tool,
// a `URL` is looked up as it is.
let result = try await lookUp("example.com/path")

print(result.url)                   // http://example.com/path
print(result.isKnownToBeUnsafe)     // false
for service in result.services {
    print(service.provider, service.isPhishing, service.isMalware)
}
print(try result.json(pretty: true))

// The same, with a wait and a new lookup when a provider did not answer.
let retried = try await lookUp("example.com", retry: 3)

print(retried.isStalled)            // true when no lookup was answered

// Search the databases of the service, without asking it.
let databases = try BrowsingDatabases()

print(try databases.performURLLookup("example.com").needsFullHashCheck)

// Ask the service to update its databases now, and wait for it.
let update = try await updateDatabases()

print(update)                       // apple updated, google updated
print(update.isComplete)            // true
print(update.notUpdated)            // []
```

Add the package in the `Package.swift` of the other project:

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

## Build

Swift 6.4 and macOS 14 or newer are required.

```sh
git clone https://codeberg.org/melomac/safebrowsing
cd safebrowsing
swift build -c release
.build/release/asbs example.com
```

### With make

The Makefile names the common tasks:

```sh
make debug     # swift build
make test      # swift test
make           # the release build, made by Xcode
make install   # copy it to /usr/local/bin, or to INSTALL_PATH=…
```

The signing identity is not in git. Xcode reads it from `local.xcconfig` when
this file is there:

```
CODE_SIGN_IDENTITY = Developer ID Application
CODE_SIGN_STYLE = Manual
DEVELOPMENT_TEAM = …
```

## Tests

```sh
swift test                      # all of them
swift test --skip LookupTests   # the unit tests only
```

* The unit tests cover the URL parsing, the output, the canonical form of a URL,
  the database files, the updates and the stalled lookups.
* The lookup tests ask the Safe Browsing service of the system about the
  [test pages][] of Google Safe Browsing. They need a network, and they can fail
  while a provider doesn't answer.
* The [GitHub test][] action runs the lookup tests in a step of their own, whose
  failures do not fail the run.

## License

`safebrowsing` is licensed under the
[GNU General Public License version 3][LICENSE].

The binary includes [swift-argument-parser][], under Apache-2.0 with the Runtime
Library Exception.

[Codeberg]: https://codeberg.org/melomac/safebrowsing "Codeberg: melomac/safebrowsing"
[GitHub]: https://github.com/melomac/safebrowsing "GitHub: melomac/safebrowsing"
[GitHub test]: https://github.com/melomac/safebrowsing/actions/workflows/test.yml "GitHub: melomac/safebrowsing test action"
[melomac/tap]: https://github.com/melomac/homebrew-tap "GitHub: melomac/homebrew-tap"

[LICENSE]: LICENSE

[NO_COLOR]: https://no-color.org "NO_COLOR: disabling ANSI color output by default"
[test pages]: https://testsafebrowsing.appspot.com "Google Safe Browsing testing links"
[swift-argument-parser]: https://github.com/apple/swift-argument-parser "GitHub: apple/swift-argument-parser"
