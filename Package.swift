// swift-tools-version: 6.2

import PackageDescription

let swiftSettings: [SwiftSetting] = [
    .enableUpcomingFeature("ExistentialAny"),
    .enableUpcomingFeature("MemberImportVisibility"),
]

let package = Package(
    name: "safebrowsing",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(name: "SafeBrowsing", targets: ["SafeBrowsing"]),
        .executable(name: "asbs", targets: ["asbs-cli"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-argument-parser", from: "1.8.0"),
    ],
    targets: [
        // The curl of the system, for its URL parser.
        .systemLibrary(name: "CCurl"),
        .target(
            name: "SafeBrowsing",
            dependencies: [
                "CCurl",
            ],
            swiftSettings: swiftSettings,
        ),
        .executableTarget(
            name: "asbs-cli",
            dependencies: [
                "SafeBrowsing",
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
            ],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "SafeBrowsingTests",
            dependencies: [
                "SafeBrowsing",
                "asbs-cli",
            ],
            swiftSettings: swiftSettings,
        ),
    ],
)
