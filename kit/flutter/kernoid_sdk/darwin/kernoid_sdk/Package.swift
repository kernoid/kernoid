// swift-tools-version: 5.9
// SPDX-License-Identifier: MIT
// The plugin's platform code for iOS and macOS with the Swift Package Manager.

import PackageDescription

let package = Package(
    name: "kernoid_sdk",
    platforms: [
        .iOS("15.0"),
        .macOS("12.0"),
    ],
    products: [
        .library(name: "kernoid-sdk", targets: ["kernoid_sdk"])
    ],
    dependencies: [
        .package(name: "FlutterFramework", path: "../FlutterFramework")
    ],
    targets: [
        .target(
            name: "kernoid_sdk",
            dependencies: [
                .product(name: "FlutterFramework", package: "FlutterFramework")
            ]
        )
    ]
)
