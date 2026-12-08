// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MultiScanKit",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "MultiScanKit", targets: ["MultiScanKit"]),
        .executable(name: "multiscan-cli", targets: ["MultiScanCLI"]),
    ],
    targets: [
        .target(
            name: "CResolver",
            linkerSettings: [.linkedLibrary("resolv")]
        ),
        .target(
            name: "MultiScanKit",
            dependencies: ["CResolver"],
            linkerSettings: [
                .linkedFramework("SystemConfiguration", .when(platforms: [.macOS])),
            ]
        ),
        .executableTarget(
            name: "MultiScanCLI",
            dependencies: ["MultiScanKit"]
        ),
        .testTarget(
            name: "MultiScanKitTests",
            dependencies: ["MultiScanKit"]
        ),
    ]
)
