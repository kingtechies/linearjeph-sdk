// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "LinearJephLof",
    platforms: [.iOS(.v14), .macOS(.v11), .tvOS(.v14), .watchOS(.v7)],
    products: [
        .library(name: "LinearJephLof", targets: ["LinearJephLof"]),
    ],
    dependencies: [
        // Used only where CryptoKit is not available (Linux, Windows). Pinned exactly.
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "5.4.0"),
    ],
    targets: [
        .target(
            name: "LinearJephLof",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux, .windows, .android, .openbsd, .wasi])),
            ]
        ),
        .testTarget(
            name: "LinearJephLofTests",
            dependencies: ["LinearJephLof"],
            resources: [.copy("Resources")]
        ),
    ]
)
