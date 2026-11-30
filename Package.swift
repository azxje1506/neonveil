// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Ghostline",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "Ghostline", targets: ["Ghostline"]),
        .executable(name: "ghostlined", targets: ["ghostlined"]),
    ],
    targets: [
        .target(name: "GhostlineCore", path: "Sources/GhostlineCore"),
        .executableTarget(
            name: "ghostlined",
            dependencies: ["GhostlineCore"],
            path: "Sources/ghostlined"
        ),
        .executableTarget(
            name: "Ghostline",
            dependencies: ["GhostlineCore"],
            path: "Sources/Ghostline"
        ),
        .testTarget(
            name: "GhostlineCoreTests",
            dependencies: ["GhostlineCore"],
            path: "Tests/GhostlineCoreTests"
        ),
    ]
)
