// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "EsperKit",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(name: "EsperKit", targets: ["EsperCore", "EsperCapture", "EsperSensors", "EsperSecurity", "EsperStorage", "EsperEditing"]),
        .library(name: "EsperCore", targets: ["EsperCore"]),
        .library(name: "EsperCapture", targets: ["EsperCapture"]),
        .library(name: "EsperSensors", targets: ["EsperSensors"]),
        .library(name: "EsperSecurity", targets: ["EsperSecurity"]),
        .library(name: "EsperStorage", targets: ["EsperStorage"]),
        .library(name: "EsperEditing", targets: ["EsperEditing"])
    ],
    targets: [
        .binaryTarget(
            name: "EsperCoreFramework",
            path: "Frameworks/EsperCore.xcframework"
        ),
        .target(
            name: "EsperCore",
            dependencies: ["EsperCoreFramework"],
            path: "Sources/EsperCore"
        ),
        .target(
            name: "EsperCapture",
            dependencies: ["EsperCore", "EsperStorage"],
            path: "Sources/EsperCapture"
        ),
        .target(
            name: "EsperSensors",
            dependencies: ["EsperCore"],
            path: "Sources/EsperSensors"
        ),
        .target(
            name: "EsperSecurity",
            dependencies: ["EsperCore"],
            path: "Sources/EsperSecurity"
        ),
        .target(
            name: "EsperStorage",
            dependencies: ["EsperCore", "EsperSecurity"],
            path: "Sources/EsperStorage"
        ),
        .target(
            name: "EsperEditing",
            dependencies: ["EsperCore"],
            path: "Sources/EsperEditing"
        ),
        .testTarget(
            name: "EsperCoreTests",
            dependencies: ["EsperCore"],
            path: "Tests/EsperCoreTests"
        ),
        .testTarget(
            name: "EsperKitTests",
            dependencies: ["EsperCore", "EsperCapture", "EsperSensors", "EsperSecurity", "EsperStorage", "EsperEditing"],
            path: "Tests/EsperKitTests"
        )
    ]
)
