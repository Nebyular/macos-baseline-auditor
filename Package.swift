// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "MacOSBaselineAuditor",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "MacOSBaselineAuditor", targets: ["MacOSBaselineAuditor"])
    ],
    targets: [
        .executableTarget(
            name: "MacOSBaselineAuditor"
        )
    ]
)
