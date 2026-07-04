// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "MacHardenAudit",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "MacHardenAudit", targets: ["MacHardenAudit"])
    ],
    targets: [
        .executableTarget(
            name: "MacHardenAudit"
        )
    ]
)
