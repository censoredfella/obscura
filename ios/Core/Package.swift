// swift-tools-version: 5.9
import PackageDescription

// De cryptokern van de Obscura iOS-client. Bewust een los package: hij is
// platformonafhankelijk (geen UIKit, geen Security) en daardoor te testen op
// Linux met `swift test`, en te gebruiken door de app op iOS.
let package = Package(
    name: "ObscuraCore",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "ObscuraCore", targets: ["ObscuraCore"]),
    ],
    dependencies: [
        // Op Apple-platforms gebruiken we CryptoKit (in het OS). Op Linux is er
        // geen CryptoKit, dus daar komt dezelfde API uit swift-crypto.
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
    ],
    targets: [
        .target(
            name: "ObscuraCore",
            dependencies: [
                .product(
                    name: "Crypto",
                    package: "swift-crypto",
                    condition: .when(platforms: [.linux, .android, .windows])
                ),
            ]
        ),
        .testTarget(name: "ObscuraCoreTests", dependencies: ["ObscuraCore"]),
        // Hulptool (geen app): leest een bericht van de web-client en antwoordt,
        // zodat `npm run interop` kan bewijzen dat beide implementaties
        // hetzelfde protocol spreken.
        .executableTarget(name: "Interop", dependencies: ["ObscuraCore"], path: "Sources/Interop"),
    ]
)
