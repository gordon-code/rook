// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "MailRenderer",
  platforms: [
    .iOS(.v18)
  ],
  products: [
    .library(
      name: "MailRenderer",
      targets: ["MailRenderer"]
    )
  ],
  dependencies: [
    .package(path: "../MailCore"),
    // The HTML sanitizer depends on this parser, so every build uses the version CI tests.
    .package(url: "https://github.com/scinfu/SwiftSoup.git", exact: "2.15.0"),
  ],
  targets: [
    .target(
      name: "MailRenderer",
      dependencies: [
        "MailCore",
        "SwiftSoup",
      ]
    ),
    .testTarget(
      name: "MailRendererTests",
      dependencies: ["MailRenderer"]
    ),
  ]
)
