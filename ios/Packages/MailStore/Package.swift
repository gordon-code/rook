// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "MailStore",
  platforms: [
    .iOS(.v18)
  ],
  products: [
    .library(
      name: "MailStore",
      targets: ["MailStore"]
    )
  ],
  dependencies: [
    .package(path: "../MailCore"),
    .package(url: "https://github.com/groue/GRDB.swift.git", from: "7.12.1"),
  ],
  targets: [
    .target(
      name: "MailStore",
      dependencies: [
        "MailCore",
        .product(name: "GRDB", package: "GRDB.swift"),
      ]
    ),
    .testTarget(
      name: "MailStoreTests",
      dependencies: [
        "MailStore",
        "MailCore",
      ]
    ),
  ]
)
