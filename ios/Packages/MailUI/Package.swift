// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "MailUI",
  platforms: [
    .iOS(.v18)
  ],
  products: [
    .library(
      name: "MailUI",
      targets: ["MailUI"]
    )
  ],
  dependencies: [
    .package(path: "../MailCore"),
    .package(path: "../MailStore"),
    .package(path: "../MailSync"),
    .package(path: "../MailRenderer"),
  ],
  targets: [
    .target(
      name: "MailUI",
      dependencies: [
        "MailCore",
        "MailStore",
        "MailSync",
        "MailRenderer",
      ]
    ),
    .testTarget(
      name: "MailUITests",
      dependencies: [
        "MailUI",
        "MailCore",
        "MailStore",
        "MailSync",
        "MailRenderer",
      ]
    ),
  ]
)
