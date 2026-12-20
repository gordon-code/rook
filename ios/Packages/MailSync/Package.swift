// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "MailSync",
  platforms: [
    .iOS(.v18)
  ],
  products: [
    .library(
      name: "MailSync",
      targets: ["MailSync"]
    )
  ],
  dependencies: [
    .package(path: "../MailCore"),
    .package(path: "../MailStore"),
    .package(path: "../MailProviders"),
  ],
  targets: [
    .target(
      name: "MailSync",
      dependencies: [
        "MailCore",
        "MailStore",
        "MailProviders",
      ]
    ),
    .testTarget(
      name: "MailSyncTests",
      dependencies: [
        "MailSync",
        "MailCore",
        "MailStore",
        "MailProviders",
      ]
    ),
  ]
)
