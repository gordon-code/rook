// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "MailProviders",
  platforms: [
    .iOS(.v18)
  ],
  products: [
    .library(
      name: "MailProviders",
      targets: ["MailProviders"]
    )
  ],
  dependencies: [
    .package(path: "../MailCore")
  ],
  targets: [
    .target(
      name: "MailProviders",
      dependencies: ["MailCore"]
    ),
    .testTarget(
      name: "MailProvidersTests",
      dependencies: ["MailProviders", "MailCore"]
    ),
  ]
)
