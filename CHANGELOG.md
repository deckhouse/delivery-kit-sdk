# Changelog

## [1.4.5](https://github.com/deckhouse/delivery-kit-sdk/compare/v1.4.4...v1.4.5) (2026-12-07)


### Bug Fixes

* **integrity, dmverity:** accept mkfs.erofs builds labeled erofs-compat-1.8.10 ([#116](https://github.com/deckhouse/delivery-kit-sdk/issues/116)) ([4edb078](https://github.com/deckhouse/delivery-kit-sdk/commit/4edb078cea19dc3a8d8dad849a74a2bd602746b4))

## [1.4.4](https://github.com/deckhouse/delivery-kit-sdk/compare/v1.4.3...v1.4.4) (2026-10-18)


### Bug Fixes

* **elf:** preserve valid metadata when signing and verifying ([#114](https://github.com/deckhouse/delivery-kit-sdk/issues/114)) ([a049922](https://github.com/deckhouse/delivery-kit-sdk/commit/a049922c5274254006402c3f203d2940ce16315c))

## [1.4.3](https://github.com/deckhouse/delivery-kit-sdk/compare/v1.4.2...v1.4.3) (2026-10-18)


### Bug Fixes

* **elf:** preserve shared string tables when signing ([#112](https://github.com/deckhouse/delivery-kit-sdk/issues/112)) ([a9a932d](https://github.com/deckhouse/delivery-kit-sdk/commit/a9a932d0b5b7b6fc2f0a09531d2758c60aad2914))

## [1.4.2](https://github.com/deckhouse/delivery-kit-sdk/compare/v1.4.1...v1.4.2) (2026-09-22)


### Bug Fixes

* **elf:** skip signing a file the same signer already signed ([#109](https://github.com/deckhouse/delivery-kit-sdk/issues/109)) ([e0454dc](https://github.com/deckhouse/delivery-kit-sdk/commit/e0454dcaeb5e6c806742c6054d664ed840f267e3))

## [1.4.0](https://github.com/deckhouse/delivery-kit-sdk/compare/v1.3.0...v1.4.0) (2026-09-08)


### Features

* **elf:** add byte signing API ([#106](https://github.com/deckhouse/delivery-kit-sdk/issues/106)) ([6fecde6](https://github.com/deckhouse/delivery-kit-sdk/commit/6fecde6cbb82b2af107c839711e60fdedb40db92))

## [1.3.0](https://github.com/deckhouse/delivery-kit-sdk/compare/v1.2.1...v1.3.0) (2026-07-27)


### Features

* **hashivault:** enhance SignerVerifier to accept Vault options in addition to VAULT envs ([#103](https://github.com/deckhouse/delivery-kit-sdk/issues/103)) ([81a33b0](https://github.com/deckhouse/delivery-kit-sdk/commit/81a33b0c07936c01a63cde235c7f02b7ae5e40cc))


### Bug Fixes

* if no sections in elf file during sign/verify return specific error ([850b9ba](https://github.com/deckhouse/delivery-kit-sdk/commit/850b9ba29538deea83ab1d2627264406d959cadc))
* if no sections in elf file during sign/verify return specific error ([#88](https://github.com/deckhouse/delivery-kit-sdk/issues/88)) ([9ec2ae7](https://github.com/deckhouse/delivery-kit-sdk/commit/9ec2ae7d649150a566da209e87bd41a26b7219be))

## [1.2.1](https://github.com/deckhouse/delivery-kit-sdk/compare/v1.2.0...v1.2.1) (2026-05-27)


### Bug Fixes

* **signature, image:** align Vault ACL path with cosign attest ([#86](https://github.com/deckhouse/delivery-kit-sdk/issues/86)) ([3dc9010](https://github.com/deckhouse/delivery-kit-sdk/commit/3dc901053783261b4c6308bd81f7f6bb9e8c92c9))

## [1.2.0](https://github.com/deckhouse/delivery-kit-sdk/compare/v1.1.0...v1.2.0) (2026-05-15)


### Features

* **hashivault:** add GitHub Actions OIDC support and Vault token caching ([#83](https://github.com/deckhouse/delivery-kit-sdk/issues/83)) ([4f67b93](https://github.com/deckhouse/delivery-kit-sdk/commit/4f67b938fdc8eac4bdc78e8378c38e26610812bf))

## [1.1.0](https://github.com/deckhouse/delivery-kit-sdk/compare/v1.0.0...v1.1.0) (2026-03-27)


### Features

* **signtature:** support ED25519 with Vault Transit signing ([7f3fd53](https://github.com/deckhouse/delivery-kit-sdk/commit/7f3fd5367af71da80117e748af50bbef57409920))


### Bug Fixes

* **signver:** rename vault auth envs ([#63](https://github.com/deckhouse/delivery-kit-sdk/issues/63)) ([0cbac82](https://github.com/deckhouse/delivery-kit-sdk/commit/0cbac82233339efc3b9daf29574820a6a3a55d5b))

## 1.0.0 (2025-10-16)

### Features

* **signature**: support Vault as a remote signing provider
* **signature, file**: support signing and verifying ELF binaries
* **signature, image**: support signing and verifying image manifest
* **integrity**: add dm-verity root hash calculation for image layer
* **integrity**: add utility functions for EROFS-related operations
