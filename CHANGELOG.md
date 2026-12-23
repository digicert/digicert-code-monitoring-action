# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project aims to follow Semantic Versioning.

## [Unreleased]

### Changed

- Resolve or reuse DigiCert releases through `smctl release resolve`, and use the returned release ID, commit, and source branch for scan uploads.
- Preserve `dc-release-id` as a compatibility override and fall back to `smctl release create` when the installed smctl does not support `release resolve`.
- Document release-published and tag-push workflow options; deprecated manual GitHub release metadata inputs.
