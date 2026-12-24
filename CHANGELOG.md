# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project aims to follow Semantic Versioning.

## [Unreleased]

### Changed

- Resolve or reuse DigiCert releases through `smctl release resolve`, and use the returned release ID, commit, and source branch for scan uploads.
- Preserve `dc-release-id` as a compatibility override and fall back to `smctl release create` when the installed smctl does not support `release resolve`.
- Document release-published and tag-push workflow options; deprecated manual GitHub release metadata inputs.
- Detect the workflow trigger and forward its tag, branch, and commit to smctl; `tag`, `branch`, and `commit-sha` inputs still take precedence.
- Never send a tag name as the source branch: release and tag triggers let smctl choose and verify the branch, and uploads fall back to the release target or default branch.
- Keep the trigger-derived upload branch when smctl returns no source branch.
- Skip runs for `release` actions other than `published`, `released`, and `prereleased` with a notice.
- Fail before checkout when `with-release: true` is used on a `pull_request` event.
