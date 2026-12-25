# Governance

This document describes how Redprobe is maintained and how decisions are made.

## Model

Redprobe uses a solo-maintainer (BDFL-style) model. Julian Enggarrio Putra Pratama ([@enggarrio](https://github.com/enggarrio)) is the project lead and sole maintainer.

## Roles

- **Project lead and maintainer:** reviews and merges pull requests, triages issues, cuts releases and sets the project direction.
- **Security lead:** the project lead also acts as security lead and handles vulnerability reports as described in [SECURITY.md](./SECURITY.md).
- **Contributors:** anyone who opens issues, submits pull requests or improves documentation.

## Decision making

- Changes are proposed and discussed in GitHub issues and pull requests.
- The maintainer reviews contributions and has the final say on what is merged and released.
- Notable decisions, such as changes in direction, scope or behavior, are recorded in the related issue or in [CHANGELOG.md](./CHANGELOG.md).

## Becoming a maintainer

Contributors who make sustained, high-quality contributions (code, tests, documentation or reviews) may be invited by the project lead to become maintainers. New maintainers are added to the Maintainers table below.

## Releases

Releases are cut by the maintainer:

1. Move the notes under **Unreleased** in [CHANGELOG.md](./CHANGELOG.md) under a dated version heading.
2. Push an annotated tag (`vX.Y.Z`).
3. The release workflow runs GoReleaser, which builds the binaries and publishes them to GitHub Releases with SHA-256 checksums in `checksums.txt`.

## Security response

Vulnerabilities are reported privately through GitHub's private vulnerability reporting, as described in [SECURITY.md](./SECURITY.md). Please don't open a public issue for security problems. You can expect an acknowledgement within a few days. Once the report is confirmed, the security lead works on a fix and coordinates disclosure with the reporter.

## Code of conduct

Everyone taking part in the project is expected to follow the [Code of Conduct](./CODE_OF_CONDUCT.md).

## Changing this document

Changes to this governance document are proposed through a pull request and decided by the project lead.

## Maintainers

| Name | GitHub | Role |
| :--- | :--- | :--- |
| Julian Enggarrio Putra Pratama | [@enggarrio](https://github.com/enggarrio) | Project lead, maintainer and security lead |
