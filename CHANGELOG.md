# Changelog

Notable changes to Cookie Manager. Versions follow [Semantic Versioning](https://semver.org/).

## 2.1.3 (unreleased)

### Fixed

- Firefox 142 and later store cookie expiry in milliseconds. Persistent cookies from current Firefox and LibreWolf profiles were skipped as out of range; the expiry is now converted according to the schema version of the database, and databases from earlier versions are read as before.
- `--cookie-file` without `--browser` recognizes a Firefox database that a running Firefox has locked.
- When cookies of a Chromium-based browser cannot be decrypted on Windows, the error names the usual cause, App-Bound Encryption in Chrome and Edge 127 and later, and the ways that remain. The README describes the limit.
- `repr()` of a cookie record no longer contains the cookie value.
- The content of a cookie without a name in a Netscape file is no longer printed as if it were a name. Such a cookie is listed as `<nameless, N chars>`, stays nameless in both export formats, and is replayed without an added `=`.

### Changed

- The license is MIT. Version 2.1.2 was first published without one; the license was added on 2026-12-14 without a version change.
- Continuous integration runs Python 3.9 on Ubuntu 24.04, because the newest Ubuntu image no longer offers it.

## 2.1.2 (2026-08-31)

- First public version: inspect, edit, export, import, and replay browser cookies from the command line, with unit tests and continuous integration on Linux, Windows, and macOS.
