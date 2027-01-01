# Cookie Manager 2.1.3

Cookie Manager is a security-conscious Python CLI for inspecting, editing, exporting, importing, and replaying browser cookies **you control and can legitimately access**.

It uses `browser-cookie3` for local desktop-browser extraction and `requests` for HTTP replay. It does **not** write cookies back into browser profile databases and does not pretend that `requests` is a complete browser session.

## Design principles

- **Explicit browser access.** There is no implicit Chrome, Firefox, Brave, or other browser default. Running `cookie-manager` with no arguments shows help; browser extraction begins only after a source is explicitly selected.
- **Credential-aware defaults.** Cookie values are redacted unless explicitly requested, exports are written atomically, and POSIX exports are created with owner-only permissions.
- **Correct replay scoping.** The internal model preserves host-only/domain behavior, path, Secure, HttpOnly, expiration, session state, and available nonstandard metadata. HTTP replay re-evaluates cookie scope before every network send, including redirects, so host-only cookies are not widened to subdomains by `requests`' liberal default policy.
- **Strict filtering.** Cookie Manager post-filters domains itself instead of relying on `browser-cookie3`'s broader substring query.
- **Bounded input and output.** Imported cookie files and record counts are capped at generous limits, HTTP requests require positive finite timeouts, and response previews are opt-in and bounded.
- **Small implementation, serious verification.** The application remains a single Python module with a focused automated test suite and cross-platform CI.

## Requirements

- Python 3.9+
- `browser-cookie3==0.20.1`
- `requests>=2.31,<3`

Install from a clone or extracted source tree:

```bash
python -m pip install .
```

Then verify the CLI:

```bash
cookie-manager --version
cookie-manager --help
```

You can also run the module directly without installing the console entry point:

```bash
python cookie_manager.py --help
```

## Quick start

### Firefox: list cookies for a site

```bash
cookie-manager --browser firefox --domain example.com --list
```

### Firefox: export to JSON

```bash
cookie-manager \
  --browser firefox \
  --domain example.com \
  --export-json backup.json
```

### Chrome, Edge, Brave, and other supported loaders

Browser selection is explicit:

```bash
cookie-manager --browser chrome --domain example.com --list
cookie-manager --browser edge --domain example.com --list
cookie-manager --browser brave --domain example.com --list
```

The CLI exposes these `browser-cookie3` loader names when available in the installed dependency:

```text
chrome, chromium, firefox, edge, opera, opera_gx, brave,
vivaldi, librewolf, arc, safari, lynx, w3m
```

**Chrome and Edge on Windows:** since version 127, Chrome encrypts its cookies on Windows with [App-Bound Encryption](https://security.googleblog.com/2024/07/improving-security-of-chrome-cookies-on.html), which ties the key to Chrome itself: "If another app on the system tries to decrypt the same data, it will fail." Microsoft Edge has the [same protection](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/applicationboundencryptionenabled) since version 127, and other Chromium-based browsers may use it too. `browser-cookie3` cannot decrypt such cookies and Cookie Manager does not bypass the protection: the command stops with an error that says so and exports nothing. Use `--browser firefox`, or export the cookies with a tool inside the browser and open the file with `--load-netscape` or `--load-json`.

Loader availability and decryption behavior vary by operating system, installed browser, browser profile, and keyring access. Cookie Manager reports an actionable error when the selected loader is unavailable or cannot read the profile.

## Explicit cookie databases

A Firefox-style SQLite database can be safely recognized by schema and therefore does not require a separate browser name:

```bash
cookie-manager \
  --cookie-file /path/to/profile/cookies.sqlite \
  --domain example.com \
  --list
```

Firefox-derived profiles that use the same cookie schema can use the same mechanism when the database is actually accessible.

Firefox 142 and later store the cookie expiry in milliseconds, earlier versions in seconds. Cookie Manager reads the schema version of the database and converts accordingly, for Firefox, LibreWolf, and other Firefox-derived profiles.

The database can be read while the browser is running. Cookies that the browser has so far written only to its write-ahead log (`cookies.sqlite-wal`) are not included; close the browser first when the export must be complete.

Chromium-family databases require the browser to be named explicitly because decryption/keyring behavior can differ by browser:

```bash
cookie-manager \
  --browser chrome \
  --cookie-file /path/to/Cookies \
  --domain example.com \
  --list
```

If a Chromium database is supplied without `--browser`, Cookie Manager refuses to guess.

## Import, edit, convert, and replay

### Load a Cookie Manager JSON export

```bash
cookie-manager --load-json backup.json --list
```

### Load Netscape `cookies.txt`

```bash
cookie-manager --load-netscape cookies.txt --list
```

For deterministic format detection, imported Netscape files must include a standard `Netscape HTTP Cookie File`-style header near the top. Header-less extension exports should be normalized or given that header before import.

### Interactive editor

```bash
cookie-manager --load-json backup.json --edit
```

Editor commands:

```text
list, l
add, a
edit INDEX, e INDEX
delete INDEX, d INDEX
save-json [PATH], sj
save-netscape [PATH], sn
test URL, t URL
values
help, h
quit, q
```

Cookie values remain redacted in listings unless `--show-values` is supplied or value visibility is explicitly toggled in the editor. Default redaction reveals only the value length, not any credential characters. A cookie without a name (an empty name field in a Netscape file) is listed as `<nameless, N chars>`, because its only content is its value. New values are entered through hidden terminal input.

### Replay cookies with an HTTP GET

```bash
cookie-manager \
  --load-json backup.json \
  --url https://example.com/account
```

The result reports status, final URL, redirect count, content type, content length, and the **names** of cookies attached to the final request. Cookie values are not printed by default.

A cookie without a name counts as having its content as its name. If another cookie of that name has the same domain and path, only the later of the two is sent, without a warning.

A bounded textual body preview is opt-in:

```bash
cookie-manager \
  --load-json backup.json \
  --url https://example.com/account \
  --body-preview \
  --preview-bytes 1200
```

Additional non-credential request headers can be repeated:

```bash
cookie-manager \
  --load-json backup.json \
  --url https://example.com/account \
  --header 'Accept: application/json'
```

`Cookie`, `Authorization`, `Host`, and `Content-Length` overrides are rejected so the cookie jar and HTTP client remain authoritative.

## Domain filtering

`browser-cookie3` uses a broad substring match internally for its domain query. Cookie Manager therefore applies strict filtering after extraction.

Two modes are available:

- `--domain-mode scope` (default): include the named domain and cookies stored for child domains.
- `--domain-mode host`: include cookies that could apply to the exact host, including valid parent-domain cookies.

Examples:

```bash
# example.com plus app.example.com, api.example.com, etc.
cookie-manager --browser firefox --domain example.com --domain-mode scope --list

# Cookies applicable to this exact host
cookie-manager --browser firefox --domain app.example.com --domain-mode host --list
```

The filter accepts domains or absolute URLs and normalizes IDN, IPv4, IPv6, and ordinary host names.

## Export formats

### Versioned JSON

The default JSON export is a versioned envelope containing metadata and a `cookies` array. The loader remains compatible with earlier bare-list Cookie Manager exports, including the original v1 `rest.HttpOnly` representation.

For software that requires a bare JSON array:

```bash
cookie-manager \
  --browser firefox \
  --export-json cookies.json \
  --bare-json-list
```

`--bare-json-list` is rejected unless `--export-json` is also present.

### Netscape format

The Netscape writer preserves representable cookie semantics including:

- host-only versus domain cookies;
- session cookies using expiry `0`;
- integer expiration timestamps;
- Secure;
- HttpOnly using the standard `#HttpOnly_` prefix.

Classic Netscape format has no standard fields for metadata such as `SameSite` or `Priority`. When such non-HttpOnly metadata is present, Cookie Manager emits a warning before export rather than silently implying a lossless conversion. JSON is the preferred format when that metadata must be preserved.

```bash
cookie-manager \
  --browser firefox \
  --domain example.com \
  --export-netscape cookies.txt
```

## Expired cookies

Expired cookies are omitted by default:

```bash
cookie-manager --load-json backup.json --list
```

Retain them only when intentionally inspecting historical or migration data:

```bash
cookie-manager --load-json backup.json --include-expired --list
```

## Security model

Browser cookies may be equivalent to active login credentials while valid.

- Keep exports local and private.
- Never commit real cookie exports or browser databases to Git.
- Never attach real cookies or profile databases to bug reports.
- Delete exports when they are no longer needed.
- Full values are redacted unless explicitly requested.
- JSON and Netscape exports are created through an atomic same-directory replacement.
- POSIX export files are created with mode `0600` and the resulting mode is reported.
- On Windows, the tool cannot claim POSIX permission semantics; verify NTFS ACLs if stronger isolation is required.
- `--no-verify-tls` emits a warning and should be reserved for deliberate local/test scenarios.
- Imported or edited `__Host-` / `__Secure-` cookies that violate their browser prefix requirements are preserved for inspection but generate explicit warnings rather than being silently treated as browser-valid.

See [SECURITY.md](SECURITY.md) before reporting a security-sensitive issue.

## Import limits

To prevent accidental memory exhaustion or pathological values from unexpectedly large inputs, Cookie Manager rejects:

- imported JSON or Netscape files larger than 64 MiB;
- imports containing more than 100,000 cookie records;
- cookie expiry timestamps beyond `9999-12-31 23:59:59 UTC`.

These limits are intentionally far above normal interactive browser-cookie workloads.

## What HTTP replay does — and does not — reproduce

Cookie Manager builds a real `requests.Session` and preserves cookie name, value, domain, path, Secure, expiry, host-only/domain semantics, HttpOnly metadata, and available nonstandard metadata. Because `requests` uses a historically liberal cookie-domain policy internally, Cookie Manager replaces the outgoing `Cookie` header immediately before every network send using a strict standard-library cookie policy. This check also runs on redirect hops, preventing a host-only cookie for `example.com` from being sent to `sub.example.com`.

`http.cookiejar` does not attach host-only cookies to single-label hosts such as `localhost` or container/service names, and likewise does not attach them to IPv6 literals during replay. For local testing that needs host-only cookies, use `127.0.0.1` or a dotted hostname instead of relying on those host forms.

It does **not** clone:

- JavaScript state;
- `localStorage` or `sessionStorage`;
- service workers;
- browser TLS or HTTP fingerprints;
- device-bound credentials;
- CSRF state stored outside cookies;
- browser extensions or browser-specific runtime behavior.

A site can therefore reject replay even when the cookie jar itself is valid.

## Platform expectations

| Environment | Direct browser extraction | JSON/Netscape edit/export | `requests` replay | Notes |
| --- | --- | --- | --- | --- |
| Linux desktop | Supported where the selected `browser-cookie3` loader/profile/keyring works | Yes | Yes | Browser/keyring permissions can vary. |
| Windows desktop | Firefox-family browsers; Chrome and Edge 127 and later are normally not readable (App-Bound Encryption) | Yes | Yes | Verify ACLs for sensitive exports. |
| macOS desktop | Supported for loaders provided by `browser-cookie3` on macOS | Yes | Yes | Loader availability is browser-specific. |
| Explicit Firefox-style DB | Yes, when accessible | Yes | Yes | Schema can be inferred safely. |
| Explicit Chromium-family DB | Yes, when accessible and decryptable | Yes | Yes | `--browser` is required. |
| Android/iOS Python runtime | Not a supported direct browser-extraction target | Potentially, when files are accessible | Potentially | Mobile app sandboxes generally prevent ordinary access to another browser app's private profile. |

This matrix describes Cookie Manager's support boundary; it is not a guarantee that every browser version or profile can be decrypted on every machine.

## Testing

The test suite uses synthetic cookies, temporary files, mocks, and a local HTTP server. It does not require real browser profiles, real accounts, external websites, or live credentials.

Run:

```bash
python -m unittest discover -s tests -v
```

The suite covers, among other things:

- cookie metadata round trips;
- HttpOnly handling;
- host-only/domain semantics, including subdomain and redirect replay regression tests;
- strict domain filters;
- JSON and Netscape compatibility, including explicit warnings for lossy Netscape metadata conversion;
- legacy JSON normalization, including v1 bare-list and v1 envelope session-expiry behavior;
- duplicate and expiration handling;
- owner-only POSIX exports;
- temporary-file cleanup on failed atomic replacement;
- safe handling of final-path symlinks on POSIX;
- browser-loader argument routing;
- explicit source-selection behavior;
- Firefox DB schema inference, including a locked database, and Chromium refusal-to-guess behavior;
- Firefox expiry units before and after Firefox 142, read through the real `browser-cookie3` loaders from made-up databases;
- import file/record limits;
- positive finite HTTP timeout parsing;
- Secure and path cookie policy at the send-time replay layer;
- nested-input cancellation, clean Ctrl+C exit behavior, deep-JSON diagnostics, and dangling-symlink overwrite protection;
- `__Host-` / `__Secure-` semantic warnings;
- real local HTTP cookie replay.

## Continuous integration

The repository includes a GitHub Actions matrix for:

- Ubuntu, Windows, and macOS;
- Python 3.9, 3.10, 3.11, 3.12, and 3.13;
- installation from `pyproject.toml`;
- compilation;
- the complete unit test suite;
- installed CLI help/version smoke tests.

CI intentionally does not attempt live browser extraction because browser profiles and OS keyrings are environment-specific and should not be represented by synthetic green checks.

## PyInstaller

Build on the same operating system you intend to run. Start with `--onedir`, because browser extraction depends on platform-specific keyring and cryptography components:

```bash
python -m pip install pyinstaller
pyinstaller --clean --onedir --name cookie-manager cookie_manager.py
```

Validate real browser extraction in the resulting directory before considering a `--onefile` build.

A Linux executable is not a Windows executable, and vice versa.

## Project boundary

Cookie Manager deliberately does not:

- write into browser cookie databases;
- bypass browser/OS access controls or keyrings;
- bypass MFA or site authentication controls;
- automate a browser;
- provide cloud storage or synchronization;
- treat `requests` as an anti-detection browser;
- obtain cookies from accounts or systems the user does not control.

The project is intentionally compact: one implementation module, focused tests, standard Python packaging metadata, a security policy, and CI appropriate to the stated cross-platform support claims.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).
