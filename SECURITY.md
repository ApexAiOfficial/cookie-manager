# Security Policy

Cookie Manager handles browser cookies, which may function as active account credentials. Security reports therefore require extra care: **never include real cookie values, browser profile databases, authentication headers, session exports, private keys, or other live credentials in an issue or reproduction.**

## Reporting a vulnerability

If GitHub private vulnerability reporting is enabled for this repository, use **Security → Report a vulnerability**.

If no private reporting channel is available, open a minimal public issue stating that you found a security problem and need a private contact path. Do not include exploit details or sensitive data in that issue.

A useful sanitized report includes:

- affected Cookie Manager version;
- operating system and Python version;
- the command shape used, with domains, paths, headers, and cookie values replaced by harmless placeholders;
- expected behavior;
- observed behavior;
- a minimal synthetic reproduction when possible;
- whether the issue can expose, overwrite, transmit, or mis-handle credential-bearing data.

## Scope

Security-sensitive areas include:

- accidental disclosure of cookie values;
- unsafe export permissions or overwrite behavior;
- temporary-file or atomic-write failures that expose session material;
- incorrect cookie domain/path/Secure semantics that transmit cookies to an unintended request, including host-only cookies crossing to subdomains or redirect targets;
- credential-bearing data appearing in logs, tracebacks, or default output;
- unsafe parsing of imported JSON or Netscape cookie files;
- behavior that bypasses the documented requirement to operate only on browser data the user controls and can legitimately access.

The following are not vulnerabilities by themselves:

- inability to decrypt or access a browser profile because the OS, keyring, browser, or `browser-cookie3` does not permit it;
- sites rejecting `requests` replay because it is not a full browser session;
- lack of direct browser-profile writeback;
- lack of direct Android/iOS browser extraction.

## Replay and prefix semantics

HTTP replay re-evaluates the current session cookie jar immediately before every network send, including redirect hops, using strict host-only domain semantics. This is intentionally stricter than `requests`' default Netscape-domain behavior.

Cookie names using the `__Host-` and `__Secure-` prefixes are matched case-insensitively for warning purposes and preserved when imported for inspection; invalid prefix attributes generate warnings. Cookie Manager does not silently rewrite imported records to make them appear browser-valid.

## Credential handling expectations

When creating a reproduction:

- use synthetic cookie values such as `test-session-value`;
- use local HTTP servers or domains you control;
- do not upload real browser databases;
- revoke or rotate any credential that was accidentally exposed during testing.

## Supported versions

Security fixes are targeted at the latest released version. Older versions may not receive backported fixes unless explicitly stated in a release notice.
