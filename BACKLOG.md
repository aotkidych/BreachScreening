# Backlog

## Local common-password deny-list for popular passwords

If the main reason to warm the cache for top passwords is to reject common passwords quickly, evaluate a local hashed common-password deny-list instead of caching one HIBP range per unique top password:

- Store a hashed local common-password blocklist (for example SHA-256 of each candidate password, verified locally).
- Cost is kilobytes rather than ~80 MiB for warmed HIBP range entries.
- No HIBP requests are needed for those blocked passwords.
- Keep the HIBP range cache for the long tail of breached passwords.
- This is much more efficient than caching one ~80 KiB range response per unique top password.

Before implementing, define password normalization/encoding, list provenance and licensing, privacy handling (prefer salted/keyed hashes if local storage may be exposed), `PasswordScreeningResult` occurrence/failure semantics, and provider composition/order with `BreachScreening.Password.Hibp`.
