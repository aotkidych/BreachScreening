# Recorded HIBP range response fixtures

These fixtures capture real Pwned Passwords range response shapes for contract tests.

Recorded on 2026-12-18 from `https://api.pwnedpasswords.com` with `User-Agent: BreachScreening.Tests/1.0`:

- `5BAA6-padded.txt` — `GET /range/5BAA6` with `Add-Padding: true` (SHA-1, 35-char suffix lines, includes zero-count padding entries).
- `5BAA6-unpadded.txt` — `GET /range/5BAA6` without padding.
- `8846F-ntlm-padded.txt` — `GET /range/8846F?mode=ntlm` with `Add-Padding: true` (27-char NTLM suffix lines).

Status-only fixtures:

- `304.txt` — empty body for HTTP `304 Not Modified`.
- `429.txt` — representative `429 Too Many Requests` body.
- `503.txt` — representative `503 Service Unavailable` body.

The responses use `Content-Type: text/plain; charset=utf-8` and lines formatted as `<suffix>:<count>`. Password breach data is provided by Have I Been Pwned; this project is not affiliated with or endorsed by Have I Been Pwned.
