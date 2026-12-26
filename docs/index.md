---
title: BreachScreening
description: Why BreachScreening exists — privacy-preserving password breach screening for .NET and ASP.NET Core Identity.
---

![BreachScreening](header.svg)

# BreachScreening

## Why this library exists

Passwords leak in data breaches all the time. When an application lets someone choose a password that already appears in a public breach, it quietly hands attackers a working credential — and because people reuse passwords, that one mistake can expose other accounts too.

ASP.NET Core Identity handles password validation, hashing, lockout, and reset flows well, but it does not check whether a password has already been breached. A production-ready implementation has to handle more than a single HTTP call:

- **Private lookups.** Hash locally and send only a prefix to HIBP using k-anonymity; never transmit the password or full hash.
- **Composable providers.** Run an embedded common-password blacklist first, then HIBP, with priority ordering and deterministic fallback for custom providers.
- **Explicit failure policy.** Let the host allow, reject, or allow-with-required-change when screening cannot be verified.
- **Controlled outbound traffic.** Bound requests with outbound rate limiting, optional FusionCache response caching, configurable timeouts, and host-configured HTTP resilience.
- **Bounded and observable behavior.** Enforce input, response-size, and HTTPS constraints while exposing standard .NET metrics and `ILogger` logs through host-configured telemetry.

BreachScreening packages these pieces for .NET and ASP.NET Core Identity.

## What it does

BreachScreening checks passwords against the [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords) using **k-anonymity**. The password is hashed locally, and only the first five hash characters are sent to HIBP; the response is matched locally. The password and full hash never leave the process.

![K-anonymity password screening flow](k-anonymity.svg)

The core screening contract is provider-agnostic, and the ASP.NET Core Identity integration registers as an `IPasswordValidator<TUser>` so breached-password checks participate in the normal Identity flows: registration, password changes, password resets, and password validation.

This supports the compromised-password blocklist check described in [NIST SP 800-63B-4 §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html), though using this library alone does not make an application fully NIST-compliant.

## Design principles

- **Privacy by design.** Hash locally and send only the configured hash prefix; passwords and full hashes never leave the process. HIBP base addresses must use HTTPS unless the host explicitly enables `AllowInsecureHttp`.
- **Host-controlled policy.** Screening returns `Breached`, `NotBreached`, or `NotVerified` with a failure reason; the host decides whether unverified passwords are allowed, rejected, or allowed with a required password change.
- **Composable, not monolithic.** Core contracts, the HIBP provider, the local blacklist, optional caching, and Identity integration are separate packages. Providers can be added or reordered, and the HTTP pipeline can be combined with host-configured resilience.
- **Safe defaults with explicit bounds.** Outbound HIBP requests are rate-limited by default; password length (128 chars), response size (1 MiB), and line length (128 chars) are bounded and validated.
- **Standard, host-owned observability.** Metrics use `System.Diagnostics.Metrics` and logs use `ILogger<T>`; instruments are collected only when the host subscribes, with no dependency on a specific telemetry backend.

## Learn more

- [Source code and README](https://github.com/aotkidych/BreachScreening)
- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Packages on NuGet.org](https://www.nuget.org/packages?q=BreachScreening)

MIT licensed. This project is not affiliated with or endorsed by Have I Been Pwned.
