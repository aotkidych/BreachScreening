---
title: BreachScreening
description: Why BreachScreening exists — privacy-preserving password breach screening for .NET and ASP.NET Core Identity.
---

![BreachScreening](header.svg)

# BreachScreening

## Why this library exists

Passwords leak in data breaches constantly. Accepting a password that already appears in a public breach hands attackers a working credential, and password reuse can expose other accounts too.

ASP.NET Core Identity handles validation, hashing, lockout, and reset flows, but does not check whether a password is breached. A production-ready check needs more than one HTTP call:

- **Private lookups.** Hash locally and send only a prefix to HIBP via k-anonymity; never transmit the password or full hash.
- **Composable providers.** Run an embedded common-password blacklist first, then HIBP, with priority ordering and deterministic fallback.
- **Explicit failure policy.** Allow, reject, or allow-with-required-change when screening cannot be verified.
- **Controlled outbound traffic.** Bound requests with rate limiting, optional FusionCache response caching, timeouts, and host-configured resilience.
- **Bounded and observable behavior.** Enforce input, response-size, and HTTPS limits; expose standard `System.Diagnostics.Metrics` and `ILogger` telemetry.

BreachScreening packages these pieces for .NET and ASP.NET Core Identity.

## What it does

BreachScreening checks passwords against the [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords) using **k-anonymity**. The password is hashed locally and only the first five hash characters are sent to HIBP; returned suffixes are matched locally. The password and full hash never leave the process.

![K-anonymity password screening flow](k-anonymity.svg)

The core contract is provider-agnostic, and the Identity integration registers as an `IPasswordValidator<TUser>` so checks run during registration, password changes, resets, and other validation flows.

This supports the compromised-password blocklist check in [NIST SP 800-63B-4 §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html); using this library alone does not make an application fully NIST-compliant.

## Design principles

- **Privacy by design.** Hash locally and send only the configured prefix. HIBP base addresses must use HTTPS unless the host explicitly enables `AllowInsecureHttp`.
- **Host-controlled policy.** Screening returns `Breached`, `NotBreached`, or `NotVerified` with a reason; the host decides whether unverified passwords are allowed, rejected, or allowed with a required password change.
- **Composable, not monolithic.** Core contracts, HIBP, the local blacklist, optional caching, and Identity integration are separate packages. Providers can be added or reordered; host resilience composes with the HTTP pipeline.
- **Optional caching.** Prefix-range responses can be cached in memory or a shared L2 cache to reduce outbound traffic; cached data never includes passwords or full hashes.
- **Safe defaults with explicit bounds.** Outbound HIBP requests are rate-limited by default; password length (128 chars), response size (1 MiB), and line length (128 chars) are bounded and validated.
- **Standard, host-owned observability.** Uses `System.Diagnostics.Metrics` and `ILogger<T>`; instruments are collected only when the host subscribes, with no backend dependency.

## Learn more

- [Source code and README](https://github.com/aotkidych/BreachScreening)
- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Packages on NuGet.org](https://www.nuget.org/packages?q=BreachScreening)

MIT licensed. This project is not affiliated with or endorsed by Have I Been Pwned.
