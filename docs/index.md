---
title: BreachScreening
description: Why BreachScreening exists — privacy-preserving password breach screening for .NET and ASP.NET Core Identity.
---

![BreachScreening](header.svg)

# BreachScreening

## Why this library exists

Passwords leak in data breaches all the time. When an application lets someone choose a password that already appears in a public breach, it quietly hands attackers a working credential — and because people reuse passwords, that one mistake can expose other accounts too.

ASP.NET Core Identity handles password validation, hashing, lockout, and reset flows well, but it does not check whether a password has already been breached. Adding that check sounds simple until the real questions show up:

- **How do you check a password without sending it to a third party?**
- **What happens when the breach service is unavailable?** Rejecting every password can lock users out; accepting every password weakens the protection.
- **How do you avoid turning every password attempt into an outbound API call?**
- **How do you make the behavior observable in production?**

BreachScreening is the library built around those questions.

## What it does

BreachScreening checks passwords against the [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords) using **k-anonymity**. The password is hashed locally, and only the first five hash characters are sent to HIBP; the response is matched locally. The password and full hash never leave the process.

![K-anonymity password screening flow](k-anonymity.svg)

The core screening contract is provider-agnostic, and the ASP.NET Core Identity integration registers as an `IPasswordValidator<TUser>` so breached-password checks participate in the normal Identity flows: registration, password changes, password resets, and password validation.

This supports the compromised-password blocklist check described in [NIST SP 800-63B-4 §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html), though using this library alone does not make an application fully NIST-compliant.

## Design principles

- **Privacy first.** No password or full hash leaves the application; HTTPS is enforced by default.
- **The host owns the failure policy.** When screening cannot be verified, the application chooses to allow the password, reject it, or allow it while requiring a password change later.
- **Small, focused packages.** Core contracts are separate from the HIBP provider, the optional cache package, and the Identity integration.
- **Production-ready where it matters.** Outbound rate limiting, bounded response parsing, caching, timeouts, metrics, and logging are available without requiring a specific telemetry backend.
- **No hidden telemetry.** Metrics are emitted through standard .NET `System.Diagnostics.Metrics` and `ILogger<T>`; collection depends on the host subscribing.

## Learn more

- [Source code and README](https://github.com/aotkidych/BreachScreening)
- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Packages on NuGet.org](https://www.nuget.org/packages?q=BreachScreening)

MIT licensed. This project is not affiliated with or endorsed by Have I Been Pwned.
