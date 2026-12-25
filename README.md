![BreachScreening](https://raw.githubusercontent.com/aotkidych/BreachScreening/main/docs/header.svg)

# BreachScreening

[![.NET CI](https://github.com/aotkidych/BreachScreening/actions/workflows/build.yml/badge.svg)](https://github.com/aotkidych/BreachScreening/actions/workflows/build.yml)
[![NuGet](https://img.shields.io/nuget/v/BreachScreening.Password.svg?style=flat-square)](https://www.nuget.org/packages/BreachScreening.Password/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](https://github.com/aotkidych/BreachScreening/blob/main/LICENSE)

BreachScreening is a .NET library for checking whether passwords appear in known data breaches. It provides a provider-agnostic core contract, a Have I Been Pwned (HIBP) Pwned Passwords provider using k-anonymity, an optional local common-password blacklist pre-check, optional FusionCache response caching, and an ASP.NET Core Identity `IPasswordValidator<TUser>` integration.

The HIBP provider uses the [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords). Password breach data is provided by [Have I Been Pwned](https://haveibeenpwned.com/); this project is not affiliated with or endorsed by Have I Been Pwned.

## Key Features

- **Privacy-preserving** — HIBP lookups use SHA-1 k-anonymity; only the first five hash characters leave the process.
- **Provider-agnostic core** — the screening contract is independent of the breach data source; multiple `IPasswordScreeningProvider` implementations compose in order via `CompositePasswordScreeningService`.
- **ASP.NET Core Identity integration** — validates new and changed passwords through `IPasswordValidator<TUser>`.
- **Configurable unavailable policy** — fail open (`Allow`), fail closed (`Reject`), or allow with `AllowAndRequireChange`.
- **Local common-password pre-check** — optional embedded 128-bit SHA-256 blacklist rejects the most common passwords without calling HIBP.
- **Optional response caching** — FusionCache-based range caching with fresh-hit serving, stale conditional revalidation, and stale fallback.
- **Resilient HTTP** — built-in outbound rate limiting, automatic response decompression, and host-configurable retries and timeouts.
- **Observable** — `System.Diagnostics.Metrics` metrics and standard `ILogger<T>` logging, collected only when the host subscribes.
- **Trim/AOT compatible** — libraries are annotated with `IsTrimmable` and `IsAotCompatible`.

## Simple Demo

```csharp
using BreachScreening.Password;
using BreachScreening.Password.AspNetCore.Identity;
using BreachScreening.Password.Blacklist;
using BreachScreening.Password.Hibp;

builder.Services.AddBlacklistPasswordScreening();

builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});

builder.Services.AddPasswordScreeningValidator<ApplicationUser>();

PasswordScreeningResult result = await screeningService.ScreenAsync(
    new PasswordScreeningContext(password));
```

With `AddPasswordScreeningValidator<TUser>()` registered, ASP.NET Core Identity screens passwords during registration, password changes, password resets, and other password validation flows automatically.

`IPasswordScreeningProvider` exposes `Order` (default `PasswordScreeningProviderOrders.Default`/`0`; lower values run first, with registration order breaking ties). `AddBlacklistPasswordScreening` registers the local common-password pre-check provider with `Order = PasswordScreeningProviderOrders.First` (`int.MinValue`), so it runs first among providers regardless of registration order; other providers run in ascending `Order` with registration order as the tie-breaker, forming a priority chain where the first `Breached` or `NotBreached` result is terminal and later providers are consulted after `NotVerified` or `NoDecision` (an abstention that is not treated as a failure). `AddHibpPasswordScreening` registers the HIBP provider as an `IPasswordScreeningProvider` and ensures the default `IPasswordScreeningService` composite is available. Custom providers implement `IPasswordScreeningProvider`, register themselves in DI, and may call `AddPasswordScreening()` (idempotent).

### Blacklist as first-level provider

The blacklist provider sets `IPasswordScreeningProvider.Order` to `PasswordScreeningProviderOrders.First`. `CompositePasswordScreeningService` sorts providers by ascending `Order` and preserves registration order for ties, so the blacklist is always first even if `AddHibpPasswordScreening` is called before it. The relative order of other providers is preserved:

```csharp
using BreachScreening.Password.Blacklist;
using BreachScreening.Password.Hibp;

builder.Services.AddBlacklistPasswordScreening(options =>
{
    options.AdditionalPasswords = new[] { "Your-Company-Name-2026!" };
});

builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});
```

A blacklist match returns `Breached(1)` without calling HIBP, the cache, or the rate limiter; a blacklist miss returns `NoDecision` so HIBP runs. Reversing the two registration calls does not change this behavior.

`AdditionalPasswords` expects plaintext text passwords from open-source/common-password wordlists; do not pre-hash them or pass HIBP-style `hash:count` lines because the provider hashes them locally.

## Supported Platforms

All packages target `net10.0`. `BreachScreening.Password.AspNetCore.Identity` also requires the `Microsoft.AspNetCore.App` framework reference.

## Documentation

See the [project page](https://aotkidych.github.io/BreachScreening/) for the story behind BreachScreening and its design principles.

Full technical documentation is located in [docs/technical.md](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md). It covers:

- configuration options and ASP.NET Core Identity policies
- metrics, logging, HTTP resilience, and outbound rate limiting
- optional response caching, cache metrics, and cache memory sizing
- building, testing, live tests, and quality gates

Release history is tracked in [CHANGELOG.md](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md).

## BreachScreening Ecosystem

| Package | Purpose | NuGet |
|---|---|---|
| `BreachScreening.Password` | Provider-agnostic contracts, context, results, failure reasons, and composite provider orchestration | [NuGet](https://www.nuget.org/packages/BreachScreening.Password/) |
| `BreachScreening.Password.Hibp` | HIBP Pwned Passwords provider (`IPasswordScreeningProvider`) using k-anonymity, rate limiting, and metrics | [NuGet](https://www.nuget.org/packages/BreachScreening.Password.Hibp/) |
| `BreachScreening.Password.Hibp.Cache` | Optional FusionCache caching handler and cache metrics | [NuGet](https://www.nuget.org/packages/BreachScreening.Password.Hibp.Cache/) |
| `BreachScreening.Password.Blacklist` | Embedded 128-bit truncated SHA-256 common-password pre-check provider returning `Breached` on match and `NoDecision` on miss | [NuGet](https://www.nuget.org/packages/BreachScreening.Password.Blacklist/) |
| `BreachScreening.Password.AspNetCore.Identity` | ASP.NET Core Identity `IPasswordValidator<TUser>` integration and policies | [NuGet](https://www.nuget.org/packages/BreachScreening.Password.AspNetCore.Identity/) |

The repository also contains a manual MVC sample in [samples/BreachScreening.Password.AspNetCore.Identity.Mvc](https://github.com/aotkidych/BreachScreening/tree/main/samples/BreachScreening.Password.AspNetCore.Identity.Mvc).

## Use-Cases

- Checking passwords against known breaches during registration, login, or password change
- Enforcing breached-password policies in ASP.NET Core Identity
- Privacy-preserving HIBP integration using k-anonymity
- Rejecting common passwords locally before making an HIBP request
- Reducing outbound HIBP traffic with optional response caching
- Monitoring password screening and cache behavior with OpenTelemetry-compatible metrics

## Vision

BreachScreening aims to provide a small, well-tested, provider-agnostic password breach screening abstraction for .NET, with a privacy-preserving HIBP provider and first-class ASP.NET Core Identity integration. The core remains independent of any single breach source, while host applications stay in control of failure policy, HTTP resilience, caching, and telemetry.

## Participating in the Project

Contributions, bug reports, and feature ideas are welcome. Before opening a pull request:

- Check the repository layout and implementation invariants in [AGENTS.md](https://github.com/aotkidych/BreachScreening/blob/main/AGENTS.md).
- Run the local verification pipeline: `powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\run-local-checks.ps1`.
- Keep intentional public API changes in `PublicAPI.Unshipped.txt` and add tests for new behavior.
- Follow the commit message convention described in [AGENTS.md](https://github.com/aotkidych/BreachScreening/blob/main/AGENTS.md).

## Development

BreachScreening targets .NET 10. The main solution is [BreachScreening.slnx](https://github.com/aotkidych/BreachScreening/blob/main/BreachScreening.slnx). From the repository root:

```powershell
dotnet restore BreachScreening.slnx
dotnet build BreachScreening.slnx --configuration Release --no-restore
dotnet test BreachScreening.slnx --configuration Release --no-build
```

See the [technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md#building-and-testing-locally) for trim/AOT analysis, mutation testing, live HIBP tests, packaging, and local package smoke checks.

## License

BreachScreening is released under the MIT license. For more information see the [license file](https://github.com/aotkidych/BreachScreening/blob/main/LICENSE).
