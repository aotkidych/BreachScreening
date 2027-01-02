![BreachScreening](https://raw.githubusercontent.com/aotkidych/BreachScreening/main/docs/header.svg)

# BreachScreening

[![.NET CI](https://github.com/aotkidych/BreachScreening/actions/workflows/build.yml/badge.svg)](https://github.com/aotkidych/BreachScreening/actions/workflows/build.yml)
[![NuGet](https://img.shields.io/nuget/v/BreachScreening.Password.svg?style=flat-square)](https://www.nuget.org/packages/BreachScreening.Password/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](https://github.com/aotkidych/BreachScreening/blob/main/LICENSE)

BreachScreening checks passwords against known data breaches. It provides a provider-agnostic .NET core, a Have I Been Pwned (HIBP) Pwned Passwords provider using k-anonymity, an optional local common-password blacklist pre-check, optional FusionCache response caching, and an ASP.NET Core Identity `IPasswordValidator<TUser>` integration.

The HIBP provider uses the [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords). Breach data is provided by [Have I Been Pwned](https://haveibeenpwned.com/); this project is not affiliated with or endorsed by Have I Been Pwned.

## Key Features

- **Privacy-preserving** — SHA-1 k-anonymity; only the first five hash characters leave the process.
- **Provider-agnostic core** — multiple `IPasswordScreeningProvider` implementations compose in priority order.
- **Identity integration** — validates new and changed passwords through `IPasswordValidator<TUser>`.
- **Explicit failure policy** — fail open (`Allow`), fail closed (`Reject`), or `AllowAndRequireChange`.
- **Local blacklist pre-check** — embedded 128-bit XxHash128 hashes reject common passwords without HIBP calls.
- **Optional response caching** — FusionCache range cache with fresh hits, conditional revalidation, and stale fallback.
- **Resilient HTTP** — outbound rate limiting, automatic decompression, and host-configured retries/timeouts.
- **Observable** — `System.Diagnostics.Metrics` meters and `ILogger<T>` logs, active only when subscribed.
- **Trim/AOT compatible** — libraries declare `IsTrimmable` and `IsAotCompatible`.

## Quick Start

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

With `AddPasswordScreeningValidator<TUser>()`, Identity screens registration, password-change, reset, and other validation flows automatically.

## Provider Order

Providers are tried by priority (`Order`), with registration order breaking ties. A `Breached` or `NotBreached` result ends screening; `NotVerified` tries the next provider.
The blacklist always runs first, rejecting known common passwords locally without calling HIBP. `AdditionalPasswords` takes plaintext passwords from wordlists, not hashes.

## Packages

| Package | Purpose | NuGet |
|---|---|---|
| `BreachScreening.Password` | Core contracts, context, results, failure reasons, provider composition | [NuGet](https://www.nuget.org/packages/BreachScreening.Password/) |
| `BreachScreening.Password.Hibp` | HIBP provider using k-anonymity, rate limiting, metrics | [NuGet](https://www.nuget.org/packages/BreachScreening.Password.Hibp/) |
| `BreachScreening.Password.Hibp.Cache` | Optional FusionCache caching handler and cache metrics | [NuGet](https://www.nuget.org/packages/BreachScreening.Password.Hibp.Cache/) |
| `BreachScreening.Password.Blacklist` | Embedded 128-bit XxHash128 common-password pre-check | [NuGet](https://www.nuget.org/packages/BreachScreening.Password.Blacklist/) |
| `BreachScreening.Password.AspNetCore.Identity` | `IPasswordValidator<TUser>` integration and policies | [NuGet](https://www.nuget.org/packages/BreachScreening.Password.AspNetCore.Identity/) |

All packages target `net10.0`; the Identity package also needs the `Microsoft.AspNetCore.App` framework reference. A manual MVC sample lives in [samples/BreachScreening.Password.AspNetCore.Identity.Mvc](samples/BreachScreening.Password.AspNetCore.Identity.Mvc).

## Documentation

- [Project page](https://aotkidych.github.io/BreachScreening/)
- [Technical documentation](docs/technical.md) — options, Identity policies, metrics, logging, HTTP resilience, rate limiting, caching, and builds/tests
- [Changelog](CHANGELOG.md)
- [Repository layout and invariants](AGENTS.md)

## Development

```powershell
dotnet restore BreachScreening.slnx
dotnet build BreachScreening.slnx --configuration Release --no-restore
dotnet test BreachScreening.slnx --configuration Release --no-build
```

Full local verification (restore, build, tests, vulnerability scan, trim/AOT analysis, pack, package smoke):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\run-local-checks.ps1
```

Before a pull request: run the checks, declare intentional public API changes in `PublicAPI.Unshipped.txt`, and follow the commit convention in [AGENTS.md](AGENTS.md). See [Building and testing locally](docs/technical.md#building-and-testing-locally) for trim/AOT, mutation, live HIBP tests, and packaging.

## License

MIT licensed. See [LICENSE](LICENSE).
