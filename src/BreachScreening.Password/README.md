# BreachScreening.Password

Provider-agnostic password screening contracts and provider composition for .NET.

## Install

```powershell
dotnet add package BreachScreening.Password
```

## What's included

- `IPasswordScreeningService` and `IPasswordScreeningProvider`
- `PasswordScreeningContext` and `PasswordScreeningResult` (`Breached`, `NotBreached`, `NotVerified`, `NoDecision`)
- Composite `IPasswordScreeningService` registered by the idempotent `AddPasswordScreening()` helper
- Composite metrics on the `BreachScreening.Password` meter (`password_screening.requests`)
- Standard failure reasons: `timeout`, `unavailable`, `rate_limited`, `invalid_response`

This package does not call an external breach source. Add a provider such as `BreachScreening.Password.Hibp`, or implement `IPasswordScreeningProvider`.

## Usage

```csharp
using BreachScreening.Password;

services.AddSingleton<IPasswordScreeningProvider>(new CustomPasswordScreeningProvider());
services.AddPasswordScreening();

var result = await screeningService.ScreenAsync(new PasswordScreeningContext(password));

if (result.Status == PasswordScreeningStatus.Breached)
{
    // Reject or otherwise handle the breached password.
}
```

## Composition

Providers run by ascending `Order` (default `0`), with registration order breaking ties:

- The first `Breached` or `NotBreached` result is terminal.
- `NotVerified` and `NoDecision` continue to later providers.
- `NoDecision` is not a failure; if all providers return `NoDecision`/`NotVerified`, the first `NotVerified` is returned, or `NotBreached` when none failed.

Register custom providers as `IPasswordScreeningProvider`, not `IPasswordScreeningService`. Never log or persist plaintext passwords; hash locally before lookup.

## Package family

- [`BreachScreening.Password.Hibp`](https://www.nuget.org/packages/BreachScreening.Password.Hibp/) — HIBP Pwned Passwords provider using k-anonymity
- [`BreachScreening.Password.Hibp.Cache`](https://www.nuget.org/packages/BreachScreening.Password.Hibp.Cache/) — optional FusionCache response caching
- [`BreachScreening.Password.Blacklist`](https://www.nuget.org/packages/BreachScreening.Password.Blacklist/) — embedded common-password pre-check
- [`BreachScreening.Password.AspNetCore.Identity`](https://www.nuget.org/packages/BreachScreening.Password.AspNetCore.Identity/) — `IPasswordValidator<TUser>` integration

## More documentation

- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Licensed under the MIT License.
