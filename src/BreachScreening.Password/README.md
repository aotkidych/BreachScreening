# BreachScreening.Password

Provider-agnostic password screening contracts and provider composition for .NET.

## Install

```powershell
dotnet add package BreachScreening.Password
```

## What's included

- `IPasswordScreeningService` and `IPasswordScreeningProvider`
- `PasswordScreeningContext` and `PasswordScreeningResult` (`Breached`, `NotBreached`, `NotVerified`, `NoDecision`)
- Built-in provider composition registered as `IPasswordScreeningService` by the idempotent `AddPasswordScreening()` helper
- Standard failure reasons such as `timeout`, `unavailable`, `rate_limited`, and `invalid_response`

This package does not call an external breach source. Add a provider package such as `BreachScreening.Password.Hibp`, or implement `IPasswordScreeningProvider` for your own source.

## BreachScreening package family

- [`BreachScreening.Password.Hibp`](https://www.nuget.org/packages/BreachScreening.Password.Hibp/) — Have I Been Pwned Pwned Passwords provider using k-anonymity.
- [`BreachScreening.Password.Hibp.Cache`](https://www.nuget.org/packages/BreachScreening.Password.Hibp.Cache/) — optional FusionCache response caching for the HIBP provider.
- [`BreachScreening.Password.AspNetCore.Identity`](https://www.nuget.org/packages/BreachScreening.Password.AspNetCore.Identity/) — `IPasswordValidator<TUser>` integration.

## Usage

Register a provider and ensure the composite screening service is available:

```csharp
using BreachScreening.Password;

services.AddSingleton<IPasswordScreeningProvider>(new CustomPasswordScreeningProvider());
services.AddPasswordScreening();

var result = await screeningService.ScreenAsync(
    new PasswordScreeningContext(password));

if (result.Status == PasswordScreeningStatus.Breached)
{
    // Reject or otherwise handle the breached password.
}
```

Providers run in registration order as a priority chain:

- The first `Breached` or `NotBreached` result is terminal.
- Later providers are consulted when earlier providers return `NotVerified` or `NoDecision`.
- `NoDecision` continues without being recorded as a failure.
- If every provider returns `NoDecision` and/or `NotVerified`, the first `NotVerified` result is returned, or `NotBreached` when no provider reported a failure.

Register callers directly as `IPasswordScreeningProvider`, not as `IPasswordScreeningService`. Never log or persist plaintext passwords; hash locally before checking a store.

## More documentation

- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Licensed under the MIT License.
