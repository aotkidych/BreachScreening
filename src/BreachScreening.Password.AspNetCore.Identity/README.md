# BreachScreening.Password.AspNetCore.Identity

ASP.NET Core Identity `IPasswordValidator<TUser>` integration for `BreachScreening.Password`.

This package validates passwords through the configured `IPasswordScreeningService`. Register a provider such as `BreachScreening.Password.Hibp` alongside it.

## Install

```powershell
dotnet add package BreachScreening.Password.AspNetCore.Identity
```

## Register

```csharp
using BreachScreening.Password.AspNetCore.Identity;
using BreachScreening.Password.Hibp;

builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});

builder.Services.AddPasswordScreeningValidator<ApplicationUser>();
```

The validator runs during ASP.NET Core Identity password validation flows (registration, password changes, resets, and other user-manager operations) and returns Identity errors such as `PasswordBreached`, `PasswordScreeningUnavailable`, and `PasswordTooLong` as appropriate.

## `NotVerified` policy

The default behavior is fail-open (`Allow`):

```csharp
builder.Services.AddPasswordScreeningValidator<ApplicationUser>(options =>
{
    options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.Reject;
});
```

- `Allow` (default) — permit the password when screening is unavailable; the validator logs the event.
- `Reject` — reject the password with error code `PasswordScreeningUnavailable`.
- `AllowAndRequireChange` — permit the password for now and call `SetChangeRequired(user, true)` on an `IPasswordScreeningUserState<TUser>` adapter. Register an adapter for your user type and enforce the flag in your application flow.

Options can also be bound from the `BreachScreening:Identity` configuration section:

```csharp
builder.Services.Configure<PasswordScreeningValidatorOptions>(
    builder.Configuration.GetSection("BreachScreening:Identity"));
```

## More documentation

- [Technical documentation — Identity integration and policies](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md#aspnet-core-identity-integration)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Licensed under the MIT License.
