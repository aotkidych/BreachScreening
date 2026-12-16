# BreachScreening

BreachScreening is a .NET library for checking whether passwords appear in known data breaches. It provides a provider-agnostic core contract, an internal HIBP Pwned Passwords provider using k-anonymity, and an ASP.NET Core Identity `IPasswordValidator<TUser>` integration.

HIBP responses are automatically decompressed (gzip/deflate). If you replace the primary HTTP handler, keep `AutomaticDecompression` enabled.

```csharp
services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "MyApp/1.0";
});

var result = await screeningService.ScreenAsync(
    new PasswordScreeningContext(password));
```

```csharp
services.AddPasswordScreeningValidator<ApplicationUser>();
```

By default, `NotVerified` (screening unavailable) is **fail-open** and allows the password. To fail closed instead:

```csharp
services.AddPasswordScreeningValidator<ApplicationUser>(options =>
{
    options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.Reject;
});
```

With `Reject`, unverified passwords fail with error code `PasswordScreeningUnavailable`. You can also bind the options from configuration with `services.Configure<PasswordScreeningValidatorOptions>(configuration.GetSection("BreachScreening:Identity"))`.

To allow the password now but require a change later, register an `IPasswordScreeningUserState<TUser>` adapter:

```csharp
public sealed class ApplicationUser : IdentityUser
{
    public bool MustChangePassword { get; set; }
}

public sealed class ApplicationUserState : IPasswordScreeningUserState<ApplicationUser>
{
    public void SetChangeRequired(ApplicationUser user, bool required) =>
        user.MustChangePassword = required;
}

services.AddScoped<IPasswordScreeningUserState<ApplicationUser>, ApplicationUserState>();

services.AddPasswordScreeningValidator<ApplicationUser>(options =>
{
    options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange;
});
```

With `AllowAndRequireChange`, `NotVerified` calls `SetChangeRequired(user, true)` on the adapter and returns success; a later verified `NotBreached` password validation calls `SetChangeRequired(user, false)`. Enforcing the flag (for example redirecting signed-in users to a change-password page) is left to the host. Use a custom adapter for stock `IdentityUser` or any other state mechanism (claims, separate table, etc.).

## Logging

The library logs through `ILogger<T>` when the host configures logging and falls back to `NullLogger<T>` when it does not. Control output with standard log category filters:

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "BreachScreening": "Information",
      "BreachScreening.Password.Hibp.Internal.HibpPasswordScreeningService": "Debug"
    }
  }
}
```

- `None` disables library logs.
- `Warning` logs only failures and fail-open warnings.
- `Information` also logs breached-password rejections.
- `Debug` adds successful HIBP screening completion logs.
