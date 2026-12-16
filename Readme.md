# BreachScreening

BreachScreening is a .NET library for checking whether passwords appear in known data breaches. It provides a provider-agnostic core contract, an internal HIBP Pwned Passwords provider using k-anonymity, and an ASP.NET Core Identity `IPasswordValidator<TUser>` integration.

The HIBP provider uses the [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords). Password breach data is provided by [Have I Been Pwned](https://haveibeenpwned.com/); this project is not affiliated with or endorsed by Have I Been Pwned.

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

## Metrics

The HIBP provider emits metrics on the `HibpPasswordScreeningDiagnostics.MeterName` meter (`BreachScreening.Password.Hibp`), controlled by `HibpPasswordScreeningOptions.EnableMetrics` (default `true`):

- `password_screening.requests` — counter, tags `algorithm`, `outcome`
- `password_screening.duration` — histogram in seconds, tags `algorithm`, `outcome`
- `password_screening.not_verified` — counter, tags `algorithm`, `reason`

Subscribe with OpenTelemetry:

```csharp
using BreachScreening.Password.Hibp;

builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter(HibpPasswordScreeningDiagnostics.MeterName)
        .AddOtlpExporter());
```

## Logging

The library logs through `ILogger<T>` when the host configures logging and falls back to `NullLogger<T>` when it does not. Control output with standard log category filters. Because it uses standard `ILogger<T>` categories, OpenTelemetry logging exporters collect the logs automatically when configured by the host.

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

## HTTP resilience

The library does not reference Polly; `AddHibpPasswordScreening` returns `IHttpClientBuilder` so the host can add resilience. For example, with `Microsoft.Extensions.Http.Resilience` (Polly v8):

```csharp
builder.Services
    .AddHibpPasswordScreening(options =>
    {
        options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        options.UserAgent = "MyApp/1.0";
        options.Timeout = TimeSpan.FromSeconds(10);
    })
    .AddStandardResilienceHandler(options =>
    {
        options.TotalRequestTimeout.Timeout = TimeSpan.FromSeconds(6);
        options.AttemptTimeout.Timeout = TimeSpan.FromSeconds(2);
        options.Retry.MaxRetryAttempts = 2;
    });
```

Set `HibpPasswordScreeningOptions.Timeout` higher than the resilience total timeout so the pipeline can retry before the service times out. If all attempts fail or time out, screening returns `NotVerified` and the Identity policy decides whether to allow, reject, or require a password change.
