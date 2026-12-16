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

## Optional response caching

Reference `BreachScreening.Password.Hibp.Cache` and register FusionCache support:

```csharp
using BreachScreening.Password.Hibp.Cache;
using Microsoft.Extensions.Caching.Memory;
using ZiggyCreatures.Caching.Fusion;

// Bound from configuration on the client side (for example "HibpRangeCache" section).
long memoryEntryLimit = configuration.GetValue<long?>("HibpRangeCache:MemoryEntryLimit") ?? 10_000;
TimeSpan duration = configuration.GetValue<TimeSpan?>("HibpRangeCache:Duration") ?? TimeSpan.FromHours(12);
string keyPrefix = configuration["HibpRangeCache:KeyPrefix"]
    ?? HibpRangeCacheOptions.DefaultKeyPrefix;

services.AddMemoryCache(memoryCacheOptions =>
{
    memoryCacheOptions.SizeLimit = memoryEntryLimit;
});

services.AddHibpRangeCache(options =>
{
    options.KeyPrefix = keyPrefix;
})
.WithRegisteredMemoryCache()
.WithDefaultEntryOptions(entryOptions =>
{
    entryOptions.Duration = duration;
    entryOptions.Size = 1; // One unit per cached range entry.
});
```

`AddHibpRangeCache` returns `IFusionCacheBuilder`, so FusionCache configuration such as entry duration and memory limits is left to the client and can be chained with any `IFusionCacheBuilder` extension. With `Size = 1`, `MemoryCacheOptions.SizeLimit` limits the number of cached range entries; alternatively use `.WithMemoryCache(...)` to supply a dedicated `IMemoryCache` instance. It adds a caching `DelegatingHandler` to the named HIBP `HttpClient` (`HibpPasswordScreeningServiceCollectionExtensions.HttpClientName`). The handler caches range responses keyed by request URI and the `Add-Padding` header, sends `If-None-Match` / `If-Modified-Since` from cached `ETag` / `Last-Modified` values, turns `304 Not Modified` into a synthetic `200 OK` using the cached body, and buffers and caches successful responses. Register it either before or after `AddHibpPasswordScreening`.
