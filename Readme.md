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
- `password_screening.not_verified` — counter, tags `algorithm`, `reason` (`timeout`, `unavailable`, `invalid_response`, `rate_limited`)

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

## Rate limiting and throttling

The HIBP provider includes an opt-out outbound token-bucket rate limiter for HIBP requests. It is enabled by default with configurable defaults:

```csharp
using System.Threading.RateLimiting;

builder.Services
    .AddHibpPasswordScreening(options =>
    {
        options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        options.UserAgent = "MyApp/1.0";
        options.Timeout = TimeSpan.FromSeconds(10);

        // Defaults shown; override or disable as needed.
        options.RateLimiting.Enabled = true;
        options.RateLimiting.TokenLimit = 10;
        options.RateLimiting.TokensPerPeriod = 5;
        options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromSeconds(1);
        options.RateLimiting.QueueLimit = 20;
        options.RateLimiting.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
    });
```

Each outbound HIBP request consumes one token. Up to `QueueLimit` requests wait for a token; additional requests are rejected with `429 Too Many Requests`, which the screening service reports as `NotVerified` with failure reason `PasswordScreeningFailureReasons.RateLimited` (`rate_limited`). The limiter is process-wide per application instance. Set `options.RateLimiting.Enabled = false` to disable it.

Hosts should also rate-limit password attempts at the application boundary (for example, login, registration, and password-change endpoints per IP or user), especially when no user identity exists yet. Optional response caching reduces response body downloads by revalidating with conditional requests (`If-None-Match` / `If-Modified-Since` and `304 Not Modified`), but it still sends one HTTP request per screening call. Each application instance also keeps its own in-memory cache by default; when running multiple instances, configure a shared FusionCache distributed cache or apply rate limits so outbound HIBP traffic does not multiply.

Retries and timeouts remain host-configured through the returned `IHttpClientBuilder`. With `Microsoft.Extensions.Http.Resilience`:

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

When rate limiting, retries, or timeouts eventually fail, screening returns `NotVerified` and the Identity policy decides whether to allow, reject, or require a password change.

## Optional response caching

Reference `BreachScreening.Password.Hibp.Cache` and register FusionCache support:

```csharp
services.AddHibpRangeCache(options =>
{
    configuration
        .GetSection(HibpRangeCacheOptions.SectionName)
        .Bind(options);
});
```

By default this binds the `Hibp:RangeCache` section:

```json
"Hibp": {
  "RangeCache": {
    "KeyPrefix": "BreachScreening.Password.Hibp:range:",
    "MaxEntries": 1024,
    "Duration": "12:00:00"
  }
}
```

`HibpRangeCacheOptions` defaults to `SectionName = "Hibp:RangeCache"`, `CacheName = "BreachScreening.Password.Hibp.RangeCache"`, `KeyPrefix = "BreachScreening.Password.Hibp:range:"`, `MaxEntries = 1024`, and `Duration = 12h`. `AddHibpRangeCache` returns `IFusionCacheBuilder`, so additional FusionCache configuration can be chained with any `IFusionCacheBuilder` extension. `SectionName` and `CacheName` are constants; the configurable options, defaults, and validation limits are:

| Option | Default | Min | Max |
|---|---|---|---|
| `KeyPrefix` | `"BreachScreening.Password.Hibp:range:"` | Non-empty, non-whitespace string | No fixed limit |
| `MaxEntries` | `1024` | `1` | `1,000,000` |
| `Duration` | `12` hours | `> 0` (positive) | `365` days |

Invalid option values fail startup with `OptionsValidationException`.

The library uses a dedicated `MemoryCache` instance and a dedicated named FusionCache (`HibpRangeCacheOptions.CacheName`); it does not modify the host's `IMemoryCache`/`MemoryCacheOptions` or default `IFusionCache`. With `Size = 1` per cached range entry, `MaxEntries` limits the number of cached range entries in that dedicated cache. When the cache is full, `MemoryCache` compacts and evicts existing entries using its normal eviction rules rather than failing the write. A later request for an evicted range misses the cache, performs an unconditional HIBP GET, and repopulates the entry. If traffic spans more than the configured entry limit, cache churn reduces hit effectiveness and increases full range downloads.

### Cache memory estimate

`MaxEntries` limits entry count, not bytes. Each entry stores the raw HIBP response body (`byte[]`) plus `ETag`, `Last-Modified`, cache key, and FusionCache/MemoryCache metadata (roughly `0.5–1 KB` overhead per entry). HIBP range line length is roughly 40–42 bytes; an average response is roughly `25 KB` without padding and `40 KB` with `Add-Padding: true` (individual ranges can vary). Approximate body memory is therefore:

```text
approx memory ≈ MaxEntries × (response body bytes + ~0.5–1 KB metadata)
```

| `MaxEntries` | Setting | No padding (~25 KB/entry) | Padding enabled (~40 KB/entry) |
|---|---|---|---|
| `1` | Min | ~25 KB | ~40 KB |
| `1024` | Default | ~25 MB | ~40 MB |
| `1,000,000` | Max | ~25 GB | ~40 GB |

Add roughly `0.5–1 MB` of metadata at the default `1024` entries (about `0.5–1 GB` at the `1,000,000` maximum). With `Add-Padding` enabled (the default), bodies are larger and more uniform; `1,000,000` entries is a validation ceiling, not a recommended production value. For memory-constrained hosts, keep `MaxEntries` low or use a byte-based cache sizing strategy instead of entry count.

The cache package adds a caching `DelegatingHandler` to the named HIBP `HttpClient` (`HibpPasswordScreeningServiceCollectionExtensions.HttpClientName`). The handler caches range responses keyed by request URI and the `Add-Padding` header, sends `If-None-Match` / `If-Modified-Since` from cached `ETag` / `Last-Modified` values, turns `304 Not Modified` into a synthetic `200 OK` using the cached body, and buffers and caches successful responses. Register it either before or after `AddHibpPasswordScreening`.
