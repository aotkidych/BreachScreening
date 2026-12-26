# BreachScreening

BreachScreening is a .NET library for checking whether passwords appear in known data breaches. It provides a provider-agnostic core contract, the HIBP Pwned Passwords provider package using k-anonymity, and an ASP.NET Core Identity `IPasswordValidator<TUser>` integration.

The HIBP provider uses the [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords). Password breach data is provided by [Have I Been Pwned](https://haveibeenpwned.com/); this project is not affiliated with or endorsed by Have I Been Pwned.

## Contents

- [How k-anonymity works](#how-k-anonymity-works)
- [Package architecture](#package-architecture)
- [Provider composition](#provider-composition)
  - [Creating and registering a custom provider](#creating-and-registering-a-custom-provider)
  - [Common-password blacklist pre-check](#common-password-blacklist-pre-check)
- [ASP.NET Core Identity integration](#aspnet-core-identity-integration)
- [Metrics](#metrics)
  - [HTTP client metrics](#http-client-metrics)
- [Logging](#logging)
- [HTTP resilience](#http-resilience)
- [Rate limiting and throttling](#rate-limiting-and-throttling)
- [Optional response caching](#optional-response-caching)
  - [Extending FusionCache configuration](#extending-fusioncache-configuration)
  - [Cache schema](#cache-schema)
  - [Distributed cache (L2)](#distributed-cache-l2)
  - [Is caching worth it?](#is-caching-worth-it)
  - [Cache memory estimate](#cache-memory-estimate)
  - [Why cache prefix-range responses](#why-cache-prefix-range-responses)
  - [Cache metrics](#cache-metrics)
- [Building and testing locally](#building-and-testing-locally)
  - [Test-quality and API gates](#test-quality-and-api-gates)

## How k-anonymity works

![K-anonymity password screening flow](k-anonymity.svg)

By default, BreachScreening hashes the password locally with SHA-1, sends only the five-character prefix to the HIBP range API, and compares the returned suffixes locally; `HashAlgorithm` (for example NTLM mode) and `PrefixLength` (1–5, default 5) are configurable. Values above 5 are rejected because they erode k-anonymity by exposing more of the password hash. The password and full hash never leave the application.

Password-derived byte buffers are zeroed in `finally` blocks, and the NTLM hasher resets the BouncyCastle `MD4Digest` state in `finally` so its internal buffer is cleared. Managed `string` copies (the plaintext password supplied by the caller and intermediate hex hash strings) cannot be reliably zeroed and remain subject to garbage collection.

## Package architecture

BreachScreening is split into five packages around a provider-agnostic core: the HIBP provider implements `IPasswordScreeningProvider`, the blacklist provider is a local common-password pre-check, the core composes providers through `CompositePasswordScreeningService`, the optional cache package adds an HTTP handler and FusionCache layer, and the Identity package integrates screening into `IPasswordValidator<TUser>`.

```mermaid
flowchart TB
    Identity["BreachScreening.Password.AspNetCore.Identity"]
    Cache["BreachScreening.Password.Hibp.Cache<br/>(optional)"]
    Hibp["BreachScreening.Password.Hibp"]
    Blacklist["BreachScreening.Password.Blacklist"]
    Core["BreachScreening.Password<br/>(contracts and composition)"]

    Identity --> Core
    Hibp --> Core
    Blacklist --> Core
    Cache -.-> Hibp
```

| Package | Role | Depends on |
|---|---|---|
| `BreachScreening.Password` | Core contracts, context, result, failure reasons, composite provider orchestration | `Microsoft.Extensions.DependencyInjection.Abstractions` |
| `BreachScreening.Password.Hibp` | HIBP provider (`IPasswordScreeningProvider`), hashing, rate limiting, provider metrics | Core |
| `BreachScreening.Password.Blacklist` | Embedded 128-bit XxHash128 common-password pre-check (`IPasswordScreeningProvider`), returning `Breached` on match and `NoDecision` on miss | Core |
| `BreachScreening.Password.Hibp.Cache` | Optional cache handler and cache metrics | Hibp, FusionCache |
| `BreachScreening.Password.AspNetCore.Identity` | Identity password validator and policies | Core, `Microsoft.AspNetCore.App` |

Only package-level dependencies are shown above.

HIBP responses are automatically decompressed (gzip/deflate). Automatic redirects and cookies are disabled on the named HIBP `HttpClient` (`AllowAutoRedirect = false`, `UseCookies = false`); redirect responses are not followed (for example, across hosts or from HTTPS to HTTP) and are reported as `NotVerified` with reason `unavailable`. If you replace the primary HTTP handler, keep `AutomaticDecompression` enabled, disable automatic redirects, and avoid cookie storage.

`BaseAddress` must use HTTPS. Plain HTTP exposes screening results to tampering: anyone on the network path can return a forged "not breached" response. For local tests or a trusted TLS-terminating proxy, opt in explicitly:

```csharp
options.BaseAddress = new Uri("http://localhost:8080/");
options.AllowInsecureHttp = true;
```

Range responses are read with a 1 MiB cap. Without the cache package, a larger response is reported as `NotVerified` with reason `invalid_response`; with `BreachScreening.Password.Hibp.Cache` enabled, the cache handler rejects it with `HttpRequestException`, so the provider reports `NotVerified` with reason `Unavailable` and does not cache it. Lines longer than 128 characters are ignored, which bounds parsing of malformed or hostile payloads.

```csharp
services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});

var result = await screeningService.ScreenAsync(
    new PasswordScreeningContext(password));
```

## Provider composition

`IPasswordScreeningProvider` marks a screening implementation that can be combined with others. `CompositePasswordScreeningService` implements `IPasswordScreeningService` and injects `IEnumerable<IPasswordScreeningProvider>`, ordering providers by ascending `IPasswordScreeningProvider.Order` (default `PasswordScreeningProviderOrders.Default`/`0`) with registration order as the tie-breaker, then invoking them as a priority chain:

- The first provider returning `Breached` or `NotBreached` is terminal; its result (including `Occurrences`) is returned immediately and later providers are not called.
- Later providers are consulted when earlier providers return `NotVerified` or `NoDecision`.
- `NoDecision` is not a failure: it continues to the next provider without being recorded as the first `NotVerified`.
- If providers return only `NoDecision` and/or `NotVerified`, the first `NotVerified` result is returned (so the Identity `NotVerifiedBehavior` policy still applies), or `NotBreached` when no provider reported a failure.
- Caller cancellation and provider exceptions propagate; at least one provider must be registered or construction throws `ArgumentException`.

With two providers registered as HIBP (`P1`) then `P2` (fallback):

```text
Providers in registration order: HIBP (P1) → P2 (fallback)

HIBP Breached     → Breached       (P2 skipped)
HIBP NotBreached  → NotBreached    (P2 skipped)
HIBP NotVerified  → P2:
                      Breached    → Breached
                      NotBreached → NotBreached
                      NotVerified → NotVerified (HIBP's failure reason)
```

`P2` = second registered `IPasswordScreeningProvider`.

`AddHibpPasswordScreening` registers its implementation as `IPasswordScreeningProvider` and calls `AddPasswordScreening()`, which registers `CompositePasswordScreeningService` as `IPasswordScreeningService` via `TryAddTransient` (idempotent; it does not override an already-registered `IPasswordScreeningService`). Additional provider packages only need to register their implementation as `IPasswordScreeningProvider` and call `AddPasswordScreening()`:

```csharp
using BreachScreening.Password;

// Example custom provider registration (e.g. a local wordlist provider package).
services.AddSingleton<IPasswordScreeningProvider>(localProvider);
services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});
services.AddPasswordScreening(); // optional/idempotent; also called by AddHibpPasswordScreening
```

`Order` and registration order control priority and fallback for custom providers (default `Order = PasswordScreeningProviderOrders.Default`, registration order breaks ties): register HIBP first and a local provider after it to use local only when HIBP returns `NotVerified`; register a fast local provider first or give it a lower `Order` if it should short-circuit HIBP for known local breaches. The built-in blacklist provider uses `Order = PasswordScreeningProviderOrders.First`, so it always runs first regardless of when `AddBlacklistPasswordScreening` is called. Because the first `NotBreached` is terminal, a fallback provider after HIBP is not consulted when HIBP successfully reports `NotBreached`.

### Creating and registering a custom provider

Implement `IPasswordScreeningProvider` (which extends `IPasswordScreeningService`) and register it as `IPasswordScreeningProvider` — not directly as `IPasswordScreeningService`. Simplest example using precomputed SHA-256 hashes from a local file or database:

```csharp
using System.Security.Cryptography;
using System.Text;
using BreachScreening.Password;

public sealed class CustomPasswordScreeningProvider(IEnumerable<string> knownSha256Hashes)
    : IPasswordScreeningProvider
{
    private readonly HashSet<string> _hashes =
        new(knownSha256Hashes, StringComparer.OrdinalIgnoreCase);

    public Task<PasswordScreeningResult> ScreenAsync(
        PasswordScreeningContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        byte[] passwordBytes = Encoding.UTF8.GetBytes(context.Password);
        try
        {
            string hash = Convert.ToHexString(SHA256.HashData(passwordBytes));
            PasswordScreeningResult result = _hashes.Contains(hash)
                ? PasswordScreeningResult.Breached(1)
                : PasswordScreeningResult.NotBreached;

            return Task.FromResult(result);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }
}
```

Register the provider instance and ensure the composite service is available:

```csharp
services.AddSingleton<IPasswordScreeningProvider>(
    new CustomPasswordScreeningProvider(knownSha256Hashes));

// Register HIBP before the custom provider for fallback (custom runs only on HIBP NotVerified).
services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});

services.AddPasswordScreening(); // idempotent; also called by AddHibpPasswordScreening
```

For a reusable provider package, wrap that pattern in an extension method:

```csharp
public static IServiceCollection AddCustomPasswordScreening(
    this IServiceCollection services,
    IEnumerable<string> knownSha256Hashes)
{
    ArgumentNullException.ThrowIfNull(services);
    ArgumentNullException.ThrowIfNull(knownSha256Hashes);

    services.AddSingleton<IPasswordScreeningProvider>(
        new CustomPasswordScreeningProvider(knownSha256Hashes));
    services.AddPasswordScreening();
    return services;
}
```

Provider checklist:

- Honor `cancellationToken` and return a non-null `PasswordScreeningResult`.
- Return `Breached(occurrences)` or `NotBreached` when screening completes; return `NotVerified(failureReason)` for expected failures (missing file, DB unavailable, timeout, etc.) so fallback and Identity policy work. A pre-check/deny-list provider that has no match can return `NoDecision` to let later providers decide without recording a failure.
- Do not log or persist `context.Password`; hash locally before lookup.
- Register with the lifetime that matches its dependencies; a singleton provider must not capture scoped services.
- Providers run in ascending `Order` (`PasswordScreeningProviderOrders.Default` by default), with registration order breaking ties: use a lower `Order` or earlier registration to short-circuit on `Breached` or `NotBreached`, and a higher or later position (`PasswordScreeningProviderOrders.Last` is available) to act as fallback when an earlier provider returns `NotVerified`.

### Common-password blacklist pre-check

`BreachScreening.Password.Blacklist` embeds 1,000 XxHash128 (128-bit) hashes of the most common passwords as an embedded binary resource (no plaintext). Its provider uses `Order = PasswordScreeningProviderOrders.First`, so the composite runs it before HIBP and other providers regardless of registration order; common passwords short-circuit HIBP, the cache, and the rate limiter:

```csharp
using BreachScreening.Password.Blacklist;
using BreachScreening.Password.Hibp;

builder.Services.AddBlacklistPasswordScreening();
builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});
```

- Match → `PasswordScreeningResult.Breached(1)` (`Occurrences` is a local presence indicator, not a breach count).
- Miss → `PasswordScreeningResult.NoDecision`, so later providers run.
- Exact UTF-8, case-sensitive matching without trimming or Unicode normalization; temporary password bytes are zeroed after hashing.
- Uses unkeyed XxHash128; the embedded list is derived from SecLists `Pwdb_top-1000.txt` (see the package's `THIRD-PARTY-NOTICES.md`).
- Additional passwords can be configured via `AddBlacklistPasswordScreening(Action<BlacklistPasswordScreeningOptions>)`; entries are expected as plaintext text passwords from open-source/common-password wordlists—not pre-hashed values or HIBP-style `hash:count` lines—because the provider hashes them locally with XxHash128 (128-bit). Entries must be non-null and at most `PasswordScreeningContext.MaxPasswordLength` characters, at most `BlacklistPasswordScreeningOptions.MaxAdditionalPasswords` (`1,000,000`) entries are allowed, empty entries are ignored, and only hashes are retained by the provider (the configured options object holds the supplied plaintext strings). Options are validated by `BlacklistPasswordScreeningOptionsValidator` (`IValidateOptions<BlacklistPasswordScreeningOptions>`) on startup via `ValidateOnStart` and when the provider resolves its options.
- If used alone, a miss returns `NotBreached`, meaning "not found in the configured local blacklist," not "checked against all known breaches."

Memory sizing for the lookup set (`FrozenSet<UInt128>`, 16-byte hashes stored inline; approximate, excluding plaintext strings held by the caller/options):

| Additional passwords | Hash set memory |
|---:|---:|
| 10,000 | ~0.33 MiB |
| 100,000 | ~3.4 MiB |
| 1,000,000 | ~30–40 MiB |

Additional passwords are hashed once when the provider resolves its options, so large lists add one-time startup work. The configured options object retains the supplied plaintext strings separately; the provider retains only the hash set.

#### Blacklist as the first-level provider

`BlacklistPasswordScreeningProvider` sets `IPasswordScreeningProvider.Order` to `PasswordScreeningProviderOrders.First`. `CompositePasswordScreeningService` sorts providers by ascending `Order`, with registration order breaking ties, then stops at the first `Breached` or `NotBreached` result. The blacklist therefore runs first regardless of when `AddBlacklistPasswordScreening` is called; other providers keep their relative registration order:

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

For a blacklisted password, the blacklist returns `Breached(1)` and HIBP, the HIBP cache handler, and HIBP outbound rate limiting are not called. For a non-blacklisted password, the blacklist returns `NoDecision` and HIBP runs. Calling `AddHibpPasswordScreening` before `AddBlacklistPasswordScreening` produces the same provider order.

## ASP.NET Core Identity integration

Passwords are limited to `PasswordScreeningContext.MaxPasswordLength` characters (128). Longer values are rejected by `PasswordScreeningContext` with `ArgumentOutOfRangeException`; the Identity validator rejects them with error code `PasswordTooLong` without calling the screening service.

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

The HIBP provider emits metrics on the `HibpPasswordScreeningDiagnostics.MeterName` meter (`BreachScreening.Password.Hibp`). Metrics are collected only when you subscribe to the meter; there is no library-level enable switch:

- `hibp_password_screening.requests` — counter, tags `algorithm`, `outcome`
- `hibp_password_screening.duration` — histogram in seconds, tags `algorithm`, `outcome`
- `hibp_password_screening.not_verified` — counter, tags `algorithm`, `reason` (`timeout`, `unavailable`, `invalid_response`, `rate_limited`, `unknown`, or `other` for unrecognized custom reasons)

These are **HIBP provider-level** metrics. If a fallback provider later resolves a HIBP `NotVerified` result to `Breached` or `NotBreached`, the HIBP `not_verified` counter still increments while the end-to-end composite outcome differs.

When the optional cache package is registered, it also emits `hibp_range_cache.*` metrics on its own meter `HibpRangeCacheDiagnostics.MeterName` (`BreachScreening.Password.Hibp.Cache`); subscribe to that meter separately (see [Cache metrics](#cache-metrics)).

Subscribe with OpenTelemetry:

```csharp
using BreachScreening.Password.Hibp;

builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter(HibpPasswordScreeningDiagnostics.MeterName)
        .AddOtlpExporter());
```

### HTTP client metrics

`AddHibpPasswordScreening` uses a named `HttpClient` (`HibpPasswordScreeningServiceCollectionExtensions.HttpClientName`, `BreachScreening.Password.Hibp`) with a `SocketsHttpHandler`. Its requests emit the standard .NET `System.Net.Http` metrics (`http.client.request.duration`, `http.client.active_requests`, and connection metrics), separate from `HibpPasswordScreeningDiagnostics.MeterName`. All named `HttpClient` instances share the `System.Net.Http` meter. Subscribe to it explicitly and filter on the `http.client.name` tag that the library adds to `http.client.request.duration` measurements:

```csharp
builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter("System.Net.Http")
        .AddOtlpExporter());
```

The library adds the tag using `HttpMetricsEnrichmentContext` on each request attempt (including retries) with the value `HibpPasswordScreeningServiceCollectionExtensions.HttpClientName` (`BreachScreening.Password.Hibp`); the tag name is exposed as `HibpPasswordScreeningDiagnostics.HttpClientNameTag`. Filter on that tag in your collector or metrics backend to isolate HIBP requests from other `HttpClient` instances. Only `http.client.request.duration` supports enrichment; the other `System.Net.Http` instruments carry no client-name tag.

## Logging

The library logs through `ILogger<T>` when the host configures logging and falls back to `NullLogger<T>` when it does not. Control output with standard log category filters. Because it uses standard `ILogger<T>` categories, OpenTelemetry logging exporters collect the logs automatically when configured by the host.

`AddHibpPasswordScreening` removes the default `Microsoft.Extensions.Http` request loggers for the named HIBP `HttpClient` (`RemoveAllLoggers()`). Those loggers record the full request URI at `Information` level (including the hash prefix, for example `https://api.pwnedpasswords.com/range/5BAA6`), which would leak k-anonymity metadata into application and OpenTelemetry logs. The library's own logs never include the password, full hash, or hash prefix. If you add a custom `IHttpClientLogger` (or re-enable default logging) for the HIBP client, redact the request URI/prefix before writing it to logs.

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

The library does not reference Polly; `AddHibpPasswordScreening` returns `IHttpClientBuilder` so the host can add resilience. The named HIBP `HttpClient` is configured with `Timeout.InfiniteTimeSpan`, so `HibpPasswordScreeningOptions.Timeout` is the request timeout (including `Timeout.InfiniteTimeSpan`) rather than being silently capped by the `HttpClient` default 100-second timeout. For example, with `Microsoft.Extensions.Http.Resilience` (Polly v8):

```csharp
builder.Services
    .AddHibpPasswordScreening(options =>
    {
        options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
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

Host resilience rejections can be mapped generically through `HibpPasswordScreeningOptions.ExceptionFailureReasonMapper` without referencing a specific resilience library. The callback receives the exception and returns a `PasswordScreeningFailureReasons` value to report `NotVerified` with that reason, or `null` to let the exception propagate. `TimeoutException` is mapped to `timeout` automatically. Return only a small, bounded set of reasons (the built-in constants are safe); do not return exception messages or other dynamic text. `PasswordScreeningResult.FailureReason` preserves the returned string, while the `hibp_password_screening.not_verified` metric records recognized built-in reasons and normalizes any other value to `other` to keep tag cardinality bounded. For example, with `Microsoft.Extensions.Http.Resilience` (Polly):

```csharp
options.ExceptionFailureReasonMapper = static exception => exception switch
{
    Polly.Timeout.TimeoutRejectedException => PasswordScreeningFailureReasons.Timeout,
    Polly.RateLimiting.RateLimiterRejectedException => PasswordScreeningFailureReasons.RateLimited,
    Polly.ExecutionRejectedException => PasswordScreeningFailureReasons.Unavailable,
    _ => null
};
```

**Interaction with cache stale fallback:** the HIBP range cache serves a retained stale body when the underlying transport request fails with `HttpRequestException` or `IOException`, including transport failures while reading the response body after headers are received. Resilience-pipeline rejections such as Polly `TimeoutRejectedException`, `RateLimiterRejectedException`, and `ExecutionRejectedException` (including an open circuit breaker's `BrokenCircuitException`) are not treated as stale fallback; they reach `ExceptionFailureReasonMapper` and become `NotVerified` with the mapped reason. Fresh cache hits still bypass the resilience pipeline. Do not assume a retained cache entry will mask an open circuit breaker or a resilience timeout.

## Rate limiting and throttling

The HIBP provider includes an opt-out outbound token-bucket rate limiter for HIBP requests. It is enabled by default with configurable defaults:

```csharp
using System.Threading.RateLimiting;

builder.Services
    .AddHibpPasswordScreening(options =>
    {
        options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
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

Each outbound HIBP attempt consumes one token, including retries triggered by host resilience handlers (the library orders the rate-limiting handler inside those handlers regardless of registration order). Up to `QueueLimit` requests wait for a token; additional requests are rejected with `429 Too Many Requests`, which the screening service reports as `NotVerified` with failure reason `PasswordScreeningFailureReasons.RateLimited` (`rate_limited`). The limiter is process-wide per application instance. Set `options.RateLimiting.Enabled = false` to disable it.

With the defaults, the bucket refills `5` tokens per second, giving a sustained throughput of `5` outbound requests/second (`~300/minute`) plus an initial burst of up to `10` tokens (`~310` requests in a saturated first minute). The `20` queue slots only buffer waiting requests; they do not increase throughput. This is per application instance: fresh cache hits consume no tokens, while retries and cache misses/refetches consume additional tokens.

Hosts should also rate-limit password attempts at the application boundary (for example, login, registration, and password-change endpoints per IP or user), especially when no user identity exists yet. Optional response caching stores successful HTTP range responses up to the 1 MiB cap: fresh entries are served directly from memory for `Duration` (72 hours by default) without an outbound request, regardless of conditional metadata (gzip-compressed cached payloads are stream-decompressed when served). Once stale, entries with `ETag`/`Last-Modified` are revalidated with conditional requests (`If-None-Match` / `If-Modified-Since` and `304 Not Modified`), while entries without that metadata are refetched unconditionally. The cache handler runs before the outbound rate limiter and host resilience handlers, so fresh cache hits do not consume a rate-limit lease or trigger retries. Each application instance keeps its own in-memory cache and outbound rate limiter by default. A shared FusionCache distributed cache (L2) shares cached entries across instances, but it does not provide distributed locking; concurrent cold misses on different nodes can still make duplicate HIBP requests. When running multiple instances, configure a shared L2 cache and also apply host-level/distributed rate limiting so outbound HIBP traffic does not multiply.

Retries and timeouts remain host-configured through the returned `IHttpClientBuilder`. With `Microsoft.Extensions.Http.Resilience`:

```csharp
builder.Services
    .AddHibpPasswordScreening(options =>
    {
        options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
        options.Timeout = TimeSpan.FromSeconds(10);
    })
    .AddStandardResilienceHandler(options =>
    {
        options.TotalRequestTimeout.Timeout = TimeSpan.FromSeconds(6);
        options.AttemptTimeout.Timeout = TimeSpan.FromSeconds(2);
        options.Retry.MaxRetryAttempts = 2;
    });
```

When rate limiting, retries, or timeouts eventually fail, screening returns `NotVerified` and the Identity policy decides whether to allow, reject, or require a password change. Configure `ExceptionFailureReasonMapper` to map host resilience exceptions to failure reasons such as `timeout`, `rate_limited`, or `unavailable`; see [HTTP resilience](#http-resilience) for an example.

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
    "Duration": "3.00:00:00",
    "FailSafeMaxDuration": "7.00:00:00",
    "CompressionEnabled": true,
    "CompressionLevel": "Optimal"
  }
}
```

`HibpRangeCacheOptions` defaults to `SectionName = "Hibp:RangeCache"`, `CacheName = "BreachScreening.Password.Hibp.RangeCache"`, `KeyPrefix = "BreachScreening.Password.Hibp:range:"`, `MaxEntries = 1024`, `Duration = 72h`, `FailSafeMaxDuration = 7d`, `CompressionEnabled = true`, and `CompressionLevel = CompressionLevel.Optimal`. `AddHibpRangeCache` returns `IFusionCacheBuilder`, so additional FusionCache configuration can be chained with any `IFusionCacheBuilder` extension. `SectionName` and `CacheName` are constants; the configurable options, defaults, and validation limits are:

### Extending FusionCache configuration

Use the returned `IFusionCacheBuilder` with `WithOptions` to bind FusionCache-level options from configuration:

```csharp
builder.Services
    .AddHibpRangeCache(options =>
    {
        builder.Configuration
            .GetSection(HibpRangeCacheOptions.SectionName)
            .Bind(options);
    })
    .WithOptions((_, fusionOptions) =>
    {
        builder.Configuration
            .GetSection("FusionCache")
            .Bind(fusionOptions);
    });
```

The simplest config change is to add a `FusionCache` section and bind it as above:

```json
"FusionCache": {
  "CacheKeyPrefix": "BreachScreening.Password.Hibp.RangeCache:"
}
```

Keep `DefaultEntryOptions` values such as `Duration`, `FailSafeMaxDuration`, `MaxEntries`, `Size`, and `AllowStaleOnReadOnly` in `Hibp:RangeCache` (`HibpRangeCacheOptions`); `AddHibpRangeCache` configures those for the HIBP cache handler. For the simplest HIBP cache change without any code edits, update `Hibp:RangeCache` values in `appsettings.json` (for example `MaxEntries` or `Duration`).

| Option | Default | Min | Max |
|---|---|---|---|
| `KeyPrefix` | `"BreachScreening.Password.Hibp:range:"` | Non-empty, non-whitespace string | No fixed limit |
| `MaxEntries` | `1024` | `1` | `1,000,000` |
| `Duration` | `72` hours | `> 0` (positive) | `365` days |
| `FailSafeMaxDuration` | `7` days | `>= Duration` | `365` days |
| `CompressionEnabled` | `true` | Boolean | — |
| `CompressionLevel` | `Optimal` | Defined `CompressionLevel` value | — |

Invalid option values fail startup with `OptionsValidationException`.

`FailSafeMaxDuration` is the total cache lifetime from the last write or successful `304` revalidation, not an additional stale TTL on top of `Duration`. With the defaults (`Duration = 72h`, `FailSafeMaxDuration = 7d`), stale fallback is available for roughly 4 days after an entry becomes stale; setting both values equal leaves no stale-fallback window.

### Cache schema

```text
CachingHibpPrefixRangeHandler - cache schema

Key:
  KeyPrefix + RequestUri.AbsoluteUri + "|" + Add-Padding value
  (default prefix: "BreachScreening.Password.Hibp:range:"; absent header => "false")

Value:
  HibpRangeCacheEntry { Body, ETag, LastModified }
  Body: raw bytes, or gzip bytes when smaller and compression is enabled

Storage:
  Dedicated named FusionCache + dedicated MemoryCache
  MaxEntries default: 1024
  Duration default: 72 hours
  FailSafeMaxDuration default: 7 days (total lifetime)
```

Request flow:

```text
GET request with URI
  |
  +-- not GET / no URI ----------------------> bypass cache
  |
  +-- read cache entry
        |
        +-- fresh entry --------------------> return cached 200 (no HTTP call)
        |
        +-- no entry / stale entry
              |
              +-- has ETag or Last-Modified?
              |     yes -> conditional GET (If-None-Match / If-Modified-Since)
              |     no  -> unconditional GET
              |
              +-- transport failure (HttpRequestException / IOException)
              |     with cached entry -> return stale cached 200, timers unchanged
              |
              +-- 304 Not Modified -> reuse cached body, restart timers only if the
              |     cached value is unchanged (passed through if no cached conditional metadata)
              |
              +-- non-200 -> bypass, return response
              |
              +-- 200 OK and body <= 1 MiB and at least one plausible range line
              |     for the request's suffix length
              |     -> compress if smaller
              |     -> store new entry with ETag/Last-Modified
              |     -> return 200
              |
              +-- 200 OK with empty/malformed body -> bypass, return 200 (not cached)
```

Entry lifetime:

```text
write / successful 304 revalidation
  |
  |-- 0 .. Duration ------------------> fresh: served directly from memory
  |
  |-- Duration .. FailSafeMaxDuration -> stale: refetch or conditional revalidate;
  |                                      cached body served only on transport failure
  |
  +-- after FailSafeMaxDuration -------> evicted / unavailable
```

`CompressionEnabled` and `CompressionLevel` apply only to new cache writes. Reads always detect gzip magic and decompress, so existing compressed entries remain readable after compression is disabled or the level is changed; raw, gzip-compressed, and mixed-level entries can coexist. `CompressionLevel.NoCompression` disables compression for new writes, and a response that does not shrink is stored raw. Changing or disabling compression does not rewrite existing entries: they keep their current encoding until replaced by a fresh `200`, evicted, or expired (`304 Not Modified` re-saves the existing entry unchanged). Changing levels only affects size and CPU of new writes; `Fastest` stores larger bodies, and `SmallestSize` is not guaranteed smaller than `Optimal` for every payload.

The library uses a dedicated `MemoryCache` instance and a dedicated named FusionCache (`HibpRangeCacheOptions.CacheName`); it does not modify the host's `IMemoryCache`/`MemoryCacheOptions` or default `IFusionCache`. With `Size = 1` per cached range entry, `MaxEntries` is the target retained entry capacity. The dedicated `MemoryCache` uses `SizeLimit = ceil(MaxEntries / 0.95)` (~5% headroom) so its default 5% compaction low watermark stays at or above `MaxEntries` (default `1024` → size limit `1078`, low watermark `1025`). When the cache is at `SizeLimit`, `MemoryCache` rejects the overflowing write and triggers background compaction; later writes fit again. A later request for an evicted range misses the cache, performs an unconditional HIBP GET, and repopulates the entry. If traffic spans more than the configured entry limit, cache churn reduces hit effectiveness and increases full range downloads.

### Distributed cache (L2)

FusionCache supports a distributed second-level cache (L2). The cache package does not reference a specific distributed cache provider or serializer and `HibpRangeCacheOptions` has no distributed cache settings. Instead, register an `IDistributedCache` in the host (for example Redis via `Microsoft.Extensions.Caching.StackExchangeRedis`), add a FusionCache serializer (for example `ZiggyCreatures.FusionCache.Serialization.SystemTextJson`, matching the FusionCache version), and chain `.WithDistributedCache(...)` on the `IFusionCacheBuilder` returned by `AddHibpRangeCache`:

```csharp
using Microsoft.Extensions.Caching.Distributed;
using ZiggyCreatures.Caching.Fusion.Serialization.SystemTextJson;

builder.Services.AddStackExchangeRedisCache(options =>
{
    options.Configuration = builder.Configuration.GetConnectionString("Redis");
    options.InstanceName = builder.Configuration["Redis:InstanceName"];
});

builder.Services
    .AddHibpRangeCache(options =>
    {
        builder.Configuration
            .GetSection(HibpRangeCacheOptions.SectionName)
            .Bind(options);
    })
    .WithDistributedCache(
        provider => provider.GetRequiredService<IDistributedCache>(),
        new FusionCacheSystemTextJsonSerializer());
```

Example configuration:

```json
{
  "ConnectionStrings": {
    "Redis": "localhost:6379,abortConnect=false"
  },
  "Redis": {
    "InstanceName": "BreachScreening:"
  },
  "Hibp": {
    "RangeCache": {
      "KeyPrefix": "BreachScreening.Password.Hibp:range:",
      "MaxEntries": 1024,
      "Duration": "3.00:00:00",
      "FailSafeMaxDuration": "7.00:00:00",
      "CompressionEnabled": true,
      "CompressionLevel": "Optimal"
    }
  }
}
```

Compression happens in the cache handler before serialization to L2 and is controlled by `Hibp:RangeCache:CompressionEnabled` and `Hibp:RangeCache:CompressionLevel` (defaults `true` and `Optimal`). When enabled, compressible `HibpRangeCacheEntry.Body` bytes are gzip-compressed when that makes them smaller (standard gzip bytes; tiny, incompressible, and legacy entries remain raw). Decoding always detects gzip magic regardless of current options, so disabling compression or changing levels remains read-compatible with existing compressed and raw entries. Those stored bytes are then serialized to L2. This means:

- Recorded padded SHA-1 range bodies shrink from `~82 KB` to `~43.6 KB` before serialization, so Redis stores substantially less data than the raw response.
- `System.Text.Json` serializes `byte[]` as base64, expanding the gzip payload by roughly one third (`~43.6 KB` → `~58 KB` before JSON/property overhead). For Redis memory/bandwidth-sensitive deployments, a binary serializer such as `ZiggyCreatures.FusionCache.Serialization.ProtoBufNet` (matching the FusionCache version) can store the gzip `byte[]` as length-delimited raw bytes instead; configure its `RuntimeTypeModel` for `HibpRangeCacheEntry`.
- New nodes can read older raw (uncompressed) L2 entries, but older package versions cannot read gzip-compressed bodies. During a rolling deployment that shares L2, use a versioned `KeyPrefix` (or Redis `InstanceName`) for the new nodes and let the old prefix's entries expire.

Keep production connection strings and credentials out of committed `appsettings.json` files. No library changes are needed to use a distributed cache; the existing cache handler stores and reads the same `HibpRangeCacheEntry` values (`Body`, `ETag`, `Last-Modified`) through FusionCache's L2 layer. Note that:

- **L2 is a trust boundary:** anyone with write access to the distributed cache can forge a syntactically valid `HibpRangeCacheEntry` (for example a range body that reports `NotBreached`), so treat L2 as trusted infrastructure: require authentication, TLS, network isolation/ACLs, and restrict write access. The handler defensively validates entries read from L1/L2 (non-null, non-empty body no larger than 1 MiB, valid gzip with bounded length/CRC/trailer, at least one plausible range line for the request's suffix length, and parseable `ETag` metadata); invalid entries are ignored as cache misses and are never used for stale fallback. Validation prevents corrupt/malformed entries from causing exceptions or persistent `invalid_response`, but it cannot detect a well-formed forged range body.
- `MaxEntries` limits only the local in-memory cache; Redis memory is governed by the host's Redis `maxmemory`/eviction policy and FusionCache entry lifetimes. Size Redis for the cached payloads (gzip-compressed HIBP fixtures are roughly `36–44 KB` per entry, while tiny, incompressible, or legacy raw entries remain `69–105 KB`; serializers such as System.Text.Json add base64/JSON overhead on top).
- FusionCache stores L2 entries under the handler's cache key, which already includes `Hibp:RangeCache:KeyPrefix` and the `Add-Padding` value. Use a unique Redis `InstanceName` and/or `KeyPrefix` when sharing a Redis instance with other caches or applications.
- Without a backplane, updates and refreshes are not proactively propagated to other nodes' in-memory caches; add a FusionCache backplane (for example `ZiggyCreatures.FusionCache.Backplane.StackExchangeRedis`) if cross-node invalidation is required. A backplane does not provide distributed locking; concurrent misses on different nodes can still make separate HIBP requests.
- All nodes sharing the distributed cache must be able to deserialize the same serialized `HibpRangeCacheEntry` shape. New code can read legacy raw entries, but older code cannot read gzip-compressed payloads; during a rolling deployment sharing L2, roll the `KeyPrefix` or Redis `InstanceName` to a new versioned value (or publish nodes atomically) and let old keys expire.
- Startup validation covers `HibpRangeCacheOptions` only, not the distributed cache connection. Validate Redis connectivity with a health check or startup probe if needed.
- If OpenTelemetry is subscribed, also add `FusionCacheDiagnostics.MeterNameDistributedLevel` (and `MeterNameBackplane` when using a backplane) to the `AddMeter` list to collect L2 and backplane metrics.

### Is caching worth it?

The range cache only helps when the same 5-character SHA-1 prefix is screened again within `Duration`; there are 1,048,576 possible prefixes, so hit rates depend heavily on password distribution and traffic volume. The default `Duration` is 72 hours (with `FailSafeMaxDuration` of 7 days); shorter values improve breach-data freshness, while longer values mainly help low-volume/skewed workloads and proportionally widen the distributed working set. The simulated outcomes below use a 48-hour window; longer freshness windows increase reuse opportunities and widen the distributed working set:

- **Random/strong passwords (uniform prefixes):** L1 hit rates stay around `0.1%` at up to `100,000` validations/day, saving roughly `16 MB` per 48 hours at `100,000/day` (against `~16.4 GB` of raw HIBP traffic, assuming `~80 KB` per response). The default 1,024-entry in-memory cache (~45 MB with gzip compression) mostly holds one-time prefixes.
- **Skewed/human-chosen passwords:** simulated L1 hit rates are roughly `37–43%` (up to ~39% at `1,000/day` and ~43% at `100,000/day`), with L2 adding more hits at higher volume. Savings range from tens of MB per 48 hours at low volume to several GB at high volume (e.g. `~7 GB` saved at `100,000/day`).
- **Repeated common/top passwords:** this is the best case. SHA-1 prefixes of distinct passwords are uniformly distributed (for example, 1,000 unique top passwords produce roughly 1,000 distinct prefixes), so the benefit comes from repeated attempts using the same popular passwords/prefixes keeping those ranges hot in L1 and serving hits without HIBP calls (simulated bot-style traffic: `~85–90%` L1 hits). The cache stores only prefix-keyed HIBP range responses, never plaintext passwords, and the same response serves every password sharing that prefix (results are unchanged). In contrast, floods of unique passwords create cold entries, churn L1, and write-amplify L2.
- **Distributed L2 trade-off:** every unique miss writes the cached response payload to the distributed cache. For random traffic at `100,000` validations/day, that is roughly `8 GB` of gzip-compressed body bytes written to Redis per 48 hours (before serializer overhead; raw entries would be roughly `15 GB`) to save only `~1.5 GB` of HIBP traffic; L2 is worthwhile mainly with many instances sharing traffic or a high collective hit rate. `MaxEntries` bounds only L1.
- **Operational note:** HIBP Pwned Passwords is free and requires no API key, so caching primarily saves latency/bandwidth and smooths bursts. Stale fallback only covers prefixes already cached (a fresh "not breached" range may be up to `Duration` old), and responses with `ETag`/`Last-Modified` send a conditional HTTP request once stale (`304` saves body bytes, not the request).

For typical signup/change-password traffic (thousands per day with strong passwords), caching is optional. The host should subscribe to both the library's `hibp_range_cache.*` metrics and FusionCache's metrics, and use them to measure hit/miss outcomes, bytes saved, evictions, and storage behavior before relying on caching or adding a distributed cache.

### Cache memory estimate

`MaxEntries` limits entry count, not bytes. The internal `MemoryCache` size limit adds ~5% headroom as described above. Each entry stores compressed or raw response payload bytes (`byte[]`): with default compression settings (`CompressionEnabled = true`, `CompressionLevel = Optimal`), compressible HIBP responses are stored as standard gzip bytes when smaller (using `GZipStream`), while tiny, incompressible, legacy, and compression-disabled writes remain raw response bytes. The fixture sizes below assume `Optimal`; other levels affect new writes only and read compatibility is unchanged. Recorded fixtures compress from `~82 KB` to `~43.6 KB` (`53.3%` of raw), `~78 KB` to `~41.4 KB` (`53.3%`), and `~69 KB` to `~36.3 KB` (`52.9%`) for padded SHA-1, unpadded SHA-1, and padded NTLM respectively. Each entry also stores `ETag`, `Last-Modified`, cache key, and FusionCache/MemoryCache metadata (roughly `0.5–1 KB` overhead per entry). Approximate body memory is therefore:

```text
approx memory ≈ ceil(MaxEntries / 0.95) × (gzip-compressed range bytes + ~0.5–1 KB metadata)
```

| `MaxEntries` | Setting | Gzip-compressed response (~43 KB/entry) |
|---|---|---|
| `1` | Min | ~88 KB |
| `1024` | Default | ~45 MB |
| `1,000,000` | Max | ~45 GB |

Add roughly `0.5–1 MB` of metadata at the default `1024` entries (about `0.5–1 GB` at the `1,000,000` maximum). With `Add-Padding` enabled (the default), bodies are larger and more uniform; `1,000,000` entries is a validation ceiling, not a recommended production value. For memory-constrained hosts, keep `MaxEntries` low or use a byte-based cache sizing strategy instead of entry count.

The cache package adds a caching `DelegatingHandler` to the named HIBP `HttpClient` (`HibpPasswordScreeningServiceCollectionExtensions.HttpClientName`). The handler caches `200 OK` range responses keyed by request URI and the `Add-Padding` header, and only when the body is non-empty and contains at least one plausible HIBP range line matching the expected suffix length for the request (`mode=ntlm` uses a 32-character hash, otherwise 40; the suffix length is the hash length minus the prefix length from the request path). A plausible line has a hex suffix of the expected length, `:`, and an unsigned decimal occurrence count, with a maximum line length of 128 characters. Other successful statuses (`204`, `206`, etc.), empty bodies, and malformed or HTML error-page bodies are passed through without caching, so they cannot be stored as synthetic `200 OK` responses and re-served as `invalid_response` for every password sharing the prefix. Entries read back from L1/L2 are validated before use (non-null, non-empty, bounded length, valid gzip, plausible range line for the request); malformed or corrupt entries are discarded as cache misses and refetched rather than served or used for stale fallback. Compressible HIBP range responses are stored as standard gzip bytes when compression is enabled (the default) and smaller; tiny, incompressible, legacy, and compression-disabled writes remain raw bytes. Reads always detect gzip magic, so raw, gzip, and mixed-level entries coexist. On a cache hit the handler decompresses the payload and returns the raw response text to the provider. `ETag` / `Last-Modified` are optional HTTP response headers and HIBP range responses commonly omit them, so the handler supports both modes. Cached entries are served directly from memory while fresh (`Duration`), whether or not they include conditional metadata (`ETag` / `Last-Modified`). Once an entry becomes stale, entries with `ETag` / `Last-Modified` values are conditionally revalidated (`If-None-Match` / `If-Modified-Since`); a `304 Not Modified` response becomes a synthetic `200 OK` using the cached body and re-saves the entry to restart the freshness and fail-safe windows only if the cached value is unchanged. If a concurrent request already refreshed or evicted the entry, the newer state is preserved and the `304`-validated body is served for the current request without overwriting it. Stale entries without conditional metadata are refetched with an unconditional GET. The cache handler is ordered before the rate limiter and host resilience handlers so fresh cache hits skip them; registration order relative to `AddHibpPasswordScreening` does not matter.

Entries are retained for at most `FailSafeMaxDuration` from their last write or successful `304` revalidation, so they can still be served stale after becoming stale at `Duration`. With the defaults (`Duration = 72h`, `FailSafeMaxDuration = 7d`), stale fallback is therefore available for roughly 4 days after freshness expires; setting both values equal leaves no stale-fallback window. A retained stale body is served when HIBP is unreachable (`HttpRequestException` or `IOException`, including transport failures while reading the response body after headers are received). In that case the cached entry is left untouched and the next request still attempts to fetch or revalidate it. With no cached entry the exception propagates, and the provider reports `NotVerified` with reason `Unavailable`. Timeouts, caller cancellation, non-success HTTP responses, oversized bodies, invalid/corrupt response data, and host resilience rejections (`TimeoutRejectedException`, `RateLimiterRejectedException`, `ExecutionRejectedException` such as an open circuit breaker) are not treated as stale-fallback cases; host resilience rejections flow through `ExceptionFailureReasonMapper` instead.

Response bodies are buffered with a 1 MiB cap, enforced while reading (so oversized `Content-Length` headers are rejected immediately and compressed responses are capped after decompression). A response exceeding the cap is not cached, and the provider reports it as `NotVerified` with reason `Unavailable`. A `200 OK` response whose body has no valid range line for the request's expected suffix length is also not cached; it is returned to the provider, which reports `invalid_response` for that request only.

### Why cache prefix-range responses

The cache is intentionally a **prefix-range response cache**:

- The cache key is the range request URI containing the hash prefix (five characters by default) plus the `Add-Padding` header value.
- The cached value is the public HIBP range response body, stored as standard gzip bytes when compression is enabled and smaller or as raw bytes for tiny, incompressible, legacy, and compression-disabled entries; it preserves occurrence counts and HTTP validators.
- One cached range serves every password whose hash shares that prefix, and preserves the full HIBP response data, including occurrence counts, padding, and HTTP validators when present.
- The handler runs at the HTTP layer, where only the prefix range request and response are visible; it never sees the plaintext password or full password hash.

This design preserves the k-anonymity privacy model. A compromised in-memory cache reveals only queried 5-character prefixes and public HIBP range data—not passwords or full password hashes. Prefixes are still request metadata and should not be logged or linked to users, but they expose only about 20 bits of the hash rather than a reusable password verifier.

Memory can be reduced without changing the privacy model: compressible response bodies are already stored as gzip bytes by default (`~47%` smaller on recorded fixtures), and further reductions can come from tuning `MaxEntries`, `Duration`, or compression options.

### Cache metrics

When `AddHibpRangeCache` is registered, the handler emits two counters on `HibpRangeCacheDiagnostics.MeterName` (`BreachScreening.Password.Hibp.Cache`). The cache package has its own meter, separate from `BreachScreening.Password.Hibp`, so the host should add it to its OpenTelemetry subscription and use it together with the FusionCache metrics described below; if the host does not subscribe, no listener is attached and the instruments are disabled with negligible overhead. The library only exposes instruments and does not collect, store, or export metrics itself:

```csharp
using BreachScreening.Password.Hibp.Cache;

builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter(HibpRangeCacheDiagnostics.MeterName)
        .AddOtlpExporter());
```

- `hibp_range_cache.requests` — counter, unit `{request}`, tag `outcome`:
  - `hit` — fresh cached entry (with or without conditional metadata) served directly from memory without an HTTP request
  - `revalidated` — stale cached entry with conditional metadata sent as a conditional request, HIBP returned `304 Not Modified`, body served from the cache
  - `refreshed` — cached entry present, HIBP returned a new `200` body (entry replaced; conditional metadata may or may not be present)
  - `miss` — no cached entry, cacheable `200 OK` body cached (with or without conditional metadata)
  - `stale` — request failed with a network error (`HttpRequestException` or `IOException`, including response-body read failures), cached body served instead (entry left untouched)
  - `bypass` — non-GET or null-URI request, non-`200` response, `200 OK` with an empty/malformed or non-cacheable body, or `304` without a cached entry or conditional metadata
- `hibp_range_cache.bytes_saved` — counter, unit `By`, response body bytes served from the cache on `hit`, `revalidated`, or `stale` instead of downloaded

Each completed request records exactly one `requests` outcome (`bytes_saved` only on `hit`, `revalidated`, and `stale`). `bytes_saved` uses the decompressed original response body length rather than the smaller gzip-cached size. Fresh entries are served without an outbound HTTP request regardless of conditional metadata; entries with conditional metadata send a conditional request once stale, where `revalidated` saves response body bandwidth rather than an outbound request. Use the `hit`/`revalidated` ratios to tune `Duration`, and compare `miss` with FusionCache's own `fusioncache.memory.evict` (meter `ZiggyCreatures.Caching.Fusion.Memory`, tag `fusioncache.cache.name`) to tune `MaxEntries`. FusionCache also emits its own metrics for cache storage efficiency. Subscribe to its meters explicitly in your OpenTelemetry `AddMeter` call, because `AddHibpRangeCache` does not add them for you:

- `FusionCacheDiagnostics.MeterName` (`ZiggyCreatures.Caching.Fusion`) — high-level operations: `fusioncache.cache.get_or_default`, `fusioncache.cache.hit`, `fusioncache.cache.miss`, `fusioncache.cache.set`
- `FusionCacheDiagnostics.MeterNameMemoryLevel` (`ZiggyCreatures.Caching.Fusion.Memory`) — memory level: `fusioncache.memory.hit`, `fusioncache.memory.miss`, `fusioncache.memory.evict`
- Add `FusionCacheDiagnostics.MeterNameDistributedLevel` / `FusionCacheDiagnostics.MeterNameBackplane` if you configure a distributed cache (L2) or backplane (see [Distributed cache (L2)](#distributed-cache-l2))

Filter by the `fusioncache.cache.name` tag (`BreachScreening.Password.Hibp.RangeCache` for the HIBP range cache) to exclude other FusionCache instances in the host. FusionCache's metrics are emitted only when its meters are subscribed; there is no separate FusionCache enable option. The host should subscribe to these FusionCache meters alongside `HibpRangeCacheDiagnostics.MeterName` and use both metric sources when evaluating cache behavior and tuning options. The `ZiggyCreatures.FusionCache.OpenTelemetry` package offers `.AddFusionCacheInstrumentation()` as an alternative to manual `AddMeter` calls.

## Building and testing locally

The MVC sample references the published `BreachScreening.*` NuGet packages (`BreachScreeningPackageVersion` in the sample `.csproj`) rather than local project references. After a new package version is published and available on NuGet.org, sync the sample to the current `HEAD` tag:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\update-sample-package-version.ps1 -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\update-sample-package-version.ps1
```

The script strips the leading `v` from the tag (for example `v1.0.0` → `1.0.0`, or `v1.0.1` → `1.0.1`), validates SemVer, and updates the sample project. Pass `-Tag v1.0.0` to select a specific tag or `-WhatIf` to preview. Run it only after the package version is published; otherwise sample restore will fail.

Requires the .NET 10 SDK. From the repository root:

```powershell
dotnet restore BreachScreening.slnx
dotnet build BreachScreening.slnx --configuration Release --no-restore
dotnet test BreachScreening.slnx --configuration Release --no-build
```

To run the full local verification pipeline (restore, Release build, tests, trim/AOT analysis, NuGet vulnerability scan, pack, and package consumption smoke test):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\run-local-checks.ps1
```

or with PowerShell 7: `pwsh ./eng/run-local-checks.ps1`.

Packed packages are written to `artifacts/packages`. The smoke check restores them from that local feed using `eng/package-smoke/BreachScreening.PackageSmoke.slnx` with an isolated `NUGET_PACKAGES` cache, then runs a minimal DI setup exercising `AddHibpPasswordScreening`, `AddHibpRangeCache`, and `AddPasswordScreeningValidator`, including `304` revalidation and stale cache fallback against a temporary local HTTP server. This script is for local/manual verification; GitHub Actions runs the equivalent steps defined in `.github/workflows/build.yml`.

Live HIBP contract tests are skipped by default. To run them against the real API (or via the manual/scheduled `Live Tests` workflow):

```powershell
$env:BREACH_SCREENING_RUN_LIVE_TESTS = '1'
dotnet test tests/BreachScreening.Password.Hibp.Tests/BreachScreening.Password.Hibp.Tests.csproj --filter "Category=Live"
```

### Test-quality and API gates

- **Public API compatibility**: all library projects use `Microsoft.CodeAnalysis.PublicApiAnalyzers` with `PublicAPI.Shipped.txt` and `PublicAPI.Unshipped.txt`. Declare new/changed public symbols in `PublicAPI.Unshipped.txt`; undeclared or removed symbols (`RS0016`/`RS0017`/`RS0018`) fail the build.
- **Trim/AOT analysis**: libraries set `IsTrimmable` and `IsAotCompatible`; `eng/trim-analysis` is a tiny consumer published with `PublishTrimmed` and trim/AOT analyzers as part of CI. Run locally with:
  ```powershell
  dotnet publish eng\trim-analysis\BreachScreening.TrimAnalysis.csproj --configuration Release --runtime win-x64 --self-contained true
  ```
- **Mutation testing**: Stryker.NET runs from the manual/weekly `Mutation Tests` workflow (`.github/workflows/mutation.yml`), not on PRs:
  ```powershell
  dotnet tool install dotnet-stryker --version 5.2.0 --tool-path .dotnet-tools
  .\.dotnet-tools\dotnet-stryker --config-file stryker-config.json
  ```
  `stryker-config.json` restricts mutation testing to `src/BreachScreening.Password*` library code; samples, tests, eng scripts, generated files, and build outputs are excluded so the score reflects library behavior rather than demo/sample code.
