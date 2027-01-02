# BreachScreening

BreachScreening checks passwords against known data breaches for .NET. It provides a provider-agnostic core contract, the HIBP Pwned Passwords provider using k-anonymity, an ASP.NET Core Identity `IPasswordValidator<TUser>` integration, a local common-password blacklist, and optional FusionCache response caching.

The HIBP provider uses the [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords). Breach data is provided by [Have I Been Pwned](https://haveibeenpwned.com/); this project is not affiliated with or endorsed by Have I Been Pwned.

## Contents

- [How k-anonymity works](#how-k-anonymity-works)
- [Package architecture](#package-architecture)
- [Provider composition](#provider-composition)
  - [Creating and registering a custom provider](#creating-and-registering-a-custom-provider)
  - [Common-password blacklist pre-check](#common-password-blacklist-pre-check)
- [ASP.NET Core Identity integration](#aspnet-core-identity-integration)
- [Metrics](#metrics)
  - [Composition metrics](#composition-metrics)
  - [Provider metrics](#provider-metrics)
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

By default, BreachScreening hashes the password locally with SHA-1, sends only the five-character prefix to the HIBP range API, and matches returned suffixes locally. `HashAlgorithm` (`Sha1` or `Ntlm`) and `PrefixLength` (1–5, default 5) are configurable. Larger prefixes are rejected because they erode k-anonymity. The password and full hash never leave the application.

Password-derived byte buffers are stack-allocated where possible (including SHA-1 and NTLM hashing) and zeroed in `finally` blocks, and the NTLM hasher resets BouncyCastle `MD4Digest` state in `finally` so its internal buffer is cleared. Managed `string` copies (the caller's plaintext and hex hash strings) cannot be reliably zeroed.

## Package architecture

```mermaid
flowchart RL
    Core("<b>BreachScreening.Password</b><br/><small>contracts · context · results · composition</small>")
    Blacklist("<b>BreachScreening.Password.Blacklist</b><br/><small>embedded common-password pre-check</small>")
    Hibp("<b>BreachScreening.Password.Hibp</b><br/><small>HIBP Pwned Passwords provider</small>")
    Cache("<b>BreachScreening.Password.Hibp.Cache</b><br/><small>optional FusionCache range cache</small>")
    Identity("<b>BreachScreening.Password.AspNetCore.Identity</b><br/><small>ASP.NET Core Identity validator</small>")

    Blacklist --> Core
    Hibp --> Core
    Identity --> Core
    Cache -.-> Hibp

    classDef core fill:#dbeafe,stroke:#2563eb,stroke-width:2px,color:#0f172a;
    classDef package fill:#f8fafc,stroke:#94a3b8,stroke-width:1.5px,color:#0f172a;
    classDef optional fill:#fff7ed,stroke:#f59e0b,stroke-width:1.5px,stroke-dasharray:5 4,color:#0f172a;
    class Core core;
    class Blacklist,Hibp,Identity package;
    class Cache optional;
```

HIBP responses are automatically decompressed (gzip/deflate). The named HIBP `HttpClient` disables automatic redirects and cookies (`AllowAutoRedirect = false`, `UseCookies = false`); redirects are not followed and are reported as `NotVerified` with reason `unavailable`. If replacing the primary HTTP handler, keep decompression enabled, disable redirects, and avoid cookie storage.

`BaseAddress` must use HTTPS and must not contain user information (`user:pass@`). Plain HTTP exposes results to tampering; for local tests or a trusted TLS-terminating proxy, opt in explicitly:

```csharp
options.BaseAddress = new Uri("http://localhost:8080/");
options.AllowInsecureHttp = true;
```

Range responses are read with a 1 MiB cap and lines over 128 characters are ignored. Without the cache package, an oversized response is `NotVerified` / `invalid_response`; with the cache handler, it throws `HttpRequestException` so the provider reports `NotVerified` / `Unavailable` and does not cache it.

```csharp
services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});

var result = await screeningService.ScreenAsync(new PasswordScreeningContext(password));
```

HIBP provider construction is deferred until the provider is actually invoked, so blacklist-short-circuited requests do not construct it. Because HIBP options are created per provider resolution through `IOptionsFactory`, keep the `AddHibpPasswordScreening` configure callback cheap and avoid binding configuration inside it. Bind configuration sections once at startup (as the MVC sample does for `Hibp:RateLimiting`) and copy the bound values into the options callback.

## Provider composition

`CompositePasswordScreeningService` implements `IPasswordScreeningService` and invokes `IEnumerable<IPasswordScreeningProvider>` ordered by ascending `Order` (default `PasswordScreeningProviderOrders.Default`/`0`), with registration order breaking ties:

- The first `Breached` or `NotBreached` is terminal; later providers are not called.
- `NotVerified` and `NoDecision` continue to later providers.
- `NoDecision` is not a failure and is not recorded as the first `NotVerified`.
- If all providers return `NoDecision`/`NotVerified`, the first `NotVerified` is returned (so Identity policy applies); otherwise `NotBreached`.
- Caller cancellation and provider exceptions propagate. At least one provider is required or construction throws `ArgumentException`.

Example order with HIBP (`P1`) and fallback `P2`:

```text
HIBP Breached     -> Breached      (P2 skipped)
HIBP NotBreached  -> NotBreached   (P2 skipped)
HIBP NotVerified  -> P2: Breached -> Breached
                         NotBreached -> NotBreached
                         NotVerified -> HIBP's NotVerified reason
```

`AddHibpPasswordScreening` registers its provider as `IPasswordScreeningProvider` and calls `AddPasswordScreening()`, which registers `CompositePasswordScreeningService` via `TryAddTransient` (idempotent; it never overrides an existing `IPasswordScreeningService`). Additional providers register as `IPasswordScreeningProvider` and call `AddPasswordScreening()`:

```csharp
using BreachScreening.Password;

services.AddSingleton<IPasswordScreeningProvider>(localProvider);
services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});
services.AddPasswordScreening(); // optional/idempotent
```

Use `Order` and registration order to control priority and fallback. The first `NotBreached` is terminal, so a fallback provider after HIBP is not consulted when HIBP reports `NotBreached`.

### Creating and registering a custom provider

Implement `IPasswordScreeningProvider` (which extends `IPasswordScreeningService`) and register it as `IPasswordScreeningProvider` — not directly as `IPasswordScreeningService`:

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

For a reusable package, expose an extension method:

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

- Honor `cancellationToken` and return a non-null result.
- Return `NotVerified(failureReason)` for expected failures so fallback and Identity policy work; return `NoDecision` for a deny-list/provider with no finding.
- Never log or persist `context.Password`; hash locally before lookup.
- Match dependency lifetime; a singleton provider must not capture scoped services.
- Choose `Order` to short-circuit or fall back (`PasswordScreeningProviderOrders.Default`, `First`, `Last`).

### Common-password blacklist pre-check

`BreachScreening.Password.Blacklist` embeds 1,000 XxHash128 (128-bit) hashes as a binary resource (no plaintext). Its provider uses `Order = PasswordScreeningProviderOrders.First`, so it runs before HIBP and other providers regardless of registration order. Common passwords short-circuit HIBP, the cache, and the rate limiter:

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

- Match → `Breached(1)` (`Occurrences` is a local presence indicator).
- Miss → `NoDecision`, so later providers run.
- Exact UTF-8, case-sensitive match without trimming or normalization; temporary password bytes are zeroed after hashing.
- Unkeyed XxHash128; the embedded list derives from SecLists `Pwdb_top-1000.txt` (see `THIRD-PARTY-NOTICES.md`).
- `AdditionalPasswords` takes plaintext passwords from open-source/common-password wordlists — not pre-hashed values or HIBP-style `hash:count` lines. Entries must be non-null and at most `PasswordScreeningContext.MaxPasswordLength` characters; empty entries are ignored; at most `MaxAdditionalPasswords` (`1,000,000`) entries. Only hashes are retained by the provider (the options object keeps the supplied strings). Options are validated at startup and on resolution.
- Used alone, a miss returns `NotBreached` ("not in the configured blacklist," not a full breach check).

Approximate `FrozenSet<UInt128>` lookup-set memory (excluding plaintext strings):

| Additional passwords | Hash set memory |
|---:|---:|
| 10,000 | ~0.33 MiB |
| 100,000 | ~3.4 MiB |
| 1,000,000 | ~30–40 MiB |

Large lists are hashed once on provider resolution.

For a blacklisted password, the blacklist returns `Breached(1)` and HIBP, the cache handler, and outbound rate limiting are not called. For others it returns `NoDecision` and HIBP runs. Registration order with `AddHibpPasswordScreening` does not affect this.

## ASP.NET Core Identity integration

Passwords are limited to `PasswordScreeningContext.MaxPasswordLength` (128) characters. Longer values throw `ArgumentOutOfRangeException` from the context; the Identity validator rejects them with `PasswordTooLong` without calling screening and logs the event at `Debug`.

```csharp
services.AddPasswordScreeningValidator<ApplicationUser>();
```

The validator switches explicitly on `PasswordScreeningStatus`: only `NotBreached` is treated as verified success. `NotVerified`, `NoDecision` (which `IPasswordScreeningService` implementations must not return normally), and undefined statuses use the configured not-verified policy; unsupported statuses also log a warning and never clear a required-password-change flag.

`NotVerified` (screening unavailable) is **fail-open** by default. To fail closed:

```csharp
services.AddPasswordScreeningValidator<ApplicationUser>(options =>
{
    options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.Reject;
});
```

With `Reject`, unverified passwords fail with `PasswordScreeningUnavailable`. Options can bind from configuration: `services.Configure<PasswordScreeningValidatorOptions>(configuration.GetSection("BreachScreening:Identity"))`.

To allow now but require a later change, register an `IPasswordScreeningUserState<TUser>` adapter:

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

With `AllowAndRequireChange`, `NotVerified` calls `SetChangeRequired(user, true)` and returns success; a later verified `NotBreached` calls `SetChangeRequired(user, false)`. Enforcing the flag (for example redirecting to a change-password page) is the host's job.

## Metrics

The library emits `System.Diagnostics.Metrics` measurements on separate meters for composition, each provider, and the cache. Metrics are collected only when the corresponding meter is subscribed; when instruments are not enabled, recording paths skip tag construction and metric updates.

### Composition metrics

The composite service registered by `AddPasswordScreening()` (also called by `AddBlacklistPasswordScreening()` and `AddHibpPasswordScreening()`) emits on `PasswordScreeningDiagnostics.MeterName` (`BreachScreening.Password`):

- `password_screening.requests` — counter, tags `outcome` (`breached`, `not_breached`, `not_verified`)

One measurement is recorded per completed `ScreenAsync` call for the final result returned by the composite. Outcomes reflect provider ordering, short-circuits, and fallback: an intermediate `NotVerified` overridden by a later `Breached`/`NotBreached` records only the final outcome, and all-`NoDecision` requests record `not_breached`. `NoDecision` is internal composition only and is never a composite metric tag. Canceled or throwing requests do not record a metric.

### Provider metrics

The blacklist provider emits on `BlacklistPasswordScreeningDiagnostics.MeterName` (`BreachScreening.Password.Blacklist`):

- `blacklist_password_screening.requests` — counter, tags `outcome` (`breached`, `no_decision`)

It records once per provider invocation. A blacklist hit returns `Breached` and short-circuits later providers, so skipped HIBP/cache work emits no metrics.

The HIBP provider emits on `HibpPasswordScreeningDiagnostics.MeterName` (`BreachScreening.Password.Hibp`):

- `hibp_password_screening.requests` — counter, tags `algorithm`, `outcome`
- `hibp_password_screening.duration` — histogram (seconds), tags `algorithm`, `outcome`
- `hibp_password_screening.not_verified` — counter, tags `algorithm`, `reason` (`timeout`, `unavailable`, `invalid_response`, `rate_limited`, `unknown`, or `other`)

Composite and provider metrics are independent. For example:

- A blacklist hit records `blacklist_password_screening.requests` (`breached`) and `password_screening.requests` (`breached`), with no HIBP metric.
- A blacklist miss followed by HIBP records blacklist `no_decision`, the HIBP provider measurements, and one composite outcome.
- If a fallback resolves a HIBP `NotVerified` to `Breached`/`NotBreached`, HIBP's `not_verified` still increments while `password_screening.requests` records the final composite outcome.
- Cache hits still record composite and HIBP provider outcomes; cache-specific behavior is measured separately on the cache meter.

The cache package emits on its own meter (`BreachScreening.Password.Hibp.Cache`); subscribe separately (see [Cache metrics](#cache-metrics)).

```csharp
using BreachScreening.Password;
using BreachScreening.Password.Blacklist;
using BreachScreening.Password.Hibp;

builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter(PasswordScreeningDiagnostics.MeterName)
        .AddMeter(BlacklistPasswordScreeningDiagnostics.MeterName)
        .AddMeter(HibpPasswordScreeningDiagnostics.MeterName)
        .AddOtlpExporter());
```

Add `HibpRangeCacheDiagnostics.MeterName` when using the cache package (see [Cache metrics](#cache-metrics)).

### HTTP client metrics

`AddHibpPasswordScreening` uses named `HttpClient` `HibpPasswordScreeningServiceCollectionExtensions.HttpClientName` (`BreachScreening.Password.Hibp`) with `SocketsHttpHandler`. Its requests emit standard `System.Net.Http` metrics (`http.client.request.duration`, `http.client.active_requests`, connection metrics), separate from the provider meter. Subscribe to `System.Net.Http` and filter on `HibpPasswordScreeningDiagnostics.HttpClientNameTag`:

```csharp
builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter("System.Net.Http")
        .AddOtlpExporter());
```

The library tags every attempt (including retries) with the client name via `HttpMetricsEnrichmentContext`; the tag value is `HttpClientName`. Only `http.client.request.duration` supports enrichment; other `System.Net.Http` instruments carry no client-name tag.

## Logging

The library logs through `ILogger<T>` when configured and falls back to `NullLogger<T>`. Control output with standard category filters; OpenTelemetry logging exporters collect logs when configured.

`AddHibpPasswordScreening` removes default `Microsoft.Extensions.Http` request loggers for the HIBP client (`RemoveAllLoggers()`). Those log the full URI (including the hash prefix) at `Information`. The library's own log messages and structured properties never include the password, full hash, or hash prefix. Transport and cache failure logs attach exception objects verbatim for diagnostics; exceptions created by host-supplied handlers, resilience policies, or exception mappers can contain arbitrary text, including request URIs/prefixes. Keep sensitive request details out of third-party exception messages and/or redact exception payloads in your logging pipeline. If you add a custom `IHttpClientLogger`, redact the request URI/prefix.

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

- `None` disables library logs; `Warning` logs HIBP transport/response failures and Identity `NotVerified` policy outcomes; `Information` adds breached-password rejections; `Debug` adds client-input (`PasswordTooLong`), outbound rate-limit rejection, cancellation, and successful completion logs.
- Logs are emitted per attempt, so untrusted clients or traffic spikes can increase volume. Use category filters, sampling/log-volume limits in your logging pipeline, and application-boundary throttling for high-traffic hosts; alert on aggregated metrics or filtered warnings rather than raw per-attempt events. `PasswordTooLong` and outbound rate-limit rejections are `Debug` events so expected client input and throttling stay out of default warning output.
- Malformed cached HIBP range entries are logged once per cached entry instance, so an entry that remains cached while failing validation does not emit a warning on every request.

Library log calls are source-generated with stable event IDs:

| Category | EventId | Level | Event |
| --- | ---: | --- | --- |
| `HibpPasswordScreeningService` | 1001 | Warning | HIBP returned unsuccessful HTTP status |
| `HibpPasswordScreeningService` | 1002 | Warning | HIBP returned an invalid response |
| `HibpPasswordScreeningService` | 1003 | Warning | HIBP screening timed out after the configured timeout (includes the exception when available) |
| `HibpPasswordScreeningService` | 1004 | Debug | HIBP screening canceled by caller |
| `HibpPasswordScreeningService` | 1005 | Warning | HIBP screening request failed |
| `HibpPasswordScreeningService` | 1006 | Warning | Reading the HIBP response failed |
| `HibpPasswordScreeningService` | 1008 | Warning | Exception mapped to a screening failure reason |
| `HibpPasswordScreeningService` | 1009 | Debug | HIBP screening completed with status, algorithm, elapsed time, and failure reason (`none` for verified outcomes) |
| `HibpRateLimitingHandler` | 1101 | Debug | Outbound rate limiter rejected the request |
| `CachingHibpPrefixRangeHandler` | 2001 | Warning | Request failed; serving stale cached response |
| `CachingHibpPrefixRangeHandler` | 2002 | Warning | Ignoring malformed cached range response |
| `CachingHibpPrefixRangeHandler` | 2003 | Warning | Ignoring invalid cached range response |
| `PasswordScreeningValidator<TUser>` | 3001 | Debug | Password exceeded maximum length |
| `PasswordScreeningValidator<TUser>` | 3002 | Information | Password rejected as breached |
| `PasswordScreeningValidator<TUser>` | 3003 | Warning | Screening returned unsupported status |
| `PasswordScreeningValidator<TUser>` | 3004 | Warning | Not verified; fail-closed rejection |
| `PasswordScreeningValidator<TUser>` | 3005 | Warning | Not verified; allow and require password change |
| `PasswordScreeningValidator<TUser>` | 3006 | Warning | Not verified; fail-open allow |

## HTTP resilience

The library does not reference Polly; `AddHibpPasswordScreening` returns `IHttpClientBuilder` so the host can add resilience. The named client sets `Timeout.InfiniteTimeSpan`, so `HibpPasswordScreeningOptions.Timeout` is the request timeout (including infinite) without the default 100-second cap:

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

Set `Timeout` higher than the resilience total timeout so retries can run before the service times out. If all attempts fail, screening returns `NotVerified` and Identity policy decides.

Host resilience rejections can be mapped through `ExceptionFailureReasonMapper`, which returns a failure reason to report `NotVerified`, or `null` to rethrow. `TimeoutException` maps to `timeout` automatically. Return a small, bounded set of built-in `PasswordScreeningFailureReasons` (never exception text); unrecognized reasons are tagged `other` in `not_verified`. The mapped exception is also logged verbatim; see [Logging](#logging) for the exception-payload boundary.

```csharp
options.ExceptionFailureReasonMapper = static exception => exception switch
{
    Polly.Timeout.TimeoutRejectedException => PasswordScreeningFailureReasons.Timeout,
    Polly.RateLimiting.RateLimiterRejectedException => PasswordScreeningFailureReasons.RateLimited,
    Polly.ExecutionRejectedException => PasswordScreeningFailureReasons.Unavailable,
    _ => null
};
```

**Cache stale fallback interaction:** the cache serves a stale body only on transport `HttpRequestException` or `IOException` (including body-read failures after headers). Resilience rejections (Polly `TimeoutRejectedException`, `RateLimiterRejectedException`, `ExecutionRejectedException`, open circuit breaker) are not stale fallback; they reach `ExceptionFailureReasonMapper`. Fresh cache hits still bypass resilience entirely.

## Rate limiting and throttling

The HIBP provider includes an opt-out outbound token-bucket limiter, enabled by default:

```csharp
using System.Threading.RateLimiting;

builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";

    options.RateLimiting.Enabled = true;                        // default
    options.RateLimiting.TokenLimit = 10;                       // default
    options.RateLimiting.TokensPerPeriod = 5;                   // default
    options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromSeconds(1); // default
    options.RateLimiting.QueueLimit = 20;                       // default
    options.RateLimiting.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
});
```

Each outbound HIBP attempt consumes one token, including retries (the limiter is ordered inside resilience handlers regardless of registration order). Up to `QueueLimit` requests wait; extra requests get `429` and become `NotVerified` / `rate_limited`. Rejections are logged at `Debug`; monitor the `not_verified` metric with `reason=rate_limited` or the Identity validator's `Warning` instead of relying on per-request logs. The limiter is process-wide per application instance. Set `Enabled = false` to disable.

Default throughput is 5 requests/second sustained plus a burst of 10 (~310 requests in a saturated first minute); the 20 queue slots only buffer. Fresh cache hits consume no tokens; retries and misses/refetches do. Also rate-limit at the application boundary (login/registration/password-change per IP or user).

If multiple instances run, configure a shared FusionCache L2 cache and host-level/distributed rate limiting so outbound HIBP traffic does not multiply. L2 has no distributed locking; concurrent cold misses on different nodes can make duplicate HIBP requests.

Retries/timeouts remain host-configured through the returned `IHttpClientBuilder`:

```csharp
builder.Services
    .AddHibpPasswordScreening(options => { /* as above */ })
    .AddStandardResilienceHandler(options =>
    {
        options.TotalRequestTimeout.Timeout = TimeSpan.FromSeconds(6);
        options.AttemptTimeout.Timeout = TimeSpan.FromSeconds(2);
        options.Retry.MaxRetryAttempts = 2;
    });
```

## Optional response caching

Reference `BreachScreening.Password.Hibp.Cache` and register FusionCache support:

```csharp
services.AddHibpRangeCache(options =>
{
    configuration.GetSection(HibpRangeCacheOptions.SectionName).Bind(options);
});
```

Default `Hibp:RangeCache` configuration:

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

`HibpRangeCacheOptions` defaults: `SectionName = "Hibp:RangeCache"`, `CacheName = "BreachScreening.Password.Hibp.RangeCache"`, `KeyPrefix = "BreachScreening.Password.Hibp:range:"`, `MaxEntries = 1024`, `Duration = 72h`, `FailSafeMaxDuration = 7d`, `CompressionEnabled = true`, `CompressionLevel = Optimal`. `AddHibpRangeCache` returns `IFusionCacheBuilder`.

| Option | Default | Min | Max |
|---|---|---|---|
| `KeyPrefix` | `"BreachScreening.Password.Hibp:range:"` | Non-empty, non-whitespace | None |
| `MaxEntries` | `1024` | `1` | `1,000,000` |
| `Duration` | `72` hours | `> 0` | `365` days |
| `FailSafeMaxDuration` | `7` days | `>= Duration` | `365` days |
| `CompressionEnabled` | `true` | Boolean | — |
| `CompressionLevel` | `Optimal` | Defined value | — |

Invalid values fail startup with `OptionsValidationException`. `FailSafeMaxDuration` is the total lifetime from the last write or successful `304` revalidation, not extra stale TTL; equal values leave no stale window (defaults leave ~4 days stale).

### Extending FusionCache configuration

Use the returned `IFusionCacheBuilder` with `WithOptions` to bind FusionCache-level options:

```csharp
builder.Services
    .AddHibpRangeCache(options =>
    {
        builder.Configuration.GetSection(HibpRangeCacheOptions.SectionName).Bind(options);
    })
    .WithOptions((_, fusionOptions) =>
    {
        builder.Configuration.GetSection("FusionCache").Bind(fusionOptions);
    });
```

```json
"FusionCache": {
  "CacheKeyPrefix": "BreachScreening.Password.Hibp.RangeCache:"
}
```

Keep `DefaultEntryOptions` values (`Duration`, `FailSafeMaxDuration`, `MaxEntries`, `Size`, `AllowStaleOnReadOnly`) in `Hibp:RangeCache`.

### Cache schema

```text
Key: KeyPrefix + RequestUri.AbsoluteUri + "|" + Add-Padding value (absent => "false")
Value: HibpRangeCacheEntry { Body, ETag, LastModified }
Body: raw bytes, or smaller gzip bytes when compression is enabled
Storage: dedicated named FusionCache + dedicated MemoryCache; defaults 1024 entries, 72h fresh, 7d total
```

Request flow:

```text
GET with URI
  +-- not GET / no URI -> bypass
  +-- fresh-only FusionCache read (`AllowStaleOnReadOnly = false`, using the named cache's default entry options)
  |     +-- valid fresh entry -> cached 200 (hit); no HTTP call and no second cache read
  |     +-- invalid fresh entry -> ignore for this request; treat as no cached entry and never use for stale fallback
  |     +-- no entry (absent or stale)
  |           +-- stale-capable FusionCache read (default options, `AllowStaleOnReadOnly = true`)
  |                 +-- invalid stale entry -> ignore for this request (treated as no entry)
  +-- no usable cached entry, or a stale cached entry
        +-- has ETag or Last-Modified -> conditional GET; else unconditional GET
        +-- transport HttpRequestException/IOException with cached entry -> stale cached 200, entry untouched
        +-- 304 Not Modified -> reuse cached body; restart timers only if entry unchanged
        +-- non-200 -> bypass, return response
        +-- 200 with <=1 MiB body containing a plausible range line for the suffix length
        |     -> compress if smaller -> store entry -> return 200
        +-- 200 empty/malformed -> bypass, do not cache
```

Fresh cache hits therefore perform a single FusionCache lookup. The stale-capable lookup runs only when the fresh lookup returns no entry, keeping the extra read off the common hit path.

### Cache read/write operations

Cache read operation:

```text
GET with URI
  +-- Key = KeyPrefix + RequestUri.AbsoluteUri + "|" + Add-Padding (absent => "false")
  +-- not GET / no URI -> bypass (no read, no write)
  |
  +-- READ #1: fresh-only lookup
  |     (AllowStaleOnReadOnly = false, inherits named-cache DefaultEntryOptions)
  |     +-- entry returned -> validate entry:
  |     |     +-- null/empty body, >1 MiB, invalid ETag, bad/truncated/oversized gzip,
  |     |     |   or no plausible range line -> ignore entry for this request; do NOT use for stale fallback
  |     |     |   -> continue to HTTP request as uncached (no conditional metadata)
  |     |     +-- valid -> if gzip, decompress once into a pooled RecyclableMemoryStream and
  |     |     |   validate CRC/length/ISIZE and plausible line from it -> Hit
  |     |           -> metric: hit (bytes_saved += decompressed length)
  |     |           -> return synthetic 200 serving that pooled decompressed stream
  |     |              or raw bytes (no HTTP call)
  |     |
  |     +-- no entry (absent or stale) -> READ #2
  |
  +-- READ #2: stale-capable lookup (only after READ #1 misses)
        (default options, AllowStaleOnReadOnly = true)
        +-- entry returned -> validate entry:
        |     +-- invalid -> ignore for this request; treat as uncached (no stale fallback)
        |     +-- valid -> keep as stale candidate:
        |           - used for conditional request headers
        |           - used for stale fallback on transport failure
        +-- no entry -> no cached candidate (miss path)
```

Cache write and HTTP-request operations (after cache reads):

```text
cached candidate (if any):
  +-- has ETag and/or Last-Modified -> add If-None-Match / If-Modified-Since headers
  +-- send request to inner handlers (resilience, rate limiting, HTTP)
  |
  +-- transport HttpRequestException/IOException before response headers
  |     +-- valid cached candidate -> Stale outcome; serve cached 200; entry untouched
  |     +-- no candidate -> propagate exception
  |
  +-- 304 Not Modified
  |     +-- no cached candidate or no conditional metadata -> Bypass; return 304
  |     +-- valid cached candidate:
  |           +-- re-read current entry for key
  |           +-- current equals cached (body/ETag/Last-Modified)
  |           |     -> WRITE: SetAsync(key, cached) -> restart Duration/FailSafe timers
  |           +-- current changed/evicted -> no write (concurrent update wins)
  |           +-- Revalidated outcome; serve cached 200 body
  |
  +-- response status != 200
  |     -> Bypass; return response; no read/write
  |
  +-- 200 OK
        +-- Content-Length > 1 MiB -> propagate HttpRequestException; no write
        +-- read body up to 1 MiB (transport failure with valid candidate -> Stale outcome)
        +-- body empty/malformed or wrong suffix length -> Bypass; return 200 uncached; no write
        +-- cacheable body:
              +-- compress with gzip only if smaller (per compression options)
              +-- WRITE: SetAsync(key, new entry { Body, ETag, LastModified })
              +-- outcome: miss (no cached candidate) or refreshed (stale candidate existed)
              +-- return original (decompressed) 200 response body
```

Notes:

- Fresh and stale are based on FusionCache logical expiry (`Duration`); stale retention until `FailSafeMaxDuration` relies on FusionCache fail-safe entry retention and the named cache's `AllowStaleOnReadOnly = true` default.
- FusionCache reads check L1 (the dedicated `MemoryCache`) first and consult a configured L2/backplane per FusionCache behavior; `SetAsync` writes through to configured levels. The fresh-only/stale-capable distinction only controls whether an expired entry may be returned by that read-only lookup.
- The handler only writes on a cacheable `200` response or an unchanged `304` revalidation. It never writes on bypass, malformed responses, cancellation, or race-lost revalidation.
- Invalid entries are never served and never used as stale fallback; they are treated as missing on that request and replaced by the next cacheable `200` write (or expire). They are not removed unconditionally on read because a concurrent request may already have written a valid replacement; leaving them avoids that race.

`CompressionEnabled` and `CompressionLevel` affect new writes only. Reads detect gzip magic and decompress without allocating a full decompressed `byte[]`; raw, gzip, and mixed-level entries coexist. `NoCompression` stores new writes raw; bodies that do not shrink are stored raw. A `304` preserves the existing body encoding. Changing compression settings does not rewrite existing entries. Gzip entries are decompressed once into a pooled `RecyclableMemoryStream` reused for validation and serving to the matcher (including stale revalidation and fallback paths), preserving rejection of corrupt/truncated cached entries.

The library uses a dedicated `MemoryCache` and named FusionCache; it never modifies host `IMemoryCache`/`MemoryCacheOptions` or the default `IFusionCache`. Entry `Size = 1`, so `MaxEntries` is the target count. `SizeLimit = ceil(MaxEntries / 0.95)` offsets the default 5% compaction watermark (1024 → 1078 limit, 1025 watermark). At the limit, overflowing writes trigger compaction; later misses refetch and repopulate.

### Distributed cache (L2)

FusionCache supports a distributed L2 cache. The cache package has no provider/serializer dependency or L2 options; register an `IDistributedCache`, add a matching FusionCache serializer, and chain `.WithDistributedCache(...)`:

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
        builder.Configuration.GetSection(HibpRangeCacheOptions.SectionName).Bind(options);
    })
    .WithDistributedCache(
        provider => provider.GetRequiredService<IDistributedCache>(),
        new FusionCacheSystemTextJsonSerializer());
```

Example configuration:

```json
{
  "ConnectionStrings": { "Redis": "localhost:6379,abortConnect=false" },
  "Redis": { "InstanceName": "BreachScreening:" },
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

Compression happens before L2 serialization using the same options:

- Recorded padded SHA-1 bodies shrink from ~82 KB to ~43.6 KB before serialization.
- `System.Text.Json` serializes `byte[]` as base64, adding roughly a third (~58 KB). A binary serializer such as `ZiggyCreatures.FusionCache.Serialization.ProtoBufNet` can store raw gzip bytes instead.
- New nodes read older raw entries, but older versions cannot read gzip bodies. During rolling deployments, use a versioned `KeyPrefix` or Redis `InstanceName` and let old keys expire.
- Keep credentials out of committed `appsettings.json`.

Operational notes:

- **L2 is a trust boundary.** Anyone with write access can forge syntactically valid entries (e.g. `NotBreached`). Require authentication, TLS, network isolation/ACLs, and restricted writes. Validation rejects malformed/corrupt entries (null, empty, >1 MiB, bad gzip/CRC/length/trailer, no plausible line, bad `ETag`) as misses and never uses them for stale fallback, but cannot detect a well-formed forged body.
- `MaxEntries` bounds L1 only; size Redis via `maxmemory`/eviction and FusionCache lifetimes. Gzip fixtures are ~36–44 KB per entry; tiny/incompressible/legacy raw entries are ~69–105 KB plus serializer overhead.
- L2 keys include `KeyPrefix` and `Add-Padding`; use a unique Redis `InstanceName`/`KeyPrefix` when sharing Redis.
- Without a backplane, other nodes' L1 caches are not invalidated. A backplane does not provide distributed locking.
- All nodes sharing L2 must deserialize the same `HibpRangeCacheEntry` shape; during rolling upgrades, roll `KeyPrefix`/`InstanceName` or publish atomically.
- Startup validation covers `HibpRangeCacheOptions` only, not L2 connectivity.
- For OpenTelemetry, add `FusionCacheDiagnostics.MeterNameDistributedLevel` (and `MeterNameBackplane` if used).

### Is caching worth it?

The cache only helps when the same 5-character SHA-1 prefix is screened again within `Duration`; there are 1,048,576 possible prefixes, so hit rates depend on password distribution and traffic. The 48-hour simulations below use gzip-compressed bodies (~80 KB raw per response):

- **Random/strong passwords:** L1 hit rates stay around `0.1%` up to `100,000` validations/day, saving ~16 MB per 48h (against ~16.4 GB raw traffic). The default 1,024-entry cache (~45 MB) mostly holds one-time prefixes.
- **Skewed/human-chosen passwords:** L1 hit rates ~37–43% (~39% at 1,000/day, ~43% at 100,000/day), with L2 adding hits at higher volume; savings range from tens of MB to ~7 GB per 48h at 100,000/day.
- **Repeated common/top passwords:** best case (~85–90% L1 hits in bot-style traffic) because repeated attempts keep popular prefixes hot. Unique password floods churn L1 and write-amplify L2.
- **Distributed L2 trade-off:** every unique miss writes the payload to L2. At 100,000 random validations/day, that is ~8 GB of gzip body writes per 48h (raw ~15 GB) to save ~1.5 GB of HIBP traffic; L2 helps mainly with multiple instances or high collective hit rates. `MaxEntries` bounds L1 only.
- **Operations:** HIBP Pwned Passwords is free and keyless, so caching saves latency/bandwidth and smooths bursts. Stale fallback covers only cached prefixes, and `ETag`/`Last-Modified` revalidation still sends a conditional HTTP request (`304` saves body bytes, not the request).

Caching is optional for typical signup/change-password traffic; subscribe to both cache and FusionCache metrics to measure before relying on it.

### Cache memory estimate

`MaxEntries` limits entries, not bytes. Each entry stores the body plus `ETag`, `Last-Modified`, key, and cache metadata (~0.5–1 KB overhead). Recorded fixtures compress from ~82 KB to ~43.6 KB (padded SHA-1), ~78 KB to ~41.4 KB (unpadded SHA-1), and ~69 KB to ~36.3 KB (padded NTLM), about 47% smaller.

```text
approx memory ≈ ceil(MaxEntries / 0.95) × (gzip-compressed range bytes + ~0.5–1 KB metadata)
```

| `MaxEntries` | Setting | Gzip-compressed (~43 KB/entry) |
|---|---|---|
| `1` | Min | ~88 KB |
| `1024` | Default | ~45 MB |
| `1,000,000` | Max | ~45 GB |

With `Add-Padding` (default), bodies are larger and more uniform; `1,000,000` is a ceiling, not a recommendation. For constrained hosts, keep `MaxEntries` low or use byte-based sizing.

### Why cache prefix-range responses

The cache is intentionally a **prefix-range response cache**:

- Keys are range request URIs (hash prefix, five chars by default) plus `Add-Padding`.
- Values are public HIBP range bodies (gzip when smaller) preserving counts and validators.
- One range serves every password sharing that prefix.
- The handler runs at the HTTP layer and never sees plaintext passwords or full hashes.

A compromised cache reveals queried prefixes and public range data, not passwords or full hashes. Prefixes are still request metadata (~20 bits of hash); never log or link them to users. Compression (~47% smaller on fixtures) is enabled by default; tune `MaxEntries`, `Duration`, or compression for further savings.

### Cache behavior and validation

The cache package adds a `DelegatingHandler` to the named HIBP client. It caches `200 OK` responses only when the body is non-empty and contains at least one plausible range line for the expected suffix length (`mode=ntlm` uses 32 hash chars, otherwise 40; suffix length = hash length minus path prefix). A plausible line has a hex suffix of the expected length, `:`, and an unsigned decimal count, max 128 chars. Other 2xx statuses, empty bodies, and malformed/HTML bodies pass through uncached.

Cache reads, revalidation, fallback, and limits:

- Entries from L1/L2 are validated (non-null, non-empty, ≤1 MiB, valid gzip/CRC/length/ISIZE, plausible line, parseable `ETag`); invalid entries are misses, refetched, and never used for stale fallback. Gzip entries are decompressed once into a pooled stream used for both validation and serving.
- Fresh entries are served from memory for `Duration`, with or without metadata. Raw entries are served directly; gzip entries are served from the pooled decompressed stream to the matcher.
- Stale entries with `ETag`/`Last-Modified` use conditional requests; `304` becomes a synthetic `200` with the cached body and re-saves the entry to restart freshness/fail-safe windows only if unchanged (preserving concurrent refresh/eviction). Stale entries without metadata use unconditional GET.
- Bodies are buffered with a 1 MiB cap enforced while reading (oversized `Content-Length` rejected immediately; compressed bodies capped after decompression); oversized responses are not cached and report `NotVerified` / `Unavailable`. A body shorter or longer than its declared `Content-Length` is rejected with `InvalidDataException` and never cached. A malformed `200` is returned but not cached.
- Stale fallback serves the cached body only on transport `HttpRequestException`/`IOException` (including body read after headers), leaving the entry untouched. Timeouts, cancellation, non-success statuses, oversized bodies, invalid data, and resilience rejections are not stale fallback.

### Cache metrics

`AddHibpRangeCache` emits on `HibpRangeCacheDiagnostics.MeterName` (`BreachScreening.Password.Hibp.Cache`). No listener is attached unless subscribed:

```csharp
using BreachScreening.Password.Hibp.Cache;

builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter(HibpRangeCacheDiagnostics.MeterName)
        .AddOtlpExporter());
```

- `hibp_range_cache.requests` — counter (unit `{request}`), tag `outcome`:
  - `hit` — fresh entry served from memory without HTTP
  - `revalidated` — stale conditional request returned `304`, body served from cache
  - `refreshed` — cached entry replaced by a new `200` body
  - `miss` — no cached entry; cacheable `200` body stored
  - `stale` — transport `HttpRequestException`/`IOException`; cached body served
  - `bypass` — non-GET/null URI, non-`200`, malformed/non-cacheable body, or unusable `304`
- `hibp_range_cache.bytes_saved` — counter (unit `By`), original decompressed response bytes served on `hit`, `revalidated`, or `stale`

Each completed request records exactly one outcome (`bytes_saved` only for `hit`/`revalidated`/`stale`). Tune `Duration` with `hit`/`revalidated` ratios and `MaxEntries` with `miss` vs FusionCache evictions. FusionCache meters (subscribed explicitly; `AddHibpRangeCache` does not add them):

- `FusionCacheDiagnostics.MeterName` (`ZiggyCreatures.Caching.Fusion`) — operations: `fusioncache.cache.get_or_default`, `.hit`, `.miss`, `.set`
- `FusionCacheDiagnostics.MeterNameMemoryLevel` (`ZiggyCreatures.Caching.Fusion.Memory`) — `fusioncache.memory.hit`, `.miss`, `.evict`
- Add `MeterNameDistributedLevel` / `MeterNameBackplane` for L2/backplane use

Filter by the `fusioncache.cache.name` tag (`BreachScreening.Password.Hibp.RangeCache`). `ZiggyCreatures.FusionCache.OpenTelemetry` offers `.AddFusionCacheInstrumentation()` as an alternative.

## Building and testing locally

Requires the .NET 10 SDK. From the repository root:

```powershell
dotnet restore BreachScreening.slnx
dotnet build BreachScreening.slnx --configuration Release --no-restore
dotnet test BreachScreening.slnx --configuration Release --no-build
```

The MVC sample references published `BreachScreening.*` NuGet packages (`BreachScreeningPackageVersion` in the sample `.csproj`), except the blacklist package currently as a local project until published. After publishing a new version, sync the sample to the current `HEAD` tag:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\update-sample-package-version.ps1 -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\update-sample-package-version.ps1
```

The script strips the leading `v` (e.g. `v1.0.0` → `1.0.0`), validates SemVer, and supports `-Tag v1.0.0` and `-WhatIf`. Run it only after the version is published.

Full local verification (restore, Release build, tests, trim/AOT analysis, vulnerability scan, pack, package smoke):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\run-local-checks.ps1
```

Packed packages go to `artifacts/packages`. The smoke check restores them from that feed via `eng/package-smoke/BreachScreening.PackageSmoke.slnx` with an isolated `NUGET_PACKAGES`, then runs a minimal DI setup (`AddHibpPasswordScreening`, `AddHibpRangeCache`, `AddPasswordScreeningValidator`, including `304` revalidation and stale fallback) against a temporary local HTTP server. CI runs equivalent steps in `.github/workflows/build.yml`.

Live HIBP contract tests are skipped by default. Run them against the real API with:

```powershell
$env:BREACH_SCREENING_RUN_LIVE_TESTS = '1'
dotnet test tests/BreachScreening.Password.Hibp.Tests/BreachScreening.Password.Hibp.Tests.csproj --filter "Category=Live"
```

### Test-quality and API gates

- **Public API compatibility:** all libraries use `Microsoft.CodeAnalysis.PublicApiAnalyzers` with `PublicAPI.Shipped.txt`/`PublicAPI.Unshipped.txt`. Declare new/changed public symbols in `Unshipped`; undeclared/removed symbols (`RS0016`/`RS0017`/`RS0018`) fail the build.
- **Trim/AOT analysis:** libraries set `IsTrimmable` and `IsAotCompatible`; `eng/trim-analysis` publishes a tiny consumer with trim/AOT analyzers:
  ```powershell
  dotnet publish eng\trim-analysis\BreachScreening.TrimAnalysis.csproj --configuration Release --runtime win-x64 --self-contained true
  ```
- **Mutation testing:** Stryker.NET runs in the manual/weekly `Mutation Tests` workflow, not on PRs:
  ```powershell
  dotnet tool install dotnet-stryker --version 5.2.0 --tool-path .dotnet-tools
  .\.dotnet-tools\dotnet-stryker --config-file stryker-config.json
  ```
  `stryker-config.json` restricts mutation testing to `src/BreachScreening.Password*` library code, excluding samples, tests, scripts, generated files, and build outputs.
