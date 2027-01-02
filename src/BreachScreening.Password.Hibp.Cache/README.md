# BreachScreening.Password.Hibp.Cache

Optional FusionCache-based caching for `BreachScreening.Password.Hibp` range responses.

The cache keys `200 OK` range responses by prefix URI and `Add-Padding` header value. It stores only non-empty bodies with at least one plausible range line (expected hex suffix length, colon, unsigned count, max 128 chars/line). Other 2xx statuses and empty/malformed bodies bypass the cache. It never stores passwords or full hashes.

By default, compressible bodies are stored as gzip bytes (~47% smaller on recorded fixtures) and decompressed on hits; tiny, incompressible, and legacy entries remain raw. `CompressionEnabled` (default `true`) and `CompressionLevel` (default `Optimal`) affect new writes only. Reads always detect gzip magic, so existing compressed entries stay readable after option changes until replaced or expired; a `304` revalidation keeps the existing encoding.

## Install

```powershell
dotnet add package BreachScreening.Password.Hibp.Cache
```

Use alongside `BreachScreening.Password.Hibp`:

```csharp
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;

builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});

builder.Services.AddHibpRangeCache(options =>
{
    options.Duration = TimeSpan.FromHours(72);
    options.FailSafeMaxDuration = TimeSpan.FromDays(7);
});
```

Registration order relative to `AddHibpPasswordScreening` does not matter. The cache handler runs outermost on the HIBP `HttpClient`, so fresh hits skip rate limiting, retries, and resilience handlers.

## Cache behavior

- Entries read from L1/L2 are validated before use (body present and ≤1 MiB, valid gzip, plausible range line, parseable `ETag`); invalid entries are treated as misses for that request, never served stale, and replaced by the next cacheable `200` write (not removed unconditionally, to avoid racing a concurrent valid write).
- Fresh entries are served from memory for `Duration` without an HTTP request, with or without `ETag` / `Last-Modified`.
- Stale entries with validators are revalidated with `If-None-Match` / `If-Modified-Since`. A `304 Not Modified` serves the cached body and restarts freshness/fail-safe windows only if the entry is unchanged (a concurrent refresh or eviction is preserved).
- Stale entries without validators are refetched unconditionally.
- Entries live at most `FailSafeMaxDuration` from the last write or successful `304` (total lifetime, not extra stale TTL; defaults leave ~4 days stale; equal values disable stale fallback). A retained stale body is served on transport `HttpRequestException` or `IOException` (including body-read failures), leaving the entry untouched for the next request.

Defaults: `MaxEntries = 1024`, `Duration = 72h`, `FailSafeMaxDuration = 7d`, `CompressionEnabled = true`, `CompressionLevel = Optimal`. The dedicated `MemoryCache` uses `SizeLimit = ceil(MaxEntries / 0.95)` so the 5% compaction watermark stays at or above `MaxEntries`.

## Extending the cache

`AddHibpRangeCache` returns `IFusionCacheBuilder`, so FusionCache options and an optional distributed L2 cache can be configured:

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
        builder.Configuration.GetSection("FusionCache").Bind(fusionOptions);
    });
```

Treat a distributed L2 cache as trusted infrastructure: anyone who can write to it can forge cached range data. Require authentication, TLS, network isolation/ACLs, and restricted write access. Structural validation rejects malformed entries but cannot detect well-formed forged data.

If using OpenTelemetry, subscribe to `HibpRangeCacheDiagnostics.MeterName` and FusionCache's meters for cache outcome and storage metrics.

## More documentation

- [Technical documentation — optional response caching](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md#optional-response-caching)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Licensed under the MIT License.
