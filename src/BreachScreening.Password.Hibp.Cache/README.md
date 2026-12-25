# BreachScreening.Password.Hibp.Cache

Optional FusionCache-based caching for `BreachScreening.Password.Hibp` range responses.

The cache stores successful HIBP range responses keyed by prefix URI and the `Add-Padding` header value. It never stores plaintext passwords or full password hashes. By default, compressible responses are stored as standard gzip bytes (~47% smaller than raw text on recorded fixtures) and decompressed on cache hits; tiny, incompressible, and legacy entries remain raw bytes.

Compression applies only to new cache writes and is controlled by `CompressionEnabled` (default `true`) and `CompressionLevel` (default `CompressionLevel.Optimal`). Set `CompressionEnabled = false` or `CompressionLevel = CompressionLevel.NoCompression` to store new bodies raw. Reads always detect gzip magic, so existing compressed entries remain readable after changing or disabling compression; existing entries keep their encoding until replaced or expired (a `304 Not Modified` revalidation leaves them unchanged), and entries compressed with different levels can coexist because each gzip stream is self-describing.

## Install

```powershell
dotnet add package BreachScreening.Password.Hibp.Cache
```

Reference it alongside `BreachScreening.Password.Hibp`:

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

Registration order relative to `AddHibpPasswordScreening` does not matter; the cache handler is ordered outermost on the HIBP `HttpClient` so fresh cache hits skip rate limiting, retries, and resilience handlers.

## Cache behavior

- Fresh entries are served directly from memory for `Duration` without an outbound HIBP request, whether or not they contain `ETag` / `Last-Modified`.
- Once stale, entries with `ETag` / `Last-Modified` are revalidated with conditional requests (`If-None-Match` / `If-Modified-Since`); a `304 Not Modified` reuses the cached body and restarts the freshness and fail-safe windows.
- Stale entries without conditional metadata are refetched with an unconditional GET.
- Entries are retained for at most `FailSafeMaxDuration` from the last write or successful `304` revalidation (total lifetime, not an additional stale TTL after `Duration`; with the defaults, stale fallback is available for roughly 4 days after freshness expires, and setting both equal leaves no stale-fallback window). A retained stale body is served when the transport throws `HttpRequestException` or `IOException` (including while reading the response body after headers are received), and the entry is left untouched for the next retry.

Defaults: `MaxEntries = 1024` target retained entries, `Duration = 72` hours, `FailSafeMaxDuration = 7` days, `CompressionEnabled = true`, and `CompressionLevel = CompressionLevel.Optimal`. The dedicated `MemoryCache` adds compaction headroom (`SizeLimit = ceil(MaxEntries / 0.95)`) so its default 5% compaction watermark stays at or above `MaxEntries`.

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

If you subscribe with OpenTelemetry, add the library's meter (`HibpRangeCacheDiagnostics.MeterName`) and FusionCache's meters to collect cache outcome and storage metrics.

## More documentation

- [Technical documentation — optional response caching](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md#optional-response-caching)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Licensed under the MIT License.
