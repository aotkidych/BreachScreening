using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Internal;

internal sealed class CachingHibpRangeHandler : DelegatingHandler
{
    // 1 MiB: real HIBP range responses are ~69-105 KB with padding (recorded fixtures:
    // ~82 KB SHA-1, ~69 KB NTLM), so this leaves ~10x headroom.
    // Keep in sync with HibpRangeSuffixMatcher.MaxResponseChars (same limit, measured in chars).
    // ResponseSizeLimitContractTests enforces equality.
    internal const int MaxResponseBodyBytes = 1024 * 1024;

    private readonly IFusionCache _cache;
    private readonly string _keyPrefix;
    private readonly HibpRangeCacheMetrics? _metrics;
    private readonly ILogger<CachingHibpRangeHandler>? _logger;

    public CachingHibpRangeHandler(
        IFusionCacheProvider cacheProvider,
        IOptions<HibpRangeCacheOptions>? options = null,
        HibpRangeCacheMetrics? metrics = null,
        ILogger<CachingHibpRangeHandler>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(cacheProvider);
        _cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        _keyPrefix = options?.Value.KeyPrefix ?? HibpRangeCacheOptions.DefaultKeyPrefix;
        _metrics = metrics;
        _logger = logger;
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (request.Method != HttpMethod.Get || request.RequestUri is null)
        {
            _metrics?.Record(HibpRangeCacheOutcome.Bypass);
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }

        // Key by canonical request URI (which carries only the HIBP range prefix, never the
        // password or full hash) plus the Add-Padding value so padded/unpadded responses stay separate.
        string cacheKey = $"{_keyPrefix}{request.RequestUri.AbsoluteUri}|{GetAddPaddingValue(request)}";

        HibpRangeCacheEntry? cached = await _cache
            .GetOrDefaultAsync<HibpRangeCacheEntry?>(
                cacheKey,
                defaultValue: null,
                options: null,
                token: cancellationToken)
            .ConfigureAwait(false);

        bool hasValidators = cached is not null && HasValidators(cached);
        if (cached is not null && !hasValidators)
        {
            // HIBP commonly returns no ETag/Last-Modified. Validator-less entries cannot be
            // conditionally revalidated, so serve them directly while still fresh.
            HibpRangeCacheEntry? fresh = await _cache
                .GetOrDefaultAsync<HibpRangeCacheEntry?>(
                    cacheKey,
                    defaultValue: null,
                    options: new FusionCacheEntryOptions { AllowStaleOnReadOnly = false },
                    token: cancellationToken)
                .ConfigureAwait(false);

            if (fresh is not null)
            {
                cached = fresh;
                hasValidators = HasValidators(cached);
                if (!hasValidators)
                {
                    _metrics?.Record(HibpRangeCacheOutcome.Hit, cached.Body.Length);
                    return new(HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(cached.Body)
                    };
                }
            }
        }

        if (hasValidators)
        {
            if (!string.IsNullOrEmpty(cached!.ETag))
            {
                request.Headers.TryAddWithoutValidation(HibpHeaderNames.IfNoneMatch, cached.ETag);
            }

            if (cached!.LastModified is { } lastModified)
            {
                request.Headers.IfModifiedSince = lastModified;
            }
        }

        HttpResponseMessage response;
        try
        {
            response = await base
                .SendAsync(request, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (HttpRequestException ex) when (cached is not null && !cancellationToken.IsCancellationRequested)
        {
            // HIBP is unreachable but a cached range exists for this key: serve it
            // instead of failing the screening. The entry is left untouched, so the
            // next request still tries to fetch or revalidate.
            _logger?.LogWarning(
                ex,
                "HIBP range request failed; serving the stale cached response.");
            _metrics?.Record(HibpRangeCacheOutcome.Stale, cached.Body.Length);

            return new(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(cached.Body)
            };
        }

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            // A 304 is only expected when we sent conditional headers from a cached entry.
            // Without a cached body or validators we cannot synthesize a 200 response, so
            // pass it through for the caller to handle as an unsuccessful response.
            if (cached is null || !hasValidators)
            {
                _metrics?.Record(HibpRangeCacheOutcome.Bypass);
                return response;
            }

            // A 304 confirms the cached body is still valid; re-save it so the freshness
            // and fail-safe retention windows restart from this revalidation.
            response.Dispose();

            await _cache.SetAsync(
                cacheKey,
                cached,
                options: null,
                tags: null,
                token: cancellationToken)
                .ConfigureAwait(false);

            _metrics?.Record(HibpRangeCacheOutcome.Revalidated, cached.Body.Length);

            return new(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(cached.Body)
            };
        }

        if (!response.IsSuccessStatusCode)
        {
            _metrics?.Record(HibpRangeCacheOutcome.Bypass);
            return response;
        }

        try
        {
            string? responseEtag = response.Headers.ETag?.ToString();
            DateTimeOffset? responseLastModified = response.Content.Headers.LastModified;

            if (response.Content.Headers.ContentLength is > MaxResponseBodyBytes)
            {
                throw new HttpRequestException(
                    $"The HIBP range response exceeded the maximum supported size of {MaxResponseBodyBytes} bytes.");
            }

            byte[] body;
            await using (Stream contentStream = await response.Content
                .ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false))
            using (var buffer = new MemoryStream())
            {
                byte[] chunk = new byte[16 * 1024];

                int total = 0;
                int read;
                while ((read = await contentStream
                    .ReadAsync(chunk, cancellationToken)
                    .ConfigureAwait(false)) > 0)
                {
                    total += read;
                    if (total > MaxResponseBodyBytes)
                    {
                        throw new HttpRequestException(
                            $"The HIBP range response exceeded the maximum supported size of {MaxResponseBodyBytes} bytes.");
                    }

                    buffer.Write(chunk, 0, read);
                }

                body = buffer.ToArray();
            }

            await _cache.SetAsync(
                cacheKey,
                new HibpRangeCacheEntry
                {
                    Body = body,
                    ETag = responseEtag,
                    LastModified = responseLastModified
                },
                options: null,
                tags: null,
                token: cancellationToken)
                .ConfigureAwait(false);

            _metrics?.Record(cached is null
                ? HibpRangeCacheOutcome.Miss
                : HibpRangeCacheOutcome.Refreshed);

            return new(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(body)
            };
        }
        finally
        {
            response.Dispose();
        }
    }

    private static bool HasValidators(HibpRangeCacheEntry entry) =>
        !string.IsNullOrEmpty(entry.ETag) || entry.LastModified is not null;

    private static string GetAddPaddingValue(HttpRequestMessage request) =>
        request.Headers.TryGetValues(HibpHeaderNames.AddPadding, out IEnumerable<string>? values)
            ? string.Join(",", values)
            : "false";
}
