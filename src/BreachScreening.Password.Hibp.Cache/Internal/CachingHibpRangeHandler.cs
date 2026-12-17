using System.Net;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Internal;

internal sealed class CachingHibpRangeHandler : DelegatingHandler
{
    // 1 MiB: real HIBP range responses are ~80-105 KB with padding, so this leaves ~10x headroom.
    // Keep in sync with HibpRangeSuffixMatcher.MaxResponseChars (same limit, measured in chars).
    internal const int MaxResponseBodyBytes = 1024 * 1024;

    private readonly IFusionCache _cache;
    private readonly string _keyPrefix;
    private readonly HibpRangeCacheMetrics? _metrics;

    public CachingHibpRangeHandler(
        IFusionCacheProvider cacheProvider,
        IOptions<HibpRangeCacheOptions>? options = null,
        HibpRangeCacheMetrics? metrics = null)
    {
        ArgumentNullException.ThrowIfNull(cacheProvider);
        _cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        _keyPrefix = options?.Value.KeyPrefix ?? HibpRangeCacheOptions.DefaultKeyPrefix;
        _metrics = metrics;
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

        string cacheKey = $"{_keyPrefix}{request.RequestUri.AbsoluteUri}|{GetAddPaddingValue(request)}";

        HibpRangeCacheEntry? cached = await _cache
            .GetOrDefaultAsync<HibpRangeCacheEntry?>(
                cacheKey,
                defaultValue: null,
                options: null,
                token: cancellationToken)
            .ConfigureAwait(false);

        if (cached is not null)
        {
            if (!string.IsNullOrEmpty(cached.ETag))
            {
                request.Headers.TryAddWithoutValidation(HibpHeaderNames.IfNoneMatch, cached.ETag);
            }

            if (cached.LastModified is { } lastModified)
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
        catch (HttpRequestException) when (cached is not null)
        {
            // HIBP is unreachable but a cached range exists for this key: serve it
            // instead of failing the screening. The entry is left untouched, so the
            // next request still tries to revalidate.
            _metrics?.Record(HibpRangeCacheOutcome.Stale, cached.Body.Length);

            return new(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(cached.Body)
            };
        }

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            // A 304 is only expected when we sent conditional headers from a cached entry.
            // Without a cached body we cannot synthesize a 200 response, so pass it through
            // for the caller to handle as an unsuccessful response.
            if (cached is null)
            {
                _metrics?.Record(HibpRangeCacheOutcome.Bypass);
                return response;
            }

            _metrics?.Record(HibpRangeCacheOutcome.Revalidated, cached.Body.Length);

            // We are replacing this response with a synthetic 200, so the caller will
            // never dispose the original response.
            response.Dispose();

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

            if (responseEtag is not null || responseLastModified is not null)
            {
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
            }
            else
            {
                await _cache.RemoveAsync(
                    cacheKey,
                    options: null,
                    token: cancellationToken)
                    .ConfigureAwait(false);

                _metrics?.Record(HibpRangeCacheOutcome.NotCacheable);
            }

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

    private static string GetAddPaddingValue(HttpRequestMessage request) =>
        request.Headers.TryGetValues(HibpHeaderNames.AddPadding, out IEnumerable<string>? values)
            ? string.Join(",", values)
            : "false";
}
