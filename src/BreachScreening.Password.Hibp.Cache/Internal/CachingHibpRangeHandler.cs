using System.Net;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Internal;

internal sealed class CachingHibpRangeHandler : DelegatingHandler
{
    private readonly IFusionCache _cache;
    private readonly string _keyPrefix;

    public CachingHibpRangeHandler(
        IFusionCacheProvider cacheProvider,
        IOptions<HibpRangeCacheOptions>? options = null)
    {
        ArgumentNullException.ThrowIfNull(cacheProvider);
        _cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        _keyPrefix = options?.Value.KeyPrefix ?? HibpRangeCacheOptions.DefaultKeyPrefix;
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (request.Method != HttpMethod.Get || request.RequestUri is null)
        {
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

        HttpResponseMessage response = await base
            .SendAsync(request, cancellationToken)
            .ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            // A 304 is only expected when we sent conditional headers from a cached entry.
            // Without a cached body we cannot synthesize a 200 response, so pass it through
            // for the caller to handle as an unsuccessful response.
            if (cached is null)
            {
                return response;
            }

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
            return response;
        }

        try
        {
            string? responseEtag = response.Headers.ETag?.ToString();
            DateTimeOffset? responseLastModified = response.Content.Headers.LastModified;

            byte[] body = await response.Content
                .ReadAsByteArrayAsync(cancellationToken)
                .ConfigureAwait(false);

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
            }
            else
            {
                await _cache.RemoveAsync(
                    cacheKey,
                    options: null,
                    token: cancellationToken)
                    .ConfigureAwait(false);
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
