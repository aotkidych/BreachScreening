using System.IO.Compression;
using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// Caches HIBP prefix-range responses keyed by the range request URI (hash prefix) and Add-Padding value.
/// </summary>
internal sealed class CachingHibpPrefixRangeHandler : DelegatingHandler
{
    // 1 MiB: real HIBP range responses are ~69-105 KB with padding (recorded fixtures:
    // ~82 KB SHA-1, ~69 KB NTLM), so this leaves ~10x headroom.
    // Keep in sync with HibpRangeSuffixMatcher.MaxResponseChars (same limit, measured in chars).
    // ResponseSizeLimitContractTests enforces equality.
    internal const int MaxResponseBodyBytes = 1024 * 1024;

    private readonly IFusionCache _cache;
    private readonly string _keyPrefix;
    private readonly HibpRangeCacheCompressionSettings _compression;
    private readonly HibpRangeCacheMetrics? _metrics;
    private readonly ILogger<CachingHibpPrefixRangeHandler>? _logger;

    public CachingHibpPrefixRangeHandler(
        IFusionCacheProvider cacheProvider,
        IOptions<HibpRangeCacheOptions>? options = null,
        HibpRangeCacheMetrics? metrics = null,
        ILogger<CachingHibpPrefixRangeHandler>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(cacheProvider);
        _cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);

        HibpRangeCacheOptions? cacheOptions = options?.Value;
        _keyPrefix = cacheOptions?.KeyPrefix ?? HibpRangeCacheOptions.DefaultKeyPrefix;
        _compression = HibpRangeCacheCompressionSettings.FromOptions(cacheOptions);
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

        if (cached is not null)
        {
            // Serve any fresh entry directly, including entries with conditional metadata.
            // Revalidation (conditional GET) only happens once the entry has outlived Duration.
            HibpRangeCacheEntry? fresh = await _cache
                .GetOrDefaultAsync<HibpRangeCacheEntry?>(
                    cacheKey,
                    defaultValue: null,
                    options: new FusionCacheEntryOptions { AllowStaleOnReadOnly = false },
                    token: cancellationToken)
                .ConfigureAwait(false);

            if (fresh is not null)
            {
                long originalLength = HibpRangeCacheCompression.GetOriginalLength(fresh.Body);
                _metrics?.Record(HibpRangeCacheOutcome.Hit, originalLength);
                HttpContent content;
                if (HibpRangeCacheCompression.IsCompressed(fresh.Body))
                {
                    var compressedStream = new MemoryStream(fresh.Body, writable: false);
                    content = new StreamContent(
                        new GZipStream(compressedStream, CompressionMode.Decompress));
                }
                else
                {
                    content = new ByteArrayContent(fresh.Body);
                }

                return new(HttpStatusCode.OK)
                {
                    Content = content
                };
            }
        }

        bool hasConditionalMetadata = cached is not null && HasConditionalMetadata(cached);
        if (hasConditionalMetadata)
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
            long originalLength = HibpRangeCacheCompression.GetOriginalLength(cached.Body);
            _metrics?.Record(HibpRangeCacheOutcome.Stale, originalLength);
            HttpContent content;
            if (HibpRangeCacheCompression.IsCompressed(cached.Body))
            {
                var compressedStream = new MemoryStream(cached.Body, writable: false);
                content = new StreamContent(
                    new GZipStream(compressedStream, CompressionMode.Decompress));
            }
            else
            {
                content = new ByteArrayContent(cached.Body);
            }

            return new(HttpStatusCode.OK)
            {
                Content = content
            };
        }

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            // A 304 is only expected when we sent conditional headers from a cached entry.
            // Without a cached body or conditional metadata we cannot synthesize a 200 response, so
            // pass it through for the caller to handle as an unsuccessful response.
            if (cached is null || !hasConditionalMetadata)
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

            long originalLength = HibpRangeCacheCompression.GetOriginalLength(cached.Body);
            _metrics?.Record(HibpRangeCacheOutcome.Revalidated, originalLength);
            HttpContent content;
            if (HibpRangeCacheCompression.IsCompressed(cached.Body))
            {
                var compressedStream = new MemoryStream(cached.Body, writable: false);
                content = new StreamContent(
                    new GZipStream(compressedStream, CompressionMode.Decompress));
            }
            else
            {
                content = new ByteArrayContent(cached.Body);
            }

            return new(HttpStatusCode.OK)
            {
                Content = content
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

            byte[] storedBody = HibpRangeCacheCompression.Compress(body, _compression);

            await _cache.SetAsync(
                cacheKey,
                new HibpRangeCacheEntry
                {
                    Body = storedBody,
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

    private static bool HasConditionalMetadata(HibpRangeCacheEntry entry) =>
        !string.IsNullOrEmpty(entry.ETag) || entry.LastModified is not null;

    private static string GetAddPaddingValue(HttpRequestMessage request) =>
        request.Headers.TryGetValues(HibpHeaderNames.AddPadding, out IEnumerable<string>? values)
            ? string.Join(",", values)
            : "false";
}
