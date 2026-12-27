using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IO;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// Caches HIBP prefix-range responses keyed by the range request URI (hash prefix) and Add-Padding value.
/// </summary>
internal sealed class CachingHibpPrefixRangeHandler : DelegatingHandler
{
    // 1 MiB (~10x padded HIBP responses). Keep in sync with HibpRangeSuffixMatcher.MaxResponseChars
    // (enforced by ResponseSizeLimitContractTests).
    internal const int MaxResponseBodyBytes = 1024 * 1024;

    private readonly IFusionCache _cache;
    private readonly FusionCacheEntryOptions _freshOnlyReadOptions;
    private readonly string _keyPrefix;
    private readonly HibpRangeCacheCompressionSettings _compressionSettings;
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
        _freshOnlyReadOptions = _cache.CreateEntryOptions(
            static options => options.AllowStaleOnReadOnly = false);

        HibpRangeCacheOptions? cacheOptions = options?.Value;
        _keyPrefix = cacheOptions?.KeyPrefix ?? HibpRangeCacheOptions.DefaultKeyPrefix;
        _compressionSettings = HibpRangeCacheCompressionSettings.FromOptions(cacheOptions);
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

        // Key by request URI (prefix only, never password/full hash) plus Add-Padding value.
        string cacheKey = $"{_keyPrefix}{request.RequestUri.AbsoluteUri}|{GetAddPaddingValue(request)}";

        // Read the fresh path first so the common cached-hit case needs only one lookup.
        HibpRangeCacheEntry? fresh = await _cache
            .GetOrDefaultAsync<HibpRangeCacheEntry?>(
                cacheKey,
                defaultValue: null,
                options: _freshOnlyReadOptions,
                token: cancellationToken)
            .ConfigureAwait(false);

        HibpRangeCacheEntry? cached = null;
        int cachedBodyLength = 0;
        RecyclableMemoryStream? cachedBodyStream = null;
        if (fresh is not null)
        {
            if (HibpRangeCacheEntryValidator.TryValidate(
                fresh,
                request.RequestUri,
                _logger,
                out int freshBodyLength,
                out RecyclableMemoryStream? freshBodyStream))
            {
                _metrics?.Record(HibpRangeCacheOutcome.Hit, freshBodyLength);
                return CreateCachedOkResponse(fresh.Body, freshBodyStream);
            }

            // Invalid fresh entry: ignore it without stale fallback. Leave it in place to
            // avoid racing a concurrent valid write; the next cacheable 200 overwrites it.
        }
        else
        {
            // Fresh lookup missed (absent or stale); fetch any stale entry for conditional
            // revalidation or transport-failure fallback.
            cached = await _cache
                .GetOrDefaultAsync<HibpRangeCacheEntry?>(
                    cacheKey,
                    defaultValue: null,
                    options: null,
                    token: cancellationToken)
                .ConfigureAwait(false);

            if (cached is not null
                && !HibpRangeCacheEntryValidator.TryValidate(
                    cached,
                    request.RequestUri,
                    _logger,
                    out cachedBodyLength,
                    out cachedBodyStream))
            {
                cached = null;
            }
        }

        using RecyclableStreamLease? cachedBodyLease =
            cachedBodyStream is null ? null : new RecyclableStreamLease(cachedBodyStream);

        if (cached is not null && HibpRangeCacheEntryValidator.HasConditionalMetadata(cached))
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
        catch (Exception ex) when (cached is not null
            && !cancellationToken.IsCancellationRequested
            && ex is HttpRequestException or IOException)
        {
            // HIBP unreachable with a cached body: serve stale and leave the entry untouched
            // so the next request still fetches or revalidates.
            return ServeStaleResponse(
                cached!.Body,
                cachedBodyLease?.Take(),
                cachedBodyLength,
                ex);
        }

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            // A 304 is only usable when we sent conditional headers from a cached entry.
            if (cached is null || !HibpRangeCacheEntryValidator.HasConditionalMetadata(cached))
            {
                _metrics?.Record(HibpRangeCacheOutcome.Bypass);
                return response;
            }

            // Restart freshness/fail-safe windows unless a concurrent request refreshed or evicted the entry.
            response.Dispose();

            HibpRangeCacheEntry? current = await _cache
                .GetOrDefaultAsync<HibpRangeCacheEntry?>(
                    cacheKey,
                    defaultValue: null,
                    options: null,
                    token: cancellationToken)
                .ConfigureAwait(false);
            if (HibpRangeCacheEntryValidator.HasSameValue(cached, current))
            {
                await _cache.SetAsync(
                    cacheKey,
                    cached,
                    options: null,
                    tags: null,
                    token: cancellationToken)
                    .ConfigureAwait(false);
            }

            _metrics?.Record(HibpRangeCacheOutcome.Revalidated, cachedBodyLength);
            return CreateCachedOkResponse(cached.Body, cachedBodyLease?.Take());
        }

        if (response.StatusCode != HttpStatusCode.OK)
        {
            _metrics?.Record(HibpRangeCacheOutcome.Bypass);
            return response;
        }

        var responseTooLarge = false;
        try
        {
            string? responseEtag = response.Headers.ETag?.ToString();
            DateTimeOffset? responseLastModified = response.Content.Headers.LastModified;

            long? contentLength = response.Content.Headers.ContentLength;
            if (contentLength is > MaxResponseBodyBytes)
            {
                throw new HttpRequestException(
                    $"The HIBP range response exceeded the maximum supported size of {MaxResponseBodyBytes} bytes.");
            }

            byte[]? body;
            try
            {
                await using Stream contentStream = await response.Content
                    .ReadAsStreamAsync(cancellationToken)
                    .ConfigureAwait(false);
                body = await HibpRangeResponseBodyReader
                    .ReadAsync(contentStream, contentLength, cancellationToken)
                    .ConfigureAwait(false);
                if (body is null)
                {
                    responseTooLarge = true;
                    throw new HttpRequestException(
                        $"The HIBP range response exceeded the maximum supported size of {MaxResponseBodyBytes} bytes.");
                }
            }
            catch (Exception ex) when (cached is not null
                && !responseTooLarge
                && !cancellationToken.IsCancellationRequested
                && ex is HttpRequestException or IOException)
            {
                // Transport failed after headers (e.g. body-read reset): serve the retained cached body.
                return ServeStaleResponse(
                    cached!.Body,
                    cachedBodyLease?.Take(),
                    cachedBodyLength,
                    ex);
            }

            // Cache only valid range bodies; empty/malformed bodies must not replay as cached responses.
            if (!HibpRangeCacheEntryValidator.TryGetExpectedHashSuffixLength(
                request.RequestUri,
                out int expectedSuffixLength)
                || !HibpRangeResponseValidator.IsCacheableBody(body, expectedSuffixLength))
            {
                _metrics?.Record(HibpRangeCacheOutcome.Bypass);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(body)
                };
            }

            byte[] storedBody = HibpRangeCacheCompression.Compress(
                body, _compressionSettings);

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

    private HttpResponseMessage ServeStaleResponse(
        byte[] storedBody,
        RecyclableMemoryStream? decompressedBody,
        int decompressedLength,
        Exception exception)
    {
        _logger?.LogWarning(
            exception,
            "HIBP range request failed; serving the stale cached response.");

        _metrics?.Record(HibpRangeCacheOutcome.Stale, decompressedLength);
        return CreateCachedOkResponse(storedBody, decompressedBody);
    }

    private static HttpResponseMessage CreateCachedOkResponse(
        byte[] storedBody,
        RecyclableMemoryStream? decompressedBody = null)
    {
        HttpContent content;
        if (decompressedBody is not null)
        {
            content = new StreamContent(decompressedBody);
        }
        else if (HibpRangeCacheCompression.IsCompressed(storedBody))
        {
            content = new StreamContent(HibpRangeCacheCompression.OpenGZipDecompressedStream(storedBody));
        }
        else
        {
            content = new ByteArrayContent(storedBody);
        }

        return new(HttpStatusCode.OK)
        {
            Content = content
        };
    }

    private static string GetAddPaddingValue(HttpRequestMessage request) =>
        request.Headers.TryGetValues(HibpHeaderNames.AddPadding, out IEnumerable<string>? values)
            ? string.Join(",", values)
            : "false";
}
