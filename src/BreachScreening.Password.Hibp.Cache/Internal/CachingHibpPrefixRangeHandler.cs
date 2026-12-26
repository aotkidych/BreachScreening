using System.Buffers;
using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// Caches HIBP prefix-range responses keyed by the range request URI (hash prefix) and Add-Padding value.
/// </summary>
internal sealed class CachingHibpPrefixRangeHandler : DelegatingHandler
{
    // 1 MiB: ~10x headroom over padded HIBP responses (~69-105 KB).
    // Keep in sync with HibpRangeSuffixMatcher.MaxResponseChars; enforced by ResponseSizeLimitContractTests.
    internal const int MaxResponseBodyBytes = 1024 * 1024;

    // Bounds metadata read from untrusted L2 entries before it is forwarded as a conditional header.
    private const int MaxETagLength = 1024;

    private readonly IFusionCache _cache;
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

        byte[] cachedBody = [];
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

            if (fresh is not null
                && TryGetValidatedCachedBody(fresh, request.RequestUri, out byte[] freshBody))
            {
                _metrics?.Record(HibpRangeCacheOutcome.Hit, freshBody.Length);
                return CreateCachedOkResponse(freshBody);
            }

            // Shared (L2) caches are outside our trust boundary: discard invalid entries as
            // misses rather than trusting their body or using them for stale fallback.
            if (!TryGetValidatedCachedBody(cached, request.RequestUri, out cachedBody))
            {
                cached = null;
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
        catch (Exception ex) when (cached is not null
            && !cancellationToken.IsCancellationRequested
            && ex is HttpRequestException or IOException)
        {
            // HIBP is unreachable but a cached range exists for this key: serve it
            // instead of failing the screening. The entry is left untouched, so the
            // next request still tries to fetch or revalidate.
            return ServeStaleResponse(cachedBody, ex);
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
            // and fail-safe retention windows restart from this revalidation, but only if no
            // concurrent request already refreshed or evicted the entry in the meantime.
            response.Dispose();

            HibpRangeCacheEntry? current = await _cache
                .GetOrDefaultAsync<HibpRangeCacheEntry?>(
                    cacheKey,
                    defaultValue: null,
                    options: null,
                    token: cancellationToken)
                .ConfigureAwait(false);
            if (HasSameCacheValue(cached, current))
            {
                await _cache.SetAsync(
                    cacheKey,
                    cached,
                    options: null,
                    tags: null,
                    token: cancellationToken)
                    .ConfigureAwait(false);
            }

            _metrics?.Record(HibpRangeCacheOutcome.Revalidated, cachedBody.Length);
            return CreateCachedOkResponse(cachedBody);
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
                responseTooLarge = true;
                throw new HttpRequestException(
                    $"The HIBP range response exceeded the maximum supported size of {MaxResponseBodyBytes} bytes.");
            }

            byte[] body;
            try
            {
                await using Stream contentStream = await response.Content
                    .ReadAsStreamAsync(cancellationToken)
                    .ConfigureAwait(false);
                int initialCapacity = contentLength is > 0 ? (int)contentLength.Value : 0;
                using var buffer = new MemoryStream(initialCapacity);
                byte[] chunk = ArrayPool<byte>.Shared.Rent(16 * 1024);
                try
                {
                    int total = 0;
                    int read;
                    while ((read = await contentStream
                        .ReadAsync(chunk, cancellationToken)
                        .ConfigureAwait(false)) > 0)
                    {
                        total += read;
                        if (total > MaxResponseBodyBytes)
                        {
                            responseTooLarge = true;
                            throw new HttpRequestException(
                                $"The HIBP range response exceeded the maximum supported size of {MaxResponseBodyBytes} bytes.");
                        }

                        buffer.Write(chunk, 0, read);
                    }

                    body = buffer.ToArray();
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(chunk);
                }
            }
            catch (Exception ex) when (cached is not null
                && !responseTooLarge
                && !cancellationToken.IsCancellationRequested
                && ex is HttpRequestException or IOException)
            {
                // The transport failed after response headers were received (for example a
                // connection reset while reading the body): serve the retained cached body.
                return ServeStaleResponse(cachedBody, ex);
            }

            // Cache only valid range bodies; an empty/malformed body would otherwise be
            // re-served as invalid_response on later hits for the whole Duration.
            if (!TryGetExpectedHashSuffixLength(request.RequestUri, out int expectedSuffixLength)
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
        byte[] cachedBody,
        Exception exception)
    {
        _logger?.LogWarning(
            exception,
            "HIBP range request failed; serving the stale cached response.");

        _metrics?.Record(HibpRangeCacheOutcome.Stale, cachedBody.Length);
        return CreateCachedOkResponse(cachedBody);
    }

    private static HttpResponseMessage CreateCachedOkResponse(byte[] body) =>
        new(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(body)
        };

    /// <summary>
    /// Validates a cached entry read from L1/L2 (which may have been written by an untrusted or
    /// corrupted shared cache) and returns its decompressed, plausible range body.
    /// </summary>
    private bool TryGetValidatedCachedBody(
        HibpRangeCacheEntry entry,
        Uri requestUri,
        out byte[] body)
    {
        body = [];
        if (entry.Body is not { Length: > 0 } storedBody
            || storedBody.Length > MaxResponseBodyBytes
            || !HasValidConditionalMetadata(entry)
            || !TryGetExpectedHashSuffixLength(requestUri, out int expectedSuffixLength))
        {
            return false;
        }

        byte[] rawBody;
        try
        {
            rawBody = HibpRangeCacheCompression.Decompress(storedBody);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            _logger?.LogWarning(ex, "Ignoring invalid cached HIBP range response.");
            return false;
        }

        if (rawBody.Length == 0
            || rawBody.Length > MaxResponseBodyBytes
            || !HibpRangeResponseValidator.IsCacheableBody(rawBody, expectedSuffixLength))
        {
            _logger?.LogWarning("Ignoring malformed cached HIBP range response.");
            return false;
        }

        body = rawBody;
        return true;
    }

    private static bool HasConditionalMetadata(HibpRangeCacheEntry entry) =>
        !string.IsNullOrEmpty(entry.ETag) || entry.LastModified is not null;

    private static bool HasValidConditionalMetadata(HibpRangeCacheEntry entry) =>
        string.IsNullOrEmpty(entry.ETag)
        || (entry.ETag.Length <= MaxETagLength
            && EntityTagHeaderValue.TryParse(entry.ETag, out _));

    private static bool HasSameCacheValue(
        HibpRangeCacheEntry expected,
        HibpRangeCacheEntry? actual)
    {
        if (actual is null
            || expected.Body is null
            || actual.Body is null
            || expected.LastModified != actual.LastModified
            || !string.Equals(expected.ETag, actual.ETag, StringComparison.Ordinal))
        {
            return false;
        }

        return expected.Body.AsSpan().SequenceEqual(actual.Body);
    }

    /// <summary>
    /// Derives the expected HIBP hash-suffix length from the range request URI (path prefix and
    /// <c>mode=ntlm</c> query), matching <c>HibpRangeUriBuilder</c> and the range parser.
    /// </summary>
    private static bool TryGetExpectedHashSuffixLength(Uri requestUri, out int suffixLength)
    {
        suffixLength = 0;

        int hashHexLength;
        if (requestUri.Query.Length == 0)
        {
            hashHexLength = 40;
        }
        else if (string.Equals(requestUri.Query, "?mode=ntlm", StringComparison.OrdinalIgnoreCase))
        {
            hashHexLength = 32;
        }
        else
        {
            return false;
        }

        string path = requestUri.AbsolutePath;
        int lastSlash = path.LastIndexOf('/');
        ReadOnlySpan<char> prefix = lastSlash >= 0
            ? path.AsSpan(lastSlash + 1)
            : path.AsSpan();
        if (prefix.IsEmpty || prefix.Length >= hashHexLength)
        {
            return false;
        }

        foreach (char character in prefix)
        {
            if (!Uri.IsHexDigit(character))
            {
                return false;
            }
        }

        suffixLength = hashHexLength - prefix.Length;
        return true;
    }

    private static string GetAddPaddingValue(HttpRequestMessage request) =>
        request.Headers.TryGetValues(HibpHeaderNames.AddPadding, out IEnumerable<string>? values)
            ? string.Join(",", values)
            : "false";
}
