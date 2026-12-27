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
    // 1 MiB (~10x padded HIBP responses). Keep in sync with HibpRangeSuffixMatcher.MaxResponseChars
    // (enforced by ResponseSizeLimitContractTests).
    internal const int MaxResponseBodyBytes = 1024 * 1024;

    // Cap untrusted L2 ETag metadata before forwarding it as a conditional header.
    private const int MaxETagLength = 1024;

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
        if (fresh is not null)
        {
            if (TryGetValidatedCachedBody(fresh, request.RequestUri, out int freshBodyLength))
            {
                _metrics?.Record(HibpRangeCacheOutcome.Hit, freshBodyLength);
                return CreateCachedOkResponse(fresh.Body);
            }

            // Shared cache entries are untrusted: discard invalid ones instead of serving them
            // or using them for stale fallback. Do not fall back to the stale path when the
            // current fresh entry is invalid.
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
                && !TryGetValidatedCachedBody(cached, request.RequestUri, out cachedBodyLength))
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
            // HIBP unreachable with a cached body: serve stale and leave the entry untouched
            // so the next request still fetches or revalidates.
            return ServeStaleResponse(cached!.Body, cachedBodyLength, ex);
        }

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            // A 304 is only usable when we sent conditional headers from a cached entry.
            if (cached is null || !hasConditionalMetadata)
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

            _metrics?.Record(HibpRangeCacheOutcome.Revalidated, cachedBodyLength);
            return CreateCachedOkResponse(cached.Body);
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
                // Transport failed after headers (e.g. body-read reset): serve the retained cached body.
                return ServeStaleResponse(cached!.Body, cachedBodyLength, ex);
            }

            // Cache only valid range bodies; empty/malformed bodies must not replay as cached responses.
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
        byte[] storedBody,
        int decompressedLength,
        Exception exception)
    {
        _logger?.LogWarning(
            exception,
            "HIBP range request failed; serving the stale cached response.");

        _metrics?.Record(HibpRangeCacheOutcome.Stale, decompressedLength);
        return CreateCachedOkResponse(storedBody);
    }

    private static HttpResponseMessage CreateCachedOkResponse(byte[] storedBody)
    {
        HttpContent content = HibpRangeCacheCompression.IsCompressed(storedBody)
            ? new StreamContent(HibpRangeCacheCompression.OpenGZipDecompressedStream(storedBody))
            : new ByteArrayContent(storedBody);

        return new(HttpStatusCode.OK)
        {
            Content = content
        };
    }

    /// <summary>
    /// Validates an L1/L2 entry and returns the length of its decompressed, plausible body.
    /// </summary>
    private bool TryGetValidatedCachedBody(
        HibpRangeCacheEntry entry,
        Uri requestUri,
        out int decompressedLength)
    {
        decompressedLength = 0;
        if (entry.Body is not { Length: > 0 } storedBody
            || storedBody.Length > MaxResponseBodyBytes
            || !HasValidConditionalMetadata(entry)
            || !TryGetExpectedHashSuffixLength(requestUri, out int expectedSuffixLength))
        {
            return false;
        }

        if (HibpRangeCacheCompression.IsCompressed(storedBody))
        {
            try
            {
                int originalLength = HibpRangeCacheCompression.GetOriginalLength(storedBody);
                using Stream stream = HibpRangeCacheCompression.OpenGZipDecompressedStream(storedBody);
                if (originalLength <= 0
                    || !HibpRangeResponseValidator.IsCacheableBody(
                        stream,
                        expectedSuffixLength,
                        originalLength))
                {
                    _logger?.LogWarning("Ignoring malformed cached HIBP range response.");
                    return false;
                }

                decompressedLength = originalLength;
                return true;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException)
            {
                _logger?.LogWarning(ex, "Ignoring invalid cached HIBP range response.");
                return false;
            }
        }

        if (!HibpRangeResponseValidator.IsCacheableBody(storedBody, expectedSuffixLength))
        {
            _logger?.LogWarning("Ignoring malformed cached HIBP range response.");
            return false;
        }

        decompressedLength = storedBody.Length;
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
    /// Derives the expected suffix length from the range URI (path prefix and <c>mode=ntlm</c>).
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
