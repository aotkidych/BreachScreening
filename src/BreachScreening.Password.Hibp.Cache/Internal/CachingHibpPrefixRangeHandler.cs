using System.Buffers;
using System.Net;
using System.Net.Http.Headers;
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
        RecyclableMemoryStream? cachedBodyStream = null;
        if (fresh is not null)
        {
            if (TryGetValidatedCachedBody(
                fresh,
                request.RequestUri,
                keepDecompressedStream: true,
                out int freshBodyLength,
                out RecyclableMemoryStream? freshBodyStream))
            {
                _metrics?.Record(HibpRangeCacheOutcome.Hit, freshBodyLength);
                return CreateCachedOkResponse(fresh.Body, freshBodyStream);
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
                && !TryGetValidatedCachedBody(
                    cached,
                    request.RequestUri,
                    keepDecompressedStream: true,
                    out cachedBodyLength,
                    out cachedBodyStream))
            {
                cached = null;
            }
        }

        using PooledBodyLease? cachedBodyLease =
            cachedBodyStream is null ? null : new PooledBodyLease(cachedBodyStream);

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
            return ServeStaleResponse(
                cached!.Body,
                cachedBodyLease?.Take(),
                cachedBodyLength,
                ex);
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
                body = contentLength is > 0
                    ? await ReadKnownLengthBodyAsync(
                        contentStream,
                        (int)contentLength.Value,
                        cancellationToken).ConfigureAwait(false)
                    : await ReadUnknownLengthBodyAsync(contentStream, cancellationToken).ConfigureAwait(false);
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

    private static async Task<byte[]?> ReadKnownLengthBodyAsync(
        Stream contentStream,
        int contentLength,
        CancellationToken cancellationToken)
    {
        byte[] body = new byte[contentLength];
        int total = 0;
        while (total < body.Length)
        {
            int read = await contentStream
                .ReadAsync(body.AsMemory(total), cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                Array.Resize(ref body, total);
                return body;
            }

            total += read;
        }

        byte[] extra = new byte[1];
        if (await contentStream
            .ReadAsync(extra.AsMemory(), cancellationToken)
            .ConfigureAwait(false) > 0)
        {
            throw new InvalidDataException(
                "The HIBP range response exceeded its declared Content-Length.");
        }

        return body;
    }

    private static async Task<byte[]?> ReadUnknownLengthBodyAsync(
        Stream contentStream,
        CancellationToken cancellationToken)
    {
        using RecyclableMemoryStream buffer = HibpRangeCacheCompression.GetBodyStream();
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
                    return null;
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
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

    private sealed class PooledBodyLease(RecyclableMemoryStream? stream) : IDisposable
    {
        private RecyclableMemoryStream? _stream = stream;

        public RecyclableMemoryStream? Take()
        {
            RecyclableMemoryStream? stream = _stream;
            _stream = null;
            return stream;
        }

        public void Dispose()
        {
            _stream?.Dispose();
            _stream = null;
        }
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

    /// <summary>
    /// Validates an L1/L2 entry and returns the length of its decompressed, plausible body.
    /// </summary>
    private bool TryGetValidatedCachedBody(
        HibpRangeCacheEntry entry,
        Uri requestUri,
        bool keepDecompressedStream,
        out int decompressedLength,
        out RecyclableMemoryStream? decompressedStream)
    {
        decompressedLength = 0;
        decompressedStream = null;
        if (entry.Body is not { Length: > 0 } storedBody
            || storedBody.Length > MaxResponseBodyBytes
            || !HasValidConditionalMetadata(entry)
            || !TryGetExpectedHashSuffixLength(requestUri, out int expectedSuffixLength))
        {
            return false;
        }

        if (HibpRangeCacheCompression.IsCompressed(storedBody))
        {
            RecyclableMemoryStream? retained = null;
            try
            {
                int originalLength = HibpRangeCacheCompression.GetOriginalLength(storedBody);
                if (originalLength <= 0)
                {
                    _logger?.LogWarning("Ignoring malformed cached HIBP range response.");
                    return false;
                }

                if (keepDecompressedStream)
                {
                    retained = HibpRangeCacheCompression.DecompressToStream(storedBody);
                    if (!HibpRangeResponseValidator.IsCacheableBody(
                        retained,
                        expectedSuffixLength,
                        originalLength))
                    {
                        _logger?.LogWarning("Ignoring malformed cached HIBP range response.");
                        return false;
                    }

                    retained.Position = 0;
                    decompressedStream = retained;
                    retained = null;
                }
                else
                {
                    using Stream stream = HibpRangeCacheCompression.OpenGZipDecompressedStream(storedBody);
                    if (!HibpRangeResponseValidator.IsCacheableBody(
                        stream,
                        expectedSuffixLength,
                        originalLength))
                    {
                        _logger?.LogWarning("Ignoring malformed cached HIBP range response.");
                        return false;
                    }
                }

                decompressedLength = originalLength;
                return true;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException)
            {
                _logger?.LogWarning(ex, "Ignoring invalid cached HIBP range response.");
                return false;
            }
            finally
            {
                retained?.Dispose();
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
