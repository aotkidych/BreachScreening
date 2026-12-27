using System.Diagnostics;
using BreachScreening.Password.Hibp.Internal.PasswordHashing;
using BreachScreening.Password.Hibp.Internal.RateLimiting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpPasswordScreeningService : IPasswordScreeningProvider
{
    private readonly HttpClient _httpClient;
    private readonly HibpPasswordScreeningOptions _options;
    private readonly HibpPasswordScreeningMetrics _metrics;
    private readonly ILogger<HibpPasswordScreeningService> _logger;
    private readonly IHibpPasswordHasher _hasher;
    private readonly HibpRangeUriBuilder _rangeUriBuilder;
    private readonly HibpRangeSuffixMatcher _suffixMatcher = new();

    public HibpPasswordScreeningService(
        HttpClient httpClient,
        HibpPasswordScreeningOptions options,
        HibpPasswordScreeningMetrics metrics,
        ILogger<HibpPasswordScreeningService>? logger = null)
        : this(httpClient, options, metrics, logger, validateOptions: true)
    {
    }

    internal HibpPasswordScreeningService(
        HttpClient httpClient,
        HibpPasswordScreeningOptions options,
        HibpPasswordScreeningMetrics metrics,
        ILogger<HibpPasswordScreeningService>? logger,
        bool validateOptions)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(metrics);
        if (validateOptions)
        {
            HibpPasswordScreeningOptionsValidator.Validate(options);
        }

        _httpClient = httpClient;
        _options = options;
        _metrics = metrics;
        _logger = logger ?? NullLogger<HibpPasswordScreeningService>.Instance;
        _hasher = HibpPasswordHasherFactory.Create(options.HashAlgorithm);
        _rangeUriBuilder = new HibpRangeUriBuilder(options);
    }

    public Task<PasswordScreeningResult> ScreenAsync(
        PasswordScreeningContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);

        long startTimestamp = Stopwatch.GetTimestamp();

        string hashHex = _hasher.ComputeHashHex(context.Password);

        return ScreenHashHexAsync(hashHex, startTimestamp, cancellationToken);
    }

    private async Task<PasswordScreeningResult> ScreenHashHexAsync(
        string hashHex,
        long startTimestamp,
        CancellationToken cancellationToken)
    {
        int prefixLength = _options.PrefixLength;
        string prefix = hashHex[..prefixLength];
        string suffix = hashHex[prefixLength..];

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken);
        if (_options.Timeout != Timeout.InfiniteTimeSpan)
        {
            timeoutCts.CancelAfter(_options.Timeout);
        }

        CancellationToken requestToken = timeoutCts.Token;
        PasswordScreeningResult result;

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, _rangeUriBuilder.Build(prefix));

            request.Headers.TryAddWithoutValidation(HibpHeaderNames.UserAgent, _options.UserAgent);
            if (_options.AddPadding)
            {
                request.Headers.Add(HibpHeaderNames.AddPadding, "true");
            }

            using var response = await _httpClient
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, requestToken)
                .ConfigureAwait(false);

            if (HibpRateLimitMarker.IsRateLimitedRequest(response))
            {
                result = PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.RateLimited);
            }
            else if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "HIBP returned unsuccessful HTTP status {StatusCode}.",
                    (int)response.StatusCode);
                result = PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable);
            }
            else
            {
                await using var stream = await response.Content
                    .ReadAsStreamAsync(requestToken)
                    .ConfigureAwait(false);

                result = await _suffixMatcher
                    .MatchAsync(stream, suffix, requestToken)
                    .ConfigureAwait(false);

                if (result.Status == PasswordScreeningStatus.NotVerified)
                {
                    _logger.LogWarning("HIBP returned an invalid response.");
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Timed out (not caller-cancelled).
            _logger.LogWarning(
                "HIBP screening timed out after {Timeout}.",
                _options.Timeout);
            result = PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Timeout);
        }
        catch (OperationCanceledException ex) when (cancellationToken.IsCancellationRequested)
        {
            _logger.LogDebug("HIBP screening was canceled by the caller.");
            if (ex.CancellationToken == cancellationToken)
            {
                throw;
            }

            // Surface the caller's token instead of HttpClient's linked token.
            throw new OperationCanceledException(ex.Message, ex, cancellationToken);
        }
        catch (Exception ex) when (cancellationToken.IsCancellationRequested
            && ex is HttpRequestException or IOException or InvalidDataException or TimeoutException)
        {
            _logger.LogDebug("HIBP screening was canceled by the caller.");
            throw new OperationCanceledException(ex.Message, ex, cancellationToken);
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(ex, "HIBP screening request failed.");
            result = PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable);
        }
        catch (IOException ex)
        {
            _logger.LogWarning(ex, "Reading the HIBP response failed.");
            result = PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable);
        }
        catch (InvalidDataException ex)
        {
            _logger.LogWarning(ex, "Reading the HIBP response failed.");
            result = PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable);
        }
        catch (TimeoutException ex)
        {
            _logger.LogWarning(ex, "HIBP screening timed out.");
            result = PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Timeout);
        }
        catch (Exception ex)
        {
            // Optional host mapper; null/whitespace means unmapped, so rethrow.
            string? failureReason = _options.ExceptionFailureReasonMapper?.Invoke(ex);
            if (string.IsNullOrWhiteSpace(failureReason))
            {
                throw;
            }

            if (cancellationToken.IsCancellationRequested)
            {
                _logger.LogDebug("HIBP screening was canceled by the caller.");
                throw new OperationCanceledException(ex.Message, ex, cancellationToken);
            }

            _logger.LogWarning(
                ex,
                "HIBP screening failed and was mapped to {FailureReason} by the configured exception mapper.",
                failureReason);

            result = PasswordScreeningResult.NotVerified(failureReason);
        }

        TimeSpan elapsed = Stopwatch.GetElapsedTime(startTimestamp);

        _metrics.Record(result, _options.HashAlgorithm, elapsed);

        if (_logger.IsEnabled(LogLevel.Debug))
        {
            _logger.LogDebug(
                "HIBP screening completed with {Status} for {Algorithm} in {ElapsedMilliseconds} ms.",
                result.Status,
                _options.HashAlgorithm,
                elapsed.TotalMilliseconds);
        }

        return result;
    }
}
