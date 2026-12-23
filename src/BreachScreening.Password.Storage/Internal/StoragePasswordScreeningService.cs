using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace BreachScreening.Password.Storage.Internal;

internal sealed class StoragePasswordScreeningService : IPasswordScreeningProvider
{
    private readonly IPasswordDataSource _dataSource;
    private readonly PasswordHashAlgorithm _hashAlgorithm;
    private readonly ILogger<StoragePasswordScreeningService> _logger;

    public StoragePasswordScreeningService(
        IPasswordDataSource dataSource,
        StoragePasswordScreeningOptions? options = null,
        ILogger<StoragePasswordScreeningService>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(dataSource);

        StoragePasswordScreeningOptions effectiveOptions = options ?? new StoragePasswordScreeningOptions();
        if (!Enum.IsDefined(effectiveOptions.HashAlgorithm))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                effectiveOptions.HashAlgorithm,
                "HashAlgorithm must be a defined PasswordHashAlgorithm value.");
        }

        _dataSource = dataSource;
        _hashAlgorithm = effectiveOptions.HashAlgorithm;
        _logger = logger ?? NullLogger<StoragePasswordScreeningService>.Instance;
    }

    public async Task<PasswordScreeningResult> ScreenAsync(
        PasswordScreeningContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        byte[] passwordHash = PasswordHashing.Compute(context.Password, _hashAlgorithm);
        try
        {
            PasswordMatch? match;
            try
            {
                match = await _dataSource
                    .FindMatchAsync(passwordHash, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(
                    ex,
                    "Storage password screening data source lookup failed.");

                return PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable);
            }

            return match is null
                ? PasswordScreeningResult.NotBreached
                : PasswordScreeningResult.Breached(match.Occurrences);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordHash);
        }
    }
}
