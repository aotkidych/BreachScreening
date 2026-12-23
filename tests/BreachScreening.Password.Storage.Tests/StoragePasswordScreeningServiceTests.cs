using System.Security.Cryptography;
using System.Text;
using BreachScreening.Password.Storage.Internal;
using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.Storage.Tests;

public sealed class StoragePasswordScreeningServiceTests
{
    private const string Password = "password";

    [Fact]
    public async Task ScreenAsync_ReturnsNotBreached_WhenDataSourceHasNoMatch()
    {
        var dataSource = new RecordingDataSource { Result = null };
        var service = new StoragePasswordScreeningService(dataSource);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotBreached, result.Status);
        Assert.Equal(0, result.Occurrences);
        Assert.Null(result.FailureReason);
        Assert.Equal(1, dataSource.CallCount);
        Assert.Equal(32, dataSource.LastHash.Length);
        Assert.Equal(ComputeExpectedHash(Password), dataSource.LastHash);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsBreached_WhenDataSourceReturnsMatch()
    {
        var dataSource = new RecordingDataSource { Result = new PasswordMatch(42) };
        var service = new StoragePasswordScreeningService(dataSource);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(42, result.Occurrences);
        Assert.Null(result.FailureReason);
        Assert.Equal(1, dataSource.CallCount);
        Assert.Equal(ComputeExpectedHash(Password), dataSource.LastHash);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsBreached_WithDefaultOccurrence()
    {
        var dataSource = new RecordingDataSource { Result = new PasswordMatch() };
        var service = new StoragePasswordScreeningService(dataSource);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
    }

    [Fact]
    public async Task ScreenAsync_ThrowsOperationCanceledException_WhenTokenIsAlreadyCanceled()
    {
        var dataSource = new RecordingDataSource();
        var service = new StoragePasswordScreeningService(dataSource);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => service.ScreenAsync(new PasswordScreeningContext(Password), cts.Token));

        Assert.Equal(0, dataSource.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_PropagatesOperationCanceledException_WhenDataSourceCancelsForCaller()
    {
        using var cts = new CancellationTokenSource();
        var dataSource = new RecordingDataSource
        {
            Handler = (_, token) =>
            {
                cts.Cancel();
                throw new OperationCanceledException(token);
            }
        };
        var service = new StoragePasswordScreeningService(dataSource);

        await Assert.ThrowsAsync<OperationCanceledException>(
            () => service.ScreenAsync(new PasswordScreeningContext(Password), cts.Token));
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotVerifiedUnavailable_AndLogsWarning_WhenDataSourceThrows()
    {
        var dataSource = new RecordingDataSource
        {
            Handler = (_, _) => throw new IOException("Database unavailable")
        };
        var logger = new RecordingLogger<StoragePasswordScreeningService>();
        var service = new StoragePasswordScreeningService(dataSource, logger: logger);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, logger.Entries[0].Level);
        Assert.IsType<IOException>(logger.Entries[0].Exception);
    }

    [Fact]
    public async Task ScreenAsync_ThrowsArgumentNullException_WhenContextIsNull()
    {
        var service = new StoragePasswordScreeningService(new RecordingDataSource());

        await Assert.ThrowsAsync<ArgumentNullException>(() => service.ScreenAsync(null!));
    }

    [Fact]
    public void Constructor_ThrowsArgumentNullException_WhenDataSourceIsNull()
    {
        Assert.Throws<ArgumentNullException>(
            () => new StoragePasswordScreeningService(null!));
    }

    [Fact]
    public void PasswordMatch_UsesSingleOccurrenceAndEmptyMetadataByDefault()
    {
        var match = new PasswordMatch();

        Assert.Equal(1, match.Occurrences);
        Assert.Empty(match.Metadata);
    }

    [Fact]
    public void PasswordMatch_CopiesMetadata()
    {
        var source = new Dictionary<string, string> { ["source"] = "SecLists" };
        var match = new PasswordMatch(3, source);
        source["source"] = "Changed";

        Assert.Equal(3, match.Occurrences);
        Assert.Equal("SecLists", match.Metadata["source"]);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void PasswordMatch_ThrowsArgumentOutOfRangeException_WhenOccurrencesIsNotPositive(int occurrences)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new PasswordMatch(occurrences));
    }

    [Fact]
    public async Task ScreenAsync_UsesSha1Hash_WhenConfigured()
    {
        var dataSource = new RecordingDataSource { Result = new PasswordMatch(5) };
        var options = new StoragePasswordScreeningOptions
        {
            HashAlgorithm = PasswordHashAlgorithm.Sha1
        };
        var service = new StoragePasswordScreeningService(dataSource, options);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(5, result.Occurrences);
        Assert.Equal(PasswordHashUtility.Sha1HashSizeInBytes, dataSource.LastHash.Length);
        Assert.Equal(
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8",
            Convert.ToHexString(dataSource.LastHash));
    }

    [Fact]
    public void Constructor_ThrowsArgumentOutOfRangeException_WhenHashAlgorithmIsInvalid()
    {
        var options = new StoragePasswordScreeningOptions
        {
            HashAlgorithm = (PasswordHashAlgorithm)999
        };

        Assert.Throws<ArgumentOutOfRangeException>(
            () => new StoragePasswordScreeningService(new RecordingDataSource(), options));
    }

    [Fact]
    public void PasswordHashing_Compute_ReturnsExpectedSha256Hash()
    {
        byte[] hash = PasswordHashing.Compute("password", PasswordHashAlgorithm.Sha256);

        Assert.Equal(PasswordHashUtility.Sha256HashSizeInBytes, hash.Length);
        Assert.Equal(
            "5E884898DA28047151D0E56F8DC6292773603D0D6AABBDD62A11EF721D1542D8",
            Convert.ToHexString(hash));
    }

    [Fact]
    public void PasswordHashing_Compute_ReturnsExpectedSha1Hash()
    {
        byte[] hash = PasswordHashing.Compute("password", PasswordHashAlgorithm.Sha1);

        Assert.Equal(PasswordHashUtility.Sha1HashSizeInBytes, hash.Length);
        Assert.Equal(
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8",
            Convert.ToHexString(hash));
    }

    [Fact]
    public void PasswordHashing_Compute_UsesSelectedAlgorithm()
    {
        byte[] sha1 = PasswordHashing.Compute("password", PasswordHashAlgorithm.Sha1);
        byte[] sha256 = PasswordHashing.Compute("password", PasswordHashAlgorithm.Sha256);

        Assert.Equal(PasswordHashing.GetHashSizeInBytes(PasswordHashAlgorithm.Sha1), sha1.Length);
        Assert.Equal(PasswordHashing.GetHashSizeInBytes(PasswordHashAlgorithm.Sha256), sha256.Length);
        Assert.Equal(PasswordHashUtility.ComputeSha1("password"), sha1);
        Assert.Equal(PasswordHashUtility.ComputeSha256("password"), sha256);
    }

    [Fact]
    public void PasswordHashing_ThrowsArgumentOutOfRangeException_ForUnsupportedAlgorithm()
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => PasswordHashing.Compute("password", (PasswordHashAlgorithm)999));
        Assert.Throws<ArgumentOutOfRangeException>(
            () => PasswordHashing.GetHashSizeInBytes((PasswordHashAlgorithm)999));
    }

    [Fact]
    public void PasswordHashUtility_ThrowsArgumentNullException_WhenPasswordIsNull()
    {
        Assert.Throws<ArgumentNullException>(() => PasswordHashUtility.ComputeSha256(null!));
        Assert.Throws<ArgumentNullException>(() => PasswordHashUtility.ComputeSha1(null!));
    }

    private static byte[] ComputeExpectedHash(string password)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return SHA256.HashData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private sealed class RecordingDataSource : IPasswordDataSource
    {
        public int CallCount { get; private set; }

        public byte[] LastHash { get; private set; } = [];

        public PasswordMatch? Result { get; init; }

        public Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<PasswordMatch?>>? Handler { get; init; }

        public ValueTask<PasswordMatch?> FindMatchAsync(
            ReadOnlyMemory<byte> passwordHash,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            LastHash = passwordHash.ToArray();

            if (Handler is not null)
            {
                return Handler(passwordHash, cancellationToken);
            }

            return ValueTask.FromResult(Result);
        }
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, Exception? Exception, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Entries.Add((logLevel, exception, formatter(state, exception)));
        }
    }
}
