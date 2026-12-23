namespace BreachScreening.Password.Storage;

/// <summary>
/// Looks up a password hash in a storage data source such as a local database,
/// file system, embedded store, or object storage.
/// </summary>
/// <remarks>
/// <see cref="PasswordMatch"/> values are matched against hashes produced by
/// <see cref="PasswordHashing.Compute(string, PasswordHashAlgorithm)"/> using the
/// configured <see cref="PasswordHashAlgorithm"/> (default SHA-256: 32-byte hashes of
/// the UTF-8 encoded password; SHA-1: 20-byte legacy hashes). Implementations should not
/// retain the supplied memory after the returned <see cref="ValueTask{TResult}"/> completes.
/// Infrastructure failures may be thrown; the screening provider translates them to
/// <see cref="PasswordScreeningStatus.NotVerified"/> with reason
/// <see cref="PasswordScreeningFailureReasons.Unavailable"/>.
/// </remarks>
public interface IPasswordDataSource
{
    /// <summary>
    /// Finds the entry matching <paramref name="passwordHash"/>.
    /// </summary>
    /// <param name="passwordHash">The 32-byte SHA-256 hash to look up.</param>
    /// <param name="cancellationToken">A token to cancel the lookup.</param>
    /// <returns>
    /// A <see cref="PasswordMatch"/> when found; otherwise <see langword="null"/>.
    /// </returns>
    ValueTask<PasswordMatch?> FindMatchAsync(
        ReadOnlyMemory<byte> passwordHash,
        CancellationToken cancellationToken = default);
}
