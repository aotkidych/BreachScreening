namespace BreachScreening.Password.Storage;

/// <summary>
/// Options for the storage-backed password screening provider.
/// </summary>
public sealed class StoragePasswordScreeningOptions
{
    /// <summary>
    /// Hash algorithm used for storage lookups. Defaults to <see cref="PasswordHashAlgorithm.Sha256"/>.
    /// The data source and any importer/loader must store hashes using the same algorithm.
    /// </summary>
    public PasswordHashAlgorithm HashAlgorithm { get; set; } = PasswordHashAlgorithm.Sha256;
}
