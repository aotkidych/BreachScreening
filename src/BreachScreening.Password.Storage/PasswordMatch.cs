using System.Collections.ObjectModel;

namespace BreachScreening.Password.Storage;

/// <summary>
/// A match returned by an <see cref="IPasswordDataSource"/>.
/// </summary>
public sealed class PasswordMatch
{
    private static readonly IReadOnlyDictionary<string, string> EmptyMetadata =
        new ReadOnlyDictionary<string, string>(new Dictionary<string, string>());

    /// <summary>
    /// Initializes a new instance of the <see cref="PasswordMatch"/> class.
    /// </summary>
    /// <param name="occurrences">The number of matching entries; defaults to 1.</param>
    /// <param name="metadata">Optional source-specific metadata.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <paramref name="occurrences"/> is not positive.
    /// </exception>
    public PasswordMatch(int occurrences = 1, IReadOnlyDictionary<string, string>? metadata = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(occurrences);

        Occurrences = occurrences;
        Metadata = metadata is null || metadata.Count == 0
            ? EmptyMetadata
            : new ReadOnlyDictionary<string, string>(
                metadata.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal));
    }

    /// <summary>
    /// Number of matching entries for this password hash.
    /// </summary>
    public int Occurrences { get; }

    /// <summary>
    /// Optional source-specific metadata, such as list name or import timestamp.
    /// </summary>
    public IReadOnlyDictionary<string, string> Metadata { get; }
}
