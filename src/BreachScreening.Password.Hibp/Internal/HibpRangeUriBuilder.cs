namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpRangeUriBuilder
{
    private readonly Uri _rangeEndpoint;
    private readonly string _rangeQuery;

    public HibpRangeUriBuilder(HibpPasswordScreeningOptions options)
    {
        var baseBuilder = new UriBuilder(options.BaseAddress);
        // Normalize the base path to end with '/' so relative resolution appends "range/"
        // instead of replacing the last path segment.
        if (!baseBuilder.Path.EndsWith('/'))
        {
            baseBuilder.Path += '/';
        }

        _rangeEndpoint = new Uri(baseBuilder.Uri, "range/");
        _rangeQuery = options.HashAlgorithm switch
        {
            HibpHashAlgorithm.Sha1 => string.Empty,
            HibpHashAlgorithm.Ntlm => "?mode=ntlm",
            _ => throw new ArgumentOutOfRangeException(
                nameof(options),
                "Unsupported hash algorithm.")
        };
    }

    public Uri Build(string prefix) =>
        new(_rangeEndpoint, $"{prefix}{_rangeQuery}");
}
