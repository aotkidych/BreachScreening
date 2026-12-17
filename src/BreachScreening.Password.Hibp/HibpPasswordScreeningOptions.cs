namespace BreachScreening.Password.Hibp;

public sealed class HibpPasswordScreeningOptions
{
    private static readonly string DefaultUserAgent = CreateDefaultUserAgent();

    /// <summary>
    /// Base address of the HIBP Pwned Passwords API, e.g. <c>https://api.pwnedpasswords.com/</c>.
    /// </summary>
    public required Uri BaseAddress { get; set; }

    /// <summary>
    /// Value sent in the <c>User-Agent</c> header. HIBP requires callers to identify themselves.
    /// Defaults to the library name and version.
    /// </summary>
    public string UserAgent { get; set; } = DefaultUserAgent;

    /// <summary>
    /// Hash algorithm used for the k-anonymity lookup. Defaults to SHA-1.
    /// </summary>
    public HibpHashAlgorithm HashAlgorithm { get; set; } = HibpHashAlgorithm.Sha1;

    /// <summary>
    /// Number of leading hash characters sent to HIBP to select the range.
    /// Defaults to 5.
    /// </summary>
    public int PrefixLength { get; set; } = 5;

    /// <summary>
    /// Sends <c>Add-Padding: true</c> so the response contains extra zero-count entries.
    /// </summary>
    public bool AddPadding { get; set; } = true;

    /// <summary>
    /// Per-request timeout. Use <see cref="Timeout.InfiniteTimeSpan"/> to disable.
    /// </summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Enables password screening metrics. Defaults to <see langword="true"/>.
    /// </summary>
    public bool EnableMetrics { get; set; } = true;

    /// <summary>
    /// Outbound rate limiting options for HIBP requests.
    /// </summary>
    public HibpRateLimitingOptions RateLimiting { get; set; } = new();

    private static string CreateDefaultUserAgent()
    {
        var assembly = typeof(HibpPasswordScreeningOptions).Assembly;
        string name = assembly.GetName().Name ?? "BreachScreening.Password.Hibp";
        Version? version = assembly.GetName().Version;

        return version is { Build: >= 0 }
            ? $"{name}/{version.ToString(3)}"
            : version is not null
                ? $"{name}/{version.ToString(2)}"
                : $"{name}/1.0";
    }
}
