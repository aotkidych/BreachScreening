namespace BreachScreening.Password.Hibp;

public sealed class HibpPasswordScreeningOptions
{
    private static readonly string DefaultUserAgent = CreateDefaultUserAgent();

    /// <summary>
    /// Base address of the HIBP Pwned Passwords API, e.g. <c>https://api.pwnedpasswords.com/</c>.
    /// Must use HTTPS unless <see cref="AllowInsecureHttp"/> is enabled.
    /// </summary>
    public required Uri BaseAddress { get; set; }

    /// <summary>
    /// Allows an <c>http://</c> <see cref="BaseAddress"/>. Defaults to <see langword="false"/>.
    /// </summary>
    /// <remarks>
    /// Plain HTTP exposes screening results to tampering: an attacker on the network path can
    /// return a forged "not breached" response. Enable this only for local testing or a
    /// trusted network proxy that terminates TLS.
    /// </remarks>
    public bool AllowInsecureHttp { get; set; }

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
    /// Must be between 1 and 5; defaults to 5. Larger values are rejected because they erode
    /// k-anonymity by exposing more of the password hash.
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
    /// Outbound rate limiting options for HIBP requests.
    /// </summary>
    public HibpRateLimitingOptions RateLimiting { get; set; } = new();

    /// <summary>
    /// Optional mapper for exceptions thrown by host HTTP handlers or resilience libraries.
    /// Return a <see cref="PasswordScreeningFailureReasons"/> value to report
    /// <see cref="PasswordScreeningStatus.NotVerified"/> with that reason, or
    /// <see langword="null"/> to let the exception propagate.
    /// </summary>
    /// <remarks>
    /// Return only a small, bounded set of reasons (prefer the
    /// <see cref="PasswordScreeningFailureReasons"/> constants); do not return exception messages
    /// or other dynamic text. <see cref="PasswordScreeningResult.FailureReason"/> preserves the
    /// returned string, but the <c>hibp_password_screening.not_verified</c> metric records
    /// recognized built-in reasons and maps any other value to <c>other</c> to bound cardinality.
    /// </remarks>
    public Func<Exception, string?>? ExceptionFailureReasonMapper { get; set; }

    private static string CreateDefaultUserAgent()
    {
        var assemblyName = typeof(HibpPasswordScreeningOptions).Assembly.GetName();

        return FormatUserAgent(assemblyName.Name, assemblyName.Version);
    }

    internal static string FormatUserAgent(string? name, Version? version)
    {
        string resolvedName = name ?? "BreachScreening.Password.Hibp";

        return version is null
            ? $"{resolvedName}/1.0"
            : version.Build >= 0
                ? $"{resolvedName}/{version.ToString(3)}"
                : $"{resolvedName}/{version.ToString(2)}";
    }
}
