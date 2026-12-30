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
    /// Plain HTTP lets a network attacker forge "not breached" responses. Enable only for local tests
    /// or a trusted TLS-terminating proxy.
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
    /// Leading hash characters sent to HIBP. Must be 1–5; defaults to 5.
    /// Larger values erode k-anonymity by exposing more of the hash.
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
    /// Optional mapper for host HTTP/resilience exceptions. Return a <see cref="PasswordScreeningFailureReasons"/>
    /// value to report NotVerified with that reason, or <see langword="null"/> to rethrow. Prefer bounded
    /// built-in constants, not exception messages; the metric maps unrecognized reasons to <c>other</c>.
    /// </summary>
    /// <remarks>
    /// Mapped exceptions are logged verbatim for diagnostics. Host handlers, resilience policies, and mappers
    /// should avoid placing sensitive request details such as the HIBP request URI or hash prefix in exception text.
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
