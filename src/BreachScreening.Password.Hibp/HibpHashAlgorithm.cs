namespace BreachScreening.Password.Hibp;

public enum HibpHashAlgorithm
{
    /// <summary>
    /// SHA-1 hash (standard HIBP Pwned Passwords mode).
    /// </summary>
    Sha1 = 0,

    /// <summary>
    /// NTLM hash (MD4 of UTF-16LE password; sent to HIBP with <c>mode=ntlm</c>).
    /// </summary>
    Ntlm = 1
}
