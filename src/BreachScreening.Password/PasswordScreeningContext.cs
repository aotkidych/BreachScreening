using System.Diagnostics;

namespace BreachScreening.Password;

[DebuggerDisplay("Password = [Redacted]")]
public sealed class PasswordScreeningContext
{
    /// <summary>
    /// Maximum supported password length in UTF-16 code units. Longer passwords are rejected to bound hashing cost.
    /// </summary>
    public const int MaxPasswordLength = 1024;

    public PasswordScreeningContext(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);

        if (password.Length > MaxPasswordLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(password),
                $"Password must not exceed {MaxPasswordLength} characters.");
        }

        Password = password;
    }

    /// <summary>
    /// The plaintext password to screen.
    /// </summary>
    public string Password { get; }

    public override string ToString() => nameof(PasswordScreeningContext);
}
