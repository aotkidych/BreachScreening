using System.Diagnostics;

namespace BreachScreening.Password;

[DebuggerDisplay("Password = [Redacted]")]
public sealed class PasswordScreeningContext
{
    public PasswordScreeningContext(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        Password = password;
    }

    /// <summary>
    /// The plaintext password to screen.
    /// </summary>
    public string Password { get; }

    public override string ToString() => nameof(PasswordScreeningContext);
}
