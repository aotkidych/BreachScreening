using BreachScreening.Password;

namespace BreachScreening.Password.Hibp.Tests;

public sealed class PasswordScreeningContextTests
{
    [Fact]
    public void Constructor_ThrowsArgumentNullException_WhenPasswordIsNull()
    {
        Assert.Throws<ArgumentNullException>(() => new PasswordScreeningContext(null!));
    }

    [Fact]
    public void Constructor_ThrowsArgumentException_WhenPasswordIsEmpty()
    {
        Assert.Throws<ArgumentException>(() => new PasswordScreeningContext(string.Empty));
    }

    [Fact]
    public void Constructor_AcceptsPasswordAtMaximumLength()
    {
        string password = new('a', PasswordScreeningContext.MaxPasswordLength);

        var context = new PasswordScreeningContext(password);

        Assert.Equal(password, context.Password);
    }

    [Fact]
    public void Constructor_ThrowsArgumentOutOfRangeException_WhenPasswordExceedsMaximumLength()
    {
        string password = new('a', PasswordScreeningContext.MaxPasswordLength + 1);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => new PasswordScreeningContext(password));

        Assert.Equal("password", exception.ParamName);
        Assert.Contains($"{PasswordScreeningContext.MaxPasswordLength}", exception.Message);
    }
}
