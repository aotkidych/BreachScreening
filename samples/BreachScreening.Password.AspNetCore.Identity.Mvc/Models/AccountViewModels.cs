namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Models;

public sealed class RegisterViewModel
{
    public string Email { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;
}

public sealed class LoginViewModel
{
    public string Email { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;
}
