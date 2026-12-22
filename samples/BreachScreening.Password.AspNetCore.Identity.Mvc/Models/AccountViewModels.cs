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

public sealed class ChangePasswordViewModel
{
    public string CurrentPassword { get; set; } = string.Empty;

    public string NewPassword { get; set; } = string.Empty;
}

public sealed class AddPasswordViewModel
{
    public string NewPassword { get; set; } = string.Empty;
}

public sealed class ForgotPasswordViewModel
{
    public string Email { get; set; } = string.Empty;
}

public sealed class ResetPasswordViewModel
{
    public string Email { get; set; } = string.Empty;

    public string Token { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;
}
