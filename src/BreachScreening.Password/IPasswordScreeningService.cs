namespace BreachScreening.Password;

public interface IPasswordScreeningService
{
    Task<PasswordScreeningResult> ScreenAsync(
        PasswordScreeningContext context,
        CancellationToken cancellationToken = default);
}