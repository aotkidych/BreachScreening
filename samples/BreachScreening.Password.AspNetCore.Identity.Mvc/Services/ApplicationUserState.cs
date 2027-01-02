using BreachScreening.Password.AspNetCore.Identity;
using BreachScreening.Password.AspNetCore.Identity.Mvc.Models;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Services;

public sealed class ApplicationUserState : IPasswordScreeningUserState<ApplicationUser>
{
    public void SetChangeRequired(ApplicationUser user, bool required) =>
        user.MustChangePassword = required;
}
