using Microsoft.AspNetCore.Identity;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Models;

public sealed class ApplicationUser : IdentityUser
{
    public bool MustChangePassword { get; set; }
}
