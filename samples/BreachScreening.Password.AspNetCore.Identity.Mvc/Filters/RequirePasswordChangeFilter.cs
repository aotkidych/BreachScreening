using BreachScreening.Password.AspNetCore.Identity.Mvc.Controllers;
using BreachScreening.Password.AspNetCore.Identity.Mvc.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Filters;

public sealed class RequirePasswordChangeFilter(UserManager<ApplicationUser> userManager)
    : IAsyncActionFilter
{
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        if (context.HttpContext.User.Identity?.IsAuthenticated == true)
        {
            ApplicationUser? user = await userManager.GetUserAsync(context.HttpContext.User);
            if (user?.MustChangePassword == true && !IsAllowedAction(context))
            {
                context.Result = new RedirectToActionResult(
                    nameof(AccountController.ChangePassword),
                    "Account",
                    routeValues: null);
                return;
            }
        }

        await next();
    }

    private static bool IsAllowedAction(ActionExecutingContext context)
    {
        string? controller = context.RouteData.Values["controller"]?.ToString();
        string? action = context.RouteData.Values["action"]?.ToString();

        return string.Equals(controller, "Account", StringComparison.OrdinalIgnoreCase)
            && (string.Equals(action, nameof(AccountController.ChangePassword), StringComparison.OrdinalIgnoreCase)
                || string.Equals(action, nameof(AccountController.AddPassword), StringComparison.OrdinalIgnoreCase)
                || string.Equals(action, nameof(AccountController.Logout), StringComparison.OrdinalIgnoreCase));
    }
}
