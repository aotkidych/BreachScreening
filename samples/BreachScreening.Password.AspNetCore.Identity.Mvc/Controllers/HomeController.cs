using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Controllers;

public sealed class HomeController : Controller
{
    [Authorize]
    public IActionResult Index() => View();
}
