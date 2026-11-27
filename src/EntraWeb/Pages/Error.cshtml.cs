using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace EntraWeb.Pages;

[AllowAnonymous]
public class ErrorModel : PageModel
{
    public string? RequestId { get; set; }
    public void OnGet() => RequestId = HttpContext.TraceIdentifier;
}
