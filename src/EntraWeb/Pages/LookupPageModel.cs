using System.Collections.Concurrent;
using EntraWeb.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace EntraWeb.Pages;

/// <summary>Base for all lookup pages: a title plus a list of sections.</summary>
public abstract class LookupPageModel(ApiClient api) : PageModel
{
    protected ApiClient Api { get; } = api;

    public string Heading { get; set; } = "";
    public string? Subtitle { get; set; }
    public string? Kind { get; set; }
    public string? Error { get; set; }
    public List<Section> Sections { get; } = new();

    /// <summary>Message shown when the page ran but nothing matched (e.g. a search with no hits).</summary>
    public string? EmptyMessage { get; set; }

    /// <summary>True when the page has sections and none of them holds anything or failed.</summary>
    public bool AllEmpty => Sections.Count > 0 && Sections.All(s => s.Error == null && s.Count == 0);

    /// <summary>Health flags collected while the sections load.</summary>
    public ConcurrentBag<Flag> Flags { get; } = new();

    /// <summary>Deep links (Entra / Azure portal).</summary>
    public List<(string Text, string Url)> Links { get; } = new();

    /// <summary>Object id used by "Compare with…" (users only).</summary>
    public string? CompareId { get; set; }

    protected const string EntraPortal = "https://entra.microsoft.com/#view/";

    /// <summary>
    /// Runs the page logic. When the token cache is empty (e.g. after a pod restart) the user is sent
    /// through sign-in again and returned to the same page; other API errors are shown on the page.
    /// </summary>
    protected async Task<IActionResult> Run(Func<Task> work)
    {
        try
        {
            await work();
        }
        catch (Exception ex) when (ApiClient.NeedsSignIn(ex))
        {
            var props = new AuthenticationProperties { RedirectUri = Request.Path + Request.QueryString };
            return Challenge(props, OpenIdConnectDefaults.AuthenticationScheme);
        }
        catch (ApiException ex)
        {
            Error = ex.Status == 404 ? "Object not found." : ex.Message;
        }
        return Page();
    }

    protected void AddSections(IEnumerable<Section> sections) => Sections.AddRange(sections);
}
