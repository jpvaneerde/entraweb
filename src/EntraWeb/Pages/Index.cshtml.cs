using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

/// <summary>Search users, groups, enterprise apps / managed identities and app registrations.</summary>
public class IndexModel(ApiClient api) : LookupPageModel(api)
{
    /// <summary>Matches shown per category; a notice appears when there are more.</summary>
    const int MaxResults = 50;

    [BindProperty(SupportsGet = true)]
    public string? Q { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var result = await Run(async () =>
    {
        Heading = "Entra ID lookup";
        var q = (Q ?? "").Replace("\"", "").Replace("'", "").Trim();
        if (q.Length == 0) return;
        Subtitle = $"Results for “{q}”";
        EmptyMessage = $"No matches for “{q}”.";

        // A GUID: object id → jump straight to the object; app id → show matching app/SP
        if (Guid.TryParse(q, out _))
        {
            try
            {
                var obj = await Api.Graph($"directoryObjects/{q}");
                var link = Json.LinkFor(obj.Str("@odata.type"), obj.Str("id"));
                if (link != null) { RedirectTo = link; return; }
            }
            catch (ApiException ex) when (ex.Status == 404) { }

            AddSections(await Task.WhenAll(
                Search("Enterprise applications / managed identities (by app ID)",
                    $"servicePrincipals?$filter={ApiClient.Q($"appId eq '{q}'")}&$select=id,displayName,appId,servicePrincipalType",
                    "servicePrincipal", false),
                Search("App registrations (by app ID)",
                    $"applications?$filter={ApiClient.Q($"appId eq '{q}'")}&$select=id,displayName,appId",
                    "application", false)));
            return;
        }

        var users = ApiClient.Q($"\"displayName:{q}\" OR \"userPrincipalName:{q}\" OR \"mail:{q}\"");
        var named = ApiClient.Q($"\"displayName:{q}\"");
        AddSections(await Task.WhenAll(
            Search("Users", $"users?$search={users}&$select=id,displayName,userPrincipalName,userType&$top=50", "user", true),
            Search("Groups", $"groups?$search={named}&$select=id,displayName,groupTypes,securityEnabled,mailEnabled&$top=50", "group", true),
            Search("Enterprise applications / managed identities",
                $"servicePrincipals?$search={named}&$select=id,displayName,appId,servicePrincipalType&$top=50", "servicePrincipal", true),
            Search("App registrations", $"applications?$search={named}&$select=id,displayName,appId&$top=50", "application", true)));
        });
        return RedirectTo != null && result is PageResult ? Redirect(RedirectTo) : result;
    }

    /// <summary>Set when a GUID search hits exactly one object.</summary>
    string? RedirectTo { get; set; }

    Task<Section> Search(string title, string path, string type, bool eventual) =>
        Load(title, new[] { "Name", "Detail", "Type" }, async s =>
        {
            // Ask for one extra item so we know whether the list was cut short.
            var items = await Api.GraphList(path, eventual, max: MaxResults + 1);
            if (items.Count > MaxResults)
                s.Note = $"Showing the first {MaxResults} matches. Refine the search to narrow the list.";
            foreach (var o in items.Take(MaxResults))
            {
                var detail = type switch
                {
                    "user" => o.Str("userPrincipalName"),
                    "group" => o.GroupKind(),
                    _ => o.Str("appId")
                };
                var kind = type switch
                {
                    "user" => o.Str("userType"),
                    "servicePrincipal" => o.Str("servicePrincipalType") == "ManagedIdentity" ? "Managed identity" : "Enterprise app",
                    "application" => "App registration",
                    _ => "Group"
                };
                s.Add(Link(o.Str("displayName"), Json.LinkFor(type, o.Str("id"))), new Cell(detail), new Cell(kind));
            }
        });
}
