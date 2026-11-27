using System.Text.Json;
using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

/// <summary>App registrations.</summary>
public class ApplicationModel(ApiClient api) : LookupPageModel(api)
{
    public Task<IActionResult> OnGetAsync(string id) => Run(async () =>
    {
        var app = await Api.Graph($"applications/{Uri.EscapeDataString(id)}?$select=id,appId,displayName,signInAudience," +
                                  "createdDateTime,publisherDomain,identifierUris,web,spa,publicClient," +
                                  "passwordCredentials,keyCredentials,requiredResourceAccess,notes");
        var objId = app.Str("id");
        var appId = app.Str("appId");
        Kind = "App registration";
        Heading = app.Str("displayName");
        Subtitle = appId;

        Cell enterprise = new("");
        try
        {
            var sps = await Api.GraphList(
                $"servicePrincipals?$filter={ApiClient.Q($"appId eq '{appId}'")}&$select=id", max: 1);
            enterprise = sps.Count > 0 ? Link("Open enterprise application", $"/ServicePrincipal/{sps[0].Str("id")}")
                : new Cell("None (no service principal in this tenant)");
        }
        catch (ApiException) { }

        Sections.Add(KeyValues("Properties",
            ("Object ID", objId),
            ("Application (client) ID", appId),
            ("Sign-in audience", app.Str("signInAudience")),
            ("Publisher domain", app.Str("publisherDomain")),
            ("Identifier URIs", app.Str("identifierUris")),
            ("Web redirect URIs", app.Str("web.redirectUris")),
            ("SPA redirect URIs", app.Str("spa.redirectUris")),
            ("Mobile/desktop redirect URIs", app.Str("publicClient.redirectUris")),
            ("Logout URL", app.Str("web.logoutUrl")),
            ("Enterprise application", enterprise),
            ("Notes", app.Str("notes")),
            ("Created", Json.Date(app.Str("createdDateTime")))));

        Sections.Add(Credentials(app));

        AddSections(await Task.WhenAll(
            FederatedCredentials(objId),
            RequestedPermissions(app),
            Lookups.Objects(Api, "Owners", $"applications/{objId}/owners?{Lookups.ObjectSelect}")));
    });

    static Section Credentials(JsonElement app)
    {
        var s = new Section("Secrets and certificates", "Type", "Description", "Start", "End", "Status");
        var now = DateTimeOffset.UtcNow;
        var creds = app.Arr("passwordCredentials").Select(c => (Type: "Secret", C: c))
            .Concat(app.Arr("keyCredentials").Select(c => (Type: "Certificate", C: c)))
            .OrderBy(x => x.C.Str("endDateTime"));

        foreach (var (type, c) in creds)
        {
            var status = "";
            if (DateTimeOffset.TryParse(c.Str("endDateTime"), out var end))
            {
                var days = (int)Math.Floor((end - now).TotalDays);
                status = days < 0 ? $"Expired {-days} day(s) ago" : days <= 30 ? $"Expires in {days} day(s)" : "Valid";
            }
            s.Add(new Cell(type), new Cell(c.Str("displayName").OrIfEmpty(c.Str("hint"))),
                new Cell(Json.Date(c.Str("startDateTime"))), new Cell(Json.Date(c.Str("endDateTime"))), Status(status));
        }
        return s;
    }

    Task<Section> FederatedCredentials(string objId) =>
        Load("Federated credentials", new[] { "Name", "Issuer", "Subject", "Audiences" }, async s =>
        {
            foreach (var f in await Api.GraphList($"applications/{objId}/federatedIdentityCredentials"))
                s.Add(new Cell(f.Str("name")), new Cell(f.Str("issuer")), new Cell(f.Str("subject")), new Cell(f.Str("audiences")));
        });

    Task<Section> RequestedPermissions(JsonElement app) =>
        Load("API permissions (requested)", new[] { "API", "Permission", "Type" }, async s =>
        {
            foreach (var rra in app.Arr("requiredResourceAccess"))
            {
                var resAppId = rra.Str("resourceAppId");
                JsonElement? res = null;
                try { res = await Api.ServicePrincipalByAppId(resAppId); } catch (ApiException) { }

                var apiName = res?.Str("displayName") ?? resAppId;
                var apiLink = res != null ? $"/ServicePrincipal/{res.Value.Str("id")}" : null;

                foreach (var ra in rra.Arr("resourceAccess"))
                {
                    var isRole = ra.Str("type") == "Role";
                    var permId = ra.Str("id");
                    var name = permId;
                    if (res != null)
                    {
                        var list = res.Value.Arr(isRole ? "appRoles" : "oauth2PermissionScopes");
                        var match = list.FirstOrDefault(p => p.Str("id").Equals(permId, StringComparison.OrdinalIgnoreCase));
                        if (match.ValueKind == JsonValueKind.Object) name = match.Str("value");
                    }
                    s.Add(Link(apiName, apiLink), new Cell(name), new Cell(isRole ? "Application" : "Delegated"));
                }
            }
            s.Note = "What the app asks for. Whether it is actually granted shows on the enterprise application page.";
        });
}
