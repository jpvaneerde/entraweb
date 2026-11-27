using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

/// <summary>Enterprise applications and managed identities (both are service principals).</summary>
public class ServicePrincipalModel(ApiClient api) : LookupPageModel(api)
{
    public Task<IActionResult> OnGetAsync(string id) => Run(async () =>
    {
        var sp = await Api.Graph($"servicePrincipals/{Uri.EscapeDataString(id)}?$select=id,appId,displayName," +
                                 "servicePrincipalType,accountEnabled,appOwnerOrganizationId,alternativeNames," +
                                 "publisherName,signInAudience,homepage,tags,appRoleAssignmentRequired,createdDateTime");
        var spId = sp.Str("id");
        var type = sp.Str("servicePrincipalType");
        Kind = type == "ManagedIdentity" ? "Managed identity" : "Enterprise application";
        Heading = sp.Str("displayName");
        Subtitle = sp.Str("appId");

        // Is there an app registration for it in this tenant?
        Cell appReg = new("");
        if (type == "Application")
        {
            try
            {
                var apps = await Api.GraphList(
                    $"applications?$filter={ApiClient.Q($"appId eq '{sp.Str("appId")}'")}&$select=id,displayName", max: 1);
                if (apps.Count > 0) appReg = Link("Open app registration", $"/Application/{apps[0].Str("id")}");
                else appReg = new Cell("Not in this tenant (multi-tenant / Microsoft app)");
            }
            catch (ApiException) { }
        }

        var altNames = sp.Arr("alternativeNames").Select(a => a.GetString() ?? "").ToList();
        Sections.Add(KeyValues("Properties",
            ("Object ID", spId),
            ("Application (client) ID", sp.Str("appId")),
            ("Type", type),
            ("Enabled", Status(sp.YesNo("accountEnabled"))),
            ("Assignment required", sp.YesNo("appRoleAssignmentRequired")),
            ("Publisher", sp.Str("publisherName")),
            ("Owner tenant", sp.Str("appOwnerOrganizationId")),
            ("Sign-in audience", sp.Str("signInAudience")),
            ("Homepage", sp.Str("homepage")),
            ("Azure resource", type == "ManagedIdentity" ? altNames.FirstOrDefault(a => a.StartsWith('/')) ?? "" : ""),
            ("App registration", appReg),
            ("Created", Json.Date(sp.Str("createdDateTime")))));

        AddSections(await Task.WhenAll(
            Lookups.AzureRoles(Api, spId),
            Lookups.EntraRoles(Api, new List<(string, Cell)> { (spId, new Cell("Direct")) }),
            Lookups.AppRoleAssignments(Api, "Application permissions granted to it", $"servicePrincipals/{spId}/appRoleAssignments?$top=999"),
            DelegatedGrants(spId),
            Lookups.AppRoleAssignments(Api, "Users and groups assigned to this app", $"servicePrincipals/{spId}/appRoleAssignedTo?$top=999", showPrincipal: true),
            Lookups.Objects(Api, "Owners", $"servicePrincipals/{spId}/owners?{Lookups.ObjectSelect}"),
            Lookups.Objects(Api, "Member of", $"servicePrincipals/{spId}/memberOf?{Lookups.ObjectSelect}&$top=999")));
    });

    Task<Section> DelegatedGrants(string spId) =>
        Load("Delegated permissions granted to it", new[] { "API", "Scopes", "Consent", "For user" }, async s =>
        {
            var grants = await Api.GraphList($"servicePrincipals/{spId}/oauth2PermissionGrants");
            var userIds = grants.Select(g => g.Str("principalId")).Where(p => p != "");
            var resIds = grants.Select(g => g.Str("resourceId"));
            var names = await Api.GetByIds(userIds.Concat(resIds));

            foreach (var g in grants)
            {
                names.TryGetValue(g.Str("resourceId"), out var res);
                names.TryGetValue(g.Str("principalId"), out var user);
                var resName = res.ValueKind == System.Text.Json.JsonValueKind.Object ? res.Str("displayName") : g.Str("resourceId");
                var userName = g.Str("consentType") == "AllPrincipals" ? "All users (admin consent)"
                    : user.ValueKind == System.Text.Json.JsonValueKind.Object ? user.Str("displayName") : g.Str("principalId");
                s.Add(Link(resName, $"/ServicePrincipal/{g.Str("resourceId")}"), new Cell(g.Str("scope").Trim()),
                    new Cell(g.Str("consentType")),
                    g.Str("principalId") == "" ? new Cell(userName) : Link(userName, $"/User/{g.Str("principalId")}"));
            }
        });
}
