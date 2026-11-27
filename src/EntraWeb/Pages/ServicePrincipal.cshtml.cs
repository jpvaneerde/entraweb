using System.Collections.Concurrent;
using System.Text.Json;
using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

/// <summary>Enterprise applications and managed identities (both are service principals).</summary>
public class ServicePrincipalModel(ApiClient api) : LookupPageModel(api)
{
    const string SpSelect =
        "id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId,alternativeNames," +
        "publisherName,verifiedPublisher,signInAudience,homepage,loginUrl,replyUrls,tags,appRoleAssignmentRequired," +
        "preferredSingleSignOnMode,notificationEmailAddresses,servicePrincipalNames,keyCredentials,passwordCredentials," +
        "createdDateTime,notes";

    public Task<IActionResult> OnGetAsync(string id) => Run(async () =>
    {
        var sp = await Api.Graph($"servicePrincipals/{Uri.EscapeDataString(id)}?$select={SpSelect}");
        var spId = sp.Str("id");
        var appId = sp.Str("appId");
        var type = sp.Str("servicePrincipalType");
        var isMi = type == "ManagedIdentity";
        var ownTenant = sp.Str("appOwnerOrganizationId").Equals(Api.TenantId, StringComparison.OrdinalIgnoreCase);
        Kind = isMi ? "Managed identity" : ownTenant ? "Enterprise application (own app)" : "Enterprise application";
        Heading = sp.Str("displayName");
        Subtitle = appId;

        var resourceId = isMi ? sp.Strings("alternativeNames").FirstOrDefault(a => a.StartsWith('/')) ?? "" : "";
        Links.Add(("Open in Entra", $"{EntraPortal}Microsoft_AAD_IAM/ManagedAppMenuBlade/~/Overview/objectId/{spId}/appId/{appId}"));
        if (resourceId != "")
            Links.Add(("Open Azure resource", $"https://portal.azure.com/#@{Api.TenantId}/resource{resourceId}"));

        // Is there an app registration for it in this tenant?
        Cell appReg = new("");
        if (type == "Application")
        {
            try
            {
                var apps = await Api.GraphList(
                    $"applications?$filter={ApiClient.Q($"appId eq '{appId}'")}&$select=id,displayName", max: 1);
                appReg = apps.Count > 0 ? Link("Open app registration", $"/Application/{apps[0].Str("id")}")
                    : new Cell("Not in this tenant (multi-tenant / Microsoft app)");
            }
            catch (ApiException) { }
        }

        Sections.Add(KeyValues("Properties",
            ("Object ID", spId),
            ("Application (client) ID", appId),
            ("Type", type),
            ("Enabled", Status(sp.YesNo("accountEnabled"))),
            ("Assignment required", sp.YesNo("appRoleAssignmentRequired")),
            ("Single sign-on mode", sp.Str("preferredSingleSignOnMode")),
            ("Publisher", sp.Str("publisherName")),
            ("Verified publisher", sp.Str("verifiedPublisher.displayName")),
            ("Owner tenant", sp.Str("appOwnerOrganizationId") + (ownTenant ? " (this tenant)" : "")),
            ("Sign-in audience", sp.Str("signInAudience")),
            ("Homepage", sp.Str("homepage")),
            ("Login URL", sp.Str("loginUrl")),
            ("Reply URLs", sp.Str("replyUrls")),
            ("Service principal names", sp.Str("servicePrincipalNames")),
            ("Certificate expiry notifications", sp.Str("notificationEmailAddresses")),
            ("Azure resource", resourceId),
            ("App registration", appReg),
            ("Tags", sp.Str("tags")),
            ("Notes", sp.Str("notes")),
            ("Created", Json.Date(sp.Str("createdDateTime")))));

        if (!sp.Bool("accountEnabled")) Flags.Add(new Flag("info", "Sign-in is disabled for this application"));

        var tasks = new List<Task<Section>>
        {
            Lookups.ServicePrincipalSignIns(Api, appId, Flags, flagStale: ownTenant && !isMi),
            Lookups.AzureRoles(Api, spId),
            Lookups.EntraRoles(Api, new List<(string, Cell)> { (spId, new Cell("Direct")) }, Flags),
            Lookups.AppRoleAssignments(Api, "Application permissions granted to it",
                $"servicePrincipals/{spId}/appRoleAssignments?$top=999", flags: Flags),
            DelegatedGrants(spId, Flags),
            Lookups.ConditionalAccess(Api, new CaTarget { AppId = appId, ServicePrincipalId = spId }, Flags),
            Lookups.AppRoleAssignments(Api, "Users and groups assigned to this app",
                $"servicePrincipals/{spId}/appRoleAssignedTo?$top=999", showPrincipal: true),
            Owners(spId, ownTenant && !isMi),
            Lookups.Objects(Api, "Member of", $"servicePrincipals/{spId}/memberOf?{Lookups.ObjectSelect}&$top=999"),
            Risk(spId),
            Lookups.CredentialUsage(Api, appId),
            Lookups.AuditHistory(Api, spId),
            Lookups.RawJson(Api, $"servicePrincipals/{spId}")
        };
        // SAML signing certificates and other credentials live on the service principal, not the app registration
        Sections.Add(Lookups.Credentials(sp, "Certificates & secrets on the service principal", Flags, "service principal"));

        AddSections(await Task.WhenAll(tasks));
    });

    Task<Section> Owners(string spId, bool flagNone) =>
        Load("Owners", new[] { "Name", "Type", "Detail" }, async s =>
        {
            var inner = await Lookups.Objects(Api, "Owners", $"servicePrincipals/{spId}/owners?{Lookups.ObjectSelect}");
            if (inner.Error != null) throw new ApiException(0, inner.Error);
            foreach (var r in inner.Rows) s.Add(r);
            if (flagNone && inner.Rows.Count == 0) Flags.Add(new Flag("warn", "Enterprise application has no owners"));
        });

    Task<Section> Risk(string spId) =>
        Load("Identity Protection risk", Array.Empty<string>(), async s =>
        {
            try
            {
                var r = await Api.Graph(ApiClient.Beta($"identityProtection/riskyServicePrincipals/{spId}"));
                s.AddPair("Risk level", Status(r.Str("riskLevel")));
                s.AddPair("Risk state", r.Str("riskState"));
                s.AddPair("Risk detail", r.Str("riskDetail"));
                s.AddPair("Last updated", Json.Date(r.Str("riskLastUpdatedDateTime")));
                if (r.Str("riskState") == "atRisk")
                    Flags.Add(new Flag("bad", $"Workload identity risk: {r.Str("riskLevel")}"));
            }
            catch (ApiException ex) when (ex.Status == 404)
            {
                s.Note = "No risk recorded.";
            }
        });

    Task<Section> DelegatedGrants(string spId, ConcurrentBag<Flag> flags) =>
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
                var resName = res.ValueKind == JsonValueKind.Object ? res.Str("displayName") : g.Str("resourceId");
                var allUsers = g.Str("consentType") == "AllPrincipals";
                var userName = allUsers ? "All users (admin consent)"
                    : user.ValueKind == JsonValueKind.Object ? user.Str("displayName") : g.Str("principalId");
                var scopes = g.Str("scope").Trim();
                var risky = scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(Risky.DelegatedScopes.Contains).ToList();
                if (allUsers && risky.Count > 0)
                    flags.Add(new Flag("warn", $"Tenant-wide consent for {string.Join(", ", risky)} on {resName}"));
                s.Add(Link(resName, $"/ServicePrincipal/{g.Str("resourceId")}"),
                    new Cell(scopes, Css: risky.Count > 0 ? "warn" : null), new Cell(g.Str("consentType")),
                    g.Str("principalId") == "" ? new Cell(userName) : Link(userName, $"/User/{g.Str("principalId")}"));
            }
        });
}
