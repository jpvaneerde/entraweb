using System.Text.Json;
using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

/// <summary>Tenant-wide reports. Each runs as the signed-in user.</summary>
public class ReportsModel(ApiClient api) : LookupPageModel(api)
{
    public sealed record ReportInfo(string Key, string Title, string Description);

    public static readonly ReportInfo[] All =
    {
        new("credentials", "Expiring secrets & certificates", "App registration secrets/certificates and SAML signing certificates expiring within 30 days or recently expired."),
        new("admins", "Privileged role assignments", "Who holds privileged Entra roles, and which assignments are permanently active instead of PIM-eligible."),
        new("stale-users", "Stale accounts", "Members and guests without a sign-in for 90+ days, or never."),
        new("stale-apps", "Unused applications", "Own enterprise applications without sign-ins for 90+ days."),
        new("guests", "Guests", "Pending invitations, guests that never signed in, and stale guests."),
        new("disabled-licensed", "Disabled but licensed", "Disabled accounts that still consume licenses."),
        new("license-errors", "License errors", "Groups with members whose group-based license assignment failed."),
        new("orphaned-apps", "Apps without owners", "App registrations and own enterprise applications that nobody owns."),
        new("risky-permissions", "High-risk permissions", "Apps holding high-risk application permissions, and tenant-wide consents for sensitive delegated scopes."),
    };

    public string? Name { get; set; }

    public Task<IActionResult> OnGetAsync(string? name) => Run(async () =>
    {
        Name = name;
        var info = All.FirstOrDefault(r => r.Key == name);
        if (info == null)
        {
            Heading = "Reports";
            Subtitle = "Tenant-wide checks, read with your own permissions.";
            return;
        }
        Heading = info.Title;
        Subtitle = info.Description;
        Kind = "Report";

        var sections = name switch
        {
            "credentials" => new[] { await Credentials() },
            "admins" => await Admins(),
            "stale-users" => await StaleUsers(),
            "stale-apps" => new[] { await StaleApps() },
            "guests" => await Guests(),
            "disabled-licensed" => new[] { await DisabledLicensed() },
            "license-errors" => new[] { await LicenseErrors() },
            "orphaned-apps" => await Orphaned(),
            "risky-permissions" => await RiskyPermissions(),
            _ => Array.Empty<Section>()
        };
        AddSections(sections);
    });

    // ---------------------------------------------------------------------

    Task<Section> Credentials() =>
        Load("Credentials", new[] { "Object", "Kind", "Credential", "Description", "Expires", "Status" }, async s =>
        {
            var apps = Api.GraphList("applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999", max: 10000);
            var sps = Api.GraphList("servicePrincipals?$select=id,appId,displayName,keyCredentials,passwordCredentials,preferredSingleSignOnMode&$top=999", max: 10000);
            await Task.WhenAll(apps, sps);

            var rows = new List<(int Days, Cell[] Cells)>();
            void Scan(JsonElement o, string kind, string link)
            {
                var creds = o.Arr("passwordCredentials").Select(x => (Type: "Secret", C: x))
                    .Concat(o.Arr("keyCredentials").Select(x => (Type: x.Str("usage") == "Sign" ? "Signing certificate" : "Certificate", C: x)));
                foreach (var (type, c) in creds)
                {
                    var days = Json.DaysUntil(c.Str("endDateTime"));
                    if (days is null or > 30 or < -90) continue;
                    var status = days < 0 ? $"Expired {-days} day(s) ago" : $"Expires in {days} day(s)";
                    rows.Add((days.Value, new[]
                    {
                        Link(o.Str("displayName"), link), new Cell(kind), new Cell(type),
                        new Cell(c.Str("displayName").OrIfEmpty(c.Str("hint"))), new Cell(Json.Date(c.Str("endDateTime"))), Status(status)
                    }));
                }
            }
            foreach (var a in apps.Result) Scan(a, "App registration", $"/Application/{a.Str("id")}");
            foreach (var sp in sps.Result) Scan(sp, "Enterprise app", $"/ServicePrincipal/{sp.Str("id")}");
            foreach (var r in rows.OrderBy(r => r.Days)) s.Add(r.Cells);
            s.Note = "Expiring within 30 days, or expired in the last 90 days.";
        });

    async Task<Section[]> Admins()
    {
        var defs = await Api.RoleDefs();
        var active = Load("Active privileged assignments", new[] { "Principal", "Type", "Role", "Assignment", "Scope", "End" }, async s =>
        {
            var items = await Api.GraphList("roleManagement/directory/roleAssignmentScheduleInstances?$top=999", max: 10000);
            await AddRoleRows(s, items.Where(i => defs.TryGetValue(i.Str("roleDefinitionId"), out var d) && d.Privileged).ToList(), defs, true);
            s.Note = "Permanent (Assigned, no end date) assignments are highlighted: these should usually be PIM-eligible.";
        });
        var eligible = Load("Eligible privileged assignments", new[] { "Principal", "Type", "Role", "Assignment", "Scope", "End" }, async s =>
        {
            var items = await Api.GraphList("roleManagement/directory/roleEligibilityScheduleInstances?$top=999", max: 10000);
            await AddRoleRows(s, items.Where(i => defs.TryGetValue(i.Str("roleDefinitionId"), out var d) && d.Privileged).ToList(), defs, false);
        });
        return await Task.WhenAll(active, eligible);
    }

    async Task AddRoleRows(Section s, List<JsonElement> items, Dictionary<string, ApiClient.RoleDef> defs, bool active)
    {
        var principals = await Api.GetByIds(items.Select(i => i.Str("principalId")));
        foreach (var i in items.OrderBy(i => defs[i.Str("roleDefinitionId")].Name))
        {
            principals.TryGetValue(i.Str("principalId"), out var p);
            var name = p.ValueKind == JsonValueKind.Object ? p.Str("displayName") : i.Str("principalId");
            var type = p.ValueKind == JsonValueKind.Object ? p.ODataType() : "";
            var assignment = active ? i.Str("assignmentType") : "Eligible";
            var permanent = active && assignment == "Assigned" && i.Str("endDateTime") == "";
            s.Add(Link(name, Json.LinkFor(type, i.Str("principalId"))), new Cell(type),
                new Cell(defs[i.Str("roleDefinitionId")].Name),
                new Cell(permanent ? "Permanent" : assignment, Css: permanent ? "warn" : active ? "ok" : "elig"),
                new Cell(i.Str("directoryScopeId") is "/" or "" ? "Directory" : i.Str("directoryScopeId")),
                new Cell(Json.End(i.Str("endDateTime"))));
        }
    }

    async Task<List<JsonElement>> UsersWithSignIns(string filter = "") =>
        await Api.GraphList("users?$select=id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,externalUserState,signInActivity&$top=999"
                            + (filter == "" ? "" : "&$filter=" + ApiClient.Q(filter)), max: 20000);

    static string LastSignIn(JsonElement u) =>
        new[] { u.Str("signInActivity.lastSignInDateTime"), u.Str("signInActivity.lastNonInteractiveSignInDateTime"),
                u.Str("signInActivity.lastSuccessfulSignInDateTime") }.Where(x => x != "").DefaultIfEmpty("").Max() ?? "";

    async Task<Section[]> StaleUsers()
    {
        var members = new Section("Members", "User", "UPN", "Enabled", "Last sign-in", "Created");
        var guests = new Section("Guests", "User", "UPN", "Enabled", "Last sign-in", "Created");
        try
        {
            foreach (var u in (await UsersWithSignIns()).OrderBy(LastSignIn))
            {
                var last = LastSignIn(u);
                var days = Json.DaysUntil(last);
                var age = Json.DaysUntil(u.Str("createdDateTime"));
                var stale = last == "" ? age is < -30 : days is < -90;
                if (!stale) continue;
                (u.Str("userType") == "Guest" ? guests : members).Add(
                    Link(u.Str("displayName"), $"/User/{u.Str("id")}"), new Cell(u.Str("userPrincipalName")),
                    Status(u.YesNo("accountEnabled")),
                    new Cell(last == "" ? "Never" : $"{Json.Date(last)} ({-days} days ago)", Css: last == "" ? "warn" : null),
                    new Cell(Json.Date(u.Str("createdDateTime"))));
            }
            members.Note = guests.Note = "No sign-in for 90+ days, or never signed in (accounts older than 30 days). Needs AuditLog.Read.All and Entra ID P1.";
        }
        catch (ApiException ex) { members.Error = ex.Message; }
        return new[] { members, guests };
    }

    async Task<Section[]> Guests()
    {
        var pending = new Section("Invitation not accepted", "Guest", "Email / UPN", "Invited");
        var never = new Section("Never signed in", "Guest", "Email / UPN", "Created");
        var stale = new Section("No sign-in for 90+ days", "Guest", "Email / UPN", "Last sign-in");
        try
        {
            foreach (var u in await UsersWithSignIns("userType eq 'Guest'"))
            {
                var link = Link(u.Str("displayName"), $"/User/{u.Str("id")}");
                var last = LastSignIn(u);
                if (u.Str("externalUserState") == "PendingAcceptance")
                    pending.Add(link, new Cell(u.Str("userPrincipalName")), new Cell(Json.Date(u.Str("createdDateTime"))));
                else if (last == "")
                    never.Add(link, new Cell(u.Str("userPrincipalName")), new Cell(Json.Date(u.Str("createdDateTime"))));
                else if (Json.DaysUntil(last) is < -90)
                    stale.Add(link, new Cell(u.Str("userPrincipalName")), new Cell(Json.Date(last)));
            }
        }
        catch (ApiException ex) { pending.Error = ex.Message; }
        return new[] { pending, never, stale };
    }

    Task<Section> StaleApps() =>
        Load("Own enterprise applications", new[] { "Application", "App ID", "Last sign-in", "Created" }, async s =>
        {
            var spsT = Api.GraphList("servicePrincipals?$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,createdDateTime&$top=999", max: 20000);
            var actT = Api.GraphList(ApiClient.Beta("reports/servicePrincipalSignInActivities?$top=999"), max: 20000);
            await Task.WhenAll(spsT, actT);
            var last = actT.Result.ToDictionary(a => a.Str("appId"), a => a.Str("lastSignInActivity.lastSignInDateTime"), StringComparer.OrdinalIgnoreCase);
            var tenant = Api.TenantId;
            foreach (var sp in spsT.Result
                         .Where(sp => sp.Str("servicePrincipalType") == "Application"
                                      && sp.Str("appOwnerOrganizationId").Equals(tenant, StringComparison.OrdinalIgnoreCase))
                         .OrderBy(sp => last.GetValueOrDefault(sp.Str("appId"), "")))
            {
                var l = last.GetValueOrDefault(sp.Str("appId"), "");
                var days = Json.DaysUntil(l);
                if (l != "" && days is >= -90) continue;
                s.Add(Link(sp.Str("displayName"), $"/ServicePrincipal/{sp.Str("id")}"), new Cell(sp.Str("appId")),
                    new Cell(l == "" ? "Never (in report window)" : Json.Date(l), Css: l == "" ? "warn" : null),
                    new Cell(Json.Date(sp.Str("createdDateTime"))));
            }
            s.Note = "Apps registered in this tenant without sign-ins for 90+ days. Needs AuditLog.Read.All and Entra ID P1.";
        });

    Task<Section> DisabledLicensed() =>
        Load("Disabled accounts with licenses", new[] { "User", "UPN", "Licenses" }, async s =>
        {
            var filter = ApiClient.Q("accountEnabled eq false and assignedLicenses/$count ne 0");
            var users = await Api.GraphList($"users?$filter={filter}&$count=true&$select=id,displayName,userPrincipalName,assignedLicenses&$top=999",
                eventual: true, max: 20000);
            var skus = await Api.SkuNames();
            foreach (var u in users.OrderBy(u => u.Str("displayName")))
                s.Add(Link(u.Str("displayName"), $"/User/{u.Str("id")}"), new Cell(u.Str("userPrincipalName")),
                    new Cell(string.Join(", ", u.Arr("assignedLicenses").Select(l => skus.GetValueOrDefault(l.Str("skuId"), l.Str("skuId"))))));
        });

    Task<Section> LicenseErrors() =>
        Load("Groups with license errors", new[] { "Group", "Members with errors" }, async s =>
        {
            var groups = await Api.GraphList($"groups?$filter={ApiClient.Q("hasMembersWithLicenseErrors eq true")}&$select=id,displayName");
            foreach (var g in groups)
            {
                var members = await Api.GraphList($"groups/{g.Str("id")}/membersWithLicenseErrors?$select=id", max: 1000);
                s.Add(Link(g.Str("displayName"), $"/Group/{g.Str("id")}#members-with-license-errors"), new Cell(members.Count.ToString(), Css: "bad"));
            }
            s.Note = "Open a group to see each member's error.";
        });

    async Task<Section[]> Orphaned()
    {
        var apps = Load("App registrations without owners", new[] { "Application", "App ID", "Created" }, async s =>
        {
            var items = await Api.GraphList("applications?$select=id,appId,displayName,createdDateTime&$expand=owners($select=id)&$top=999", max: 10000);
            foreach (var a in items.Where(a => !a.Arr("owners").Any()).OrderBy(a => a.Str("displayName")))
                s.Add(Link(a.Str("displayName"), $"/Application/{a.Str("id")}"), new Cell(a.Str("appId")), new Cell(Json.Date(a.Str("createdDateTime"))));
        });
        var sps = Load("Own enterprise applications without owners", new[] { "Application", "App ID", "Created" }, async s =>
        {
            var tenant = Api.TenantId;
            var items = await Api.GraphList("servicePrincipals?$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,createdDateTime&$expand=owners($select=id)&$top=999", max: 20000);
            foreach (var a in items.Where(a => a.Str("servicePrincipalType") == "Application"
                                               && a.Str("appOwnerOrganizationId").Equals(tenant, StringComparison.OrdinalIgnoreCase)
                                               && !a.Arr("owners").Any()).OrderBy(a => a.Str("displayName")))
                s.Add(Link(a.Str("displayName"), $"/ServicePrincipal/{a.Str("id")}"), new Cell(a.Str("appId")), new Cell(Json.Date(a.Str("createdDateTime"))));
        });
        return await Task.WhenAll(apps, sps);
    }

    async Task<Section[]> RiskyPermissions()
    {
        // Microsoft Graph, Office 365 Exchange Online, Office 365 SharePoint Online
        string[] resourceAppIds = { "00000003-0000-0000-c000-000000000000", "00000002-0000-0ff1-ce00-000000000000", "00000003-0000-0ff1-ce00-000000000000" };

        var appPerms = Load("Apps with high-risk application permissions", new[] { "Application", "API", "Permission", "Granted" }, async s =>
        {
            foreach (var resAppId in resourceAppIds)
            {
                var res = await Api.ServicePrincipalByAppId(resAppId);
                if (res == null) continue;
                var roles = res.Value.Arr("appRoles").ToDictionary(r => r.Str("id"), r => r.Str("value"), StringComparer.OrdinalIgnoreCase);
                var assigned = await Api.GraphList($"servicePrincipals/{res.Value.Str("id")}/appRoleAssignedTo?$top=999", max: 20000);
                foreach (var a in assigned.OrderBy(a => a.Str("principalDisplayName")))
                {
                    var perm = roles.GetValueOrDefault(a.Str("appRoleId"), a.Str("appRoleId"));
                    if (!Risky.AppPermissions.Contains(perm)) continue;
                    s.Add(Link(a.Str("principalDisplayName"), $"/ServicePrincipal/{a.Str("principalId")}"),
                        new Cell(res.Value.Str("displayName")), new Cell(perm, Css: "bad"), new Cell(Json.Date(a.Str("createdDateTime"))));
                }
            }
        });

        var consents = Load("Tenant-wide consents for sensitive delegated scopes", new[] { "Application", "API", "Sensitive scopes" }, async s =>
        {
            var grants = await Api.GraphList($"oauth2PermissionGrants?$filter={ApiClient.Q("consentType eq 'AllPrincipals'")}&$top=999", max: 20000);
            var risky = grants.Select(g => (G: g, Scopes: g.Str("scope").Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Where(Risky.DelegatedScopes.Contains).ToList()))
                .Where(x => x.Scopes.Count > 0).ToList();
            var names = await Api.GetByIds(risky.SelectMany(x => new[] { x.G.Str("clientId"), x.G.Str("resourceId") }));
            foreach (var (g, scopes) in risky)
            {
                names.TryGetValue(g.Str("clientId"), out var c);
                names.TryGetValue(g.Str("resourceId"), out var r);
                s.Add(Link(c.ValueKind == JsonValueKind.Object ? c.Str("displayName") : g.Str("clientId"), $"/ServicePrincipal/{g.Str("clientId")}"),
                    new Cell(r.ValueKind == JsonValueKind.Object ? r.Str("displayName") : g.Str("resourceId")),
                    new Cell(string.Join(" ", scopes), Css: "warn"));
            }
        });

        return await Task.WhenAll(appPerms, consents);
    }
}
