using System.Text.Json;
using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

public class UserModel(ApiClient api) : LookupPageModel(api)
{
    const string UserSelect =
        "id,displayName,userPrincipalName,mail,accountEnabled,userType,jobTitle,department,companyName," +
        "usageLocation,employeeId,createdDateTime,onPremisesSyncEnabled,onPremisesSamAccountName," +
        "onPremisesDistinguishedName,onPremisesLastSyncDateTime,licenseAssignmentStates,assignedLicenses";

    const string GroupSelect =
        "id,displayName,groupTypes,securityEnabled,mailEnabled,isAssignableToRole,assignedLicenses";

    public Task<IActionResult> OnGetAsync(string id) => Run(async () =>
    {
        var u = await Api.Graph($"users/{Uri.EscapeDataString(id)}?$select={UserSelect}");
        var oid = u.Str("id");
        Kind = u.Str("userType").OrIfEmpty("User");
        Heading = u.Str("displayName");
        Subtitle = u.Str("userPrincipalName");

        Sections.Add(KeyValues("Properties",
            ("Object ID", oid),
            ("User principal name", u.Str("userPrincipalName")),
            ("Mail", u.Str("mail")),
            ("Account enabled", Status(u.YesNo("accountEnabled"))),
            ("User type", u.Str("userType")),
            ("Job title", u.Str("jobTitle")),
            ("Department", u.Str("department")),
            ("Company", u.Str("companyName")),
            ("Employee ID", u.Str("employeeId")),
            ("Usage location", u.Str("usageLocation")),
            ("Created", Json.Date(u.Str("createdDateTime"))),
            ("Synced from on-premises", u.YesNo("onPremisesSyncEnabled")),
            ("On-premises account", u.Str("onPremisesSamAccountName")),
            ("On-premises DN", u.Str("onPremisesDistinguishedName")),
            ("Last sync", Json.Date(u.Str("onPremisesLastSyncDateTime")))));

        // Group memberships are needed by several sections, so load them first.
        List<JsonElement> transitive = new(), direct = new();
        string? groupsError = null;
        try
        {
            var t = Api.GraphList($"users/{oid}/transitiveMemberOf/microsoft.graph.group?$select={GroupSelect}&$top=999", max: 5000);
            var d = Api.GraphList($"users/{oid}/memberOf/microsoft.graph.group?$select=id&$top=999", max: 5000);
            await Task.WhenAll(t, d);
            transitive = t.Result;
            direct = d.Result;
        }
        catch (ApiException ex)
        {
            groupsError = ex.Message;
        }

        var groupNames = transitive.ToDictionary(g => g.Str("id"), g => g.Str("displayName"), StringComparer.OrdinalIgnoreCase);
        var directIds = direct.Select(g => g.Str("id")).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Principals for Entra role lookups: the user + role-assignable groups it belongs to
        var rolePrincipals = new List<(string Id, Cell Via)> { (oid, new Cell("Direct")) };
        rolePrincipals.AddRange(transitive.Where(g => g.Bool("isAssignableToRole"))
            .Select(g => (g.Str("id"), Link("Group: " + g.Str("displayName"), $"/Group/{g.Str("id")}"))));

        var sections = await Task.WhenAll(
            Licenses(u, groupNames),
            ServicePlans(oid),
            Groups(transitive, directIds, groupsError),
            Lookups.EntraRoles(Api, rolePrincipals),
            Lookups.GroupPim(Api, "principalId", oid, showGroup: true),
            Lookups.AzureRoles(Api, oid),
            Lookups.AppRoleAssignments(Api, "App role assignments", $"users/{oid}/appRoleAssignments?$top=999"),
            Lookups.Objects(Api, "Owned objects", $"users/{oid}/ownedObjects?{Lookups.ObjectSelect}&$top=999"));
        AddSections(sections);
    });

    Task<Section> Licenses(JsonElement u, Dictionary<string, string> groupNames) =>
        Load("Licenses", new[] { "License (SKU)", "Assigned via", "State", "Disabled plans", "Error" }, async s =>
        {
            var skus = await Api.SkuNames();
            var states = u.Arr("licenseAssignmentStates").ToList();

            // Resolve groups we didn't see in the membership list (e.g. not readable)
            var missing = states.Select(st => st.Str("assignedByGroup"))
                .Where(g => g != "" && !groupNames.ContainsKey(g)).ToList();
            if (missing.Count > 0)
            {
                foreach (var (id, obj) in await Api.GetByIds(missing))
                    groupNames[id] = obj.Str("displayName");
            }

            foreach (var st in states.OrderBy(st => skus.GetValueOrDefault(st.Str("skuId"), st.Str("skuId"))))
            {
                var sku = skus.GetValueOrDefault(st.Str("skuId"), st.Str("skuId"));
                var gid = st.Str("assignedByGroup");
                var via = gid == "" ? new Cell("Direct")
                    : Link("Group: " + groupNames.GetValueOrDefault(gid, gid), $"/Group/{gid}");
                var error = st.Str("error") is "None" or "" ? "" : st.Str("error");
                s.Add(new Cell(sku), via, Status(st.Str("state")),
                    new Cell(st.Arr("disabledPlans").Count().ToString()), new Cell(error, Css: error == "" ? null : "bad"));
            }
        });

    Task<Section> ServicePlans(string oid) =>
        Load("Service plans", new[] { "License (SKU)", "Service plan", "Status", "Applies to" }, async s =>
        {
            var details = await Api.GraphList($"users/{oid}/licenseDetails");
            foreach (var d in details.OrderBy(d => d.Str("skuPartNumber")))
            {
                foreach (var p in d.Arr("servicePlans")
                             .OrderBy(p => p.Str("provisioningStatus") == "Success" ? 0 : 1)
                             .ThenBy(p => p.Str("servicePlanName")))
                {
                    s.Add(new Cell(d.Str("skuPartNumber")), new Cell(p.Str("servicePlanName")),
                        Status(p.Str("provisioningStatus")), new Cell(p.Str("appliesTo")));
                }
            }
            s.Note = "Success = enabled. Disabled = switched off in the license assignment.";
        });

    Task<Section> Groups(List<JsonElement> transitive, HashSet<string> directIds, string? error) =>
        Load("Group memberships", new[] { "Group", "Type", "Membership", "License group", "Role-assignable" }, async s =>
        {
            if (error != null) throw new ApiException(0, error);
            var skus = transitive.Any(g => g.Arr("assignedLicenses").Any())
                ? await Api.SkuNames() : new Dictionary<string, string>();

            foreach (var g in transitive.OrderBy(g => directIds.Contains(g.Str("id")) ? 0 : 1).ThenBy(g => g.Str("displayName")))
            {
                var lic = string.Join(", ", g.Arr("assignedLicenses")
                    .Select(l => skus.GetValueOrDefault(l.Str("skuId"), l.Str("skuId"))));
                s.Add(Link(g.Str("displayName"), $"/Group/{g.Str("id")}"), new Cell(g.GroupKind()),
                    new Cell(directIds.Contains(g.Str("id")) ? "Direct" : "Inherited (nested)"),
                    new Cell(lic, Css: lic == "" ? null : "ok"),
                    new Cell(g.Bool("isAssignableToRole") ? "Yes" : ""));
            }
        });
}
