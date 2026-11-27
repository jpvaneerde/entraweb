using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

public class GroupModel(ApiClient api) : LookupPageModel(api)
{
    public Task<IActionResult> OnGetAsync(string id) => Run(async () =>
    {
        var g = await Api.Graph($"groups/{Uri.EscapeDataString(id)}?$select=id,displayName,description,mail,groupTypes," +
                                "securityEnabled,mailEnabled,isAssignableToRole,membershipRule,onPremisesSyncEnabled," +
                                "createdDateTime,assignedLicenses,visibility");
        var gid = g.Str("id");
        Kind = g.GroupKind() + " group";
        Heading = g.Str("displayName");
        Subtitle = g.Str("description");

        Sections.Add(KeyValues("Properties",
            ("Object ID", gid),
            ("Type", g.GroupKind()),
            ("Mail", g.Str("mail")),
            ("Visibility", g.Str("visibility")),
            ("Role-assignable", g.YesNo("isAssignableToRole")),
            ("Dynamic rule", g.Str("membershipRule")),
            ("Synced from on-premises", g.YesNo("onPremisesSyncEnabled")),
            ("Created", Json.Date(g.Str("createdDateTime")))));

        var tasks = new List<Task<Section>>
        {
            AssignedLicenses(g),
            Lookups.GroupPim(Api, "groupId", gid, showGroup: false),
            Lookups.Objects(Api, "Owners", $"groups/{gid}/owners?{Lookups.ObjectSelect}"),
            Lookups.Objects(Api, "Members (direct)", $"groups/{gid}/members?{Lookups.ObjectSelect}&$top=999"),
            Lookups.Objects(Api, "Member of", $"groups/{gid}/memberOf?{Lookups.ObjectSelect}&$top=999"),
            Lookups.AzureRoles(Api, gid),
            Lookups.AppRoleAssignments(Api, "App role assignments", $"groups/{gid}/appRoleAssignments?$top=999")
        };
        if (g.Bool("isAssignableToRole"))
            tasks.Insert(1, Lookups.EntraRoles(Api, new List<(string, Cell)> { (gid, new Cell("Direct")) }));

        AddSections(await Task.WhenAll(tasks));
    });

    Task<Section> AssignedLicenses(System.Text.Json.JsonElement g) =>
        Load("Licenses assigned by this group", new[] { "License (SKU)", "Disabled plans" }, async s =>
        {
            var licenses = g.Arr("assignedLicenses").ToList();
            if (licenses.Count == 0) return;
            var skus = await Api.SkuNames();
            foreach (var l in licenses)
                s.Add(new Cell(skus.GetValueOrDefault(l.Str("skuId"), l.Str("skuId"))),
                    new Cell(l.Arr("disabledPlans").Count().ToString()));
            s.Note = "Every member of this group gets these licenses (group-based licensing).";
        });
}
