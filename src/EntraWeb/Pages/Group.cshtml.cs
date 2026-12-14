using System.Text.Json;
using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

public class GroupModel(ApiClient api) : LookupPageModel(api)
{
    const string GroupSelect =
        "id,displayName,description,mail,mailNickname,proxyAddresses,groupTypes,securityEnabled,mailEnabled," +
        "isAssignableToRole,membershipRule,membershipRuleProcessingState,onPremisesSyncEnabled,onPremisesSamAccountName," +
        "onPremisesLastSyncDateTime,onPremisesProvisioningErrors,securityIdentifier,createdDateTime,renewedDateTime," +
        "expirationDateTime,assignedLicenses,visibility,resourceProvisioningOptions,classification";

    public Task<IActionResult> OnGetAsync(string id) => Run(async () =>
    {
        var g = await Api.Graph($"groups/{Uri.EscapeDataString(id)}?$select={GroupSelect}");
        var gid = g.Str("id");
        var isUnified = g.Strings("groupTypes").Contains("Unified");
        Kind = g.GroupKind() + " group";
        Heading = g.Str("displayName");
        Subtitle = g.Str("description").OrIfEmpty(g.Str("mail"));
        Links.Add(("Open in Entra", $"{EntraPortal}Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/{gid}"));

        var isTeam = g.Strings("resourceProvisioningOptions").Contains("Team");
        Sections.Add(KeyValues("Properties",
            ("Object ID", gid),
            ("Type", g.GroupKind() + (isTeam ? " (Team)" : "")),
            ("Mail", g.Str("mail")),
            ("Mail nickname", g.Str("mailNickname")),
            ("Visibility", g.Str("visibility")),
            ("Classification", g.Str("classification")),
            ("Role-assignable", g.YesNo("isAssignableToRole")),
            ("Dynamic rule", g.Str("membershipRule")),
            ("Dynamic rule processing", g.Str("membershipRuleProcessingState") == "" ? ""
                : Status(g.Str("membershipRuleProcessingState") == "On" ? "Active" : g.Str("membershipRuleProcessingState"))),
            ("Created", Json.Date(g.Str("createdDateTime"))),
            ("Last renewed", Json.Date(g.Str("renewedDateTime"))),
            ("Expires", Json.Date(g.Str("expirationDateTime"))),
            ("Cloud SID", g.Str("securityIdentifier")),
            ("Synced from on-premises", g.YesNo("onPremisesSyncEnabled")),
            ("On-premises account", g.Str("onPremisesSamAccountName")),
            ("Last sync", Json.Date(g.Str("onPremisesLastSyncDateTime"))),
            ("Proxy addresses", g.Str("proxyAddresses"))));

        if (g.Str("membershipRuleProcessingState") == "Paused")
            Flags.Add(new Flag("bad", "Dynamic membership processing is paused"));
        if (Json.DaysUntil(g.Str("expirationDateTime")) is { } exp && exp <= 30)
            Flags.Add(new Flag("warn", exp < 0 ? "Group has expired" : $"Group expires in {exp} day(s)"));
        if (g.Arr("onPremisesProvisioningErrors").Any())
            Flags.Add(new Flag("bad", "On-premises sync (provisioning) errors"));

        // Groups this group is nested in also count for Conditional Access targeting
        var groups = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [gid] = "this group" };
        try
        {
            foreach (var p in await Api.GraphList($"groups/{gid}/transitiveMemberOf/microsoft.graph.group?$select=id,displayName"))
                groups[p.Str("id")] = p.Str("displayName") + " (parent)";
        }
        catch (ApiException) { }

        var tasks = new List<Task<Section>>
        {
            Extra(gid, isUnified),
            AssignedLicenses(g),
            Lookups.LicenseErrors(Api, gid, Flags),
            Lookups.ConditionalAccess(Api, new CaTarget { Groups = groups }, Flags),
            Lookups.GroupPim(Api, "groupId", gid, showGroup: false),
            Lookups.Objects(Api, "Owners", $"groups/{gid}/owners?{Lookups.ObjectSelect}"),
            Lookups.Objects(Api, "Members (direct)", $"groups/{gid}/members?{Lookups.ObjectSelect}&$top=999"),
            Lookups.Objects(Api, "Member of", $"groups/{gid}/memberOf?{Lookups.ObjectSelect}&$top=999"),
            Lookups.AzureRoles(Api, gid),
            Lookups.AppRoleAssignments(Api, "App role assignments", $"groups/{gid}/appRoleAssignments?$top=999"),
            Lookups.GroupAccessPackages(Api, gid),
            Lookups.AdminUnits(Api, $"groups/{gid}/memberOf"),
            Lookups.AuditHistory(Api, gid),
            Lookups.RawJson(Api, $"groups/{gid}")
        };
        if (g.Bool("isAssignableToRole"))
            tasks.Insert(4, Lookups.EntraRoles(Api, new List<(string, Cell)> { (gid, new Cell("Direct")) }, Flags));

        AddSections(await Task.WhenAll(tasks));
    });

    /// <summary>Settings that can only be read separately (some only exist on Microsoft 365 groups).</summary>
    Task<Section> Extra(string gid, bool isUnified) =>
        Load("Mail, labels & writeback", Array.Empty<string>(), async s =>
        {
            if (isUnified)
            {
                try
                {
                    var x = await Api.Graph($"groups/{gid}?$select=hideFromAddressLists,hideFromOutlookClients,assignedLabels");
                    s.AddPair("Hidden from address lists", x.YesNo("hideFromAddressLists"));
                    s.AddPair("Hidden from Outlook clients", x.YesNo("hideFromOutlookClients"));
                    s.AddPair("Sensitivity label", string.Join(", ", x.Arr("assignedLabels").Select(l => l.Str("displayName"))));
                }
                catch (ApiException) { }
            }
            try
            {
                var w = await Api.Graph(ApiClient.Beta($"groups/{gid}?$select=writebackConfiguration"));
                if (w.Has("writebackConfiguration"))
                {
                    s.AddPair("Group writeback", w.YesNo("writebackConfiguration.isEnabled").OrIfEmpty("Default"));
                    s.AddPair("Writeback as", w.Str("writebackConfiguration.onPremisesGroupType"));
                }
            }
            catch (ApiException) { }
            if (s.Pairs == null) s.Note = "Nothing extra for this group type.";
        });

    Task<Section> AssignedLicenses(JsonElement g) =>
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
