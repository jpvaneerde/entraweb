using System.Text.Json;
using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

public class UserModel(ApiClient api) : LookupPageModel(api)
{
    const string UserSelect =
        "id,displayName,givenName,surname,userPrincipalName,mail,otherMails,proxyAddresses,accountEnabled,userType," +
        "jobTitle,department,companyName,officeLocation,city,country,usageLocation,preferredLanguage,mobilePhone,businessPhones," +
        "employeeId,employeeType,employeeHireDate,employeeOrgData,createdDateTime,creationType," +
        "externalUserState,externalUserStateChangeDateTime,identities,securityIdentifier," +
        "lastPasswordChangeDateTime,passwordPolicies,signInSessionsValidFromDateTime," +
        "onPremisesSyncEnabled,onPremisesLastSyncDateTime,onPremisesSamAccountName,onPremisesDistinguishedName," +
        "onPremisesDomainName,onPremisesUserPrincipalName,onPremisesImmutableId,onPremisesSecurityIdentifier," +
        "onPremisesExtensionAttributes,onPremisesProvisioningErrors,licenseAssignmentStates,assignedLicenses";

    const string GroupSelect =
        "id,displayName,groupTypes,securityEnabled,mailEnabled,isAssignableToRole,assignedLicenses";

    public Task<IActionResult> OnGetAsync(string id) => Run(async () =>
    {
        var u = await Api.Graph($"users/{Uri.EscapeDataString(id)}?$select={UserSelect}");
        var oid = u.Str("id");
        var isGuest = u.Str("userType") == "Guest";
        Kind = isGuest ? "Guest" : "Member";
        Heading = u.Str("displayName");
        Subtitle = u.Str("userPrincipalName");
        CompareId = oid;
        Links.Add(("Open in Entra", $"{EntraPortal}Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/{oid}"));

        AddPropertySections(u, isGuest);

        // Group memberships and active roles feed several sections (licenses, roles, Conditional Access)
        List<JsonElement> transitive = new(), direct = new(), activeRoles = new();
        string? groupsError = null;
        try
        {
            var t = Api.GraphList($"users/{oid}/transitiveMemberOf/microsoft.graph.group?$select={GroupSelect}&$top=999", max: 5000);
            var d = Api.GraphList($"users/{oid}/memberOf/microsoft.graph.group?$select=id&$top=999", max: 5000);
            var r = Api.GraphList($"users/{oid}/transitiveMemberOf/microsoft.graph.directoryRole?$select=id,displayName,roleTemplateId");
            await Task.WhenAll(t, d, r);
            (transitive, direct, activeRoles) = (t.Result, d.Result, r.Result);
        }
        catch (ApiException ex)
        {
            groupsError = ex.Message;
        }

        var groupNames = transitive.ToDictionary(g => g.Str("id"), g => g.Str("displayName"), StringComparer.OrdinalIgnoreCase);
        var directIds = direct.Select(g => g.Str("id")).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var rolePrincipals = new List<(string Id, Cell Via)> { (oid, new Cell("Direct")) };
        rolePrincipals.AddRange(transitive.Where(g => g.Bool("isAssignableToRole"))
            .Select(g => (g.Str("id"), Link("Group: " + g.Str("displayName"), $"/Group/{g.Str("id")}"))));

        var caTarget = new CaTarget
        {
            UserId = oid,
            IsGuest = isGuest,
            Groups = new Dictionary<string, string>(groupNames, StringComparer.OrdinalIgnoreCase),
            Roles = activeRoles.GroupBy(r => r.Str("roleTemplateId"))
                .ToDictionary(g => g.Key, g => g.First().Str("displayName"), StringComparer.OrdinalIgnoreCase)
        };

        var tasks = new List<Task<Section>>
        {
            Lookups.UserSignIns(Api, oid, isGuest, u.Str("createdDateTime"), Flags),
            Lookups.AuthMethods(Api, oid, Flags),
            Lookups.UserRisk(Api, oid, Flags),
            Lookups.ConditionalAccess(Api, caTarget, Flags),
            Licenses(u, groupNames),
            ServicePlans(oid),
            Groups(transitive, directIds, groupsError),
            Lookups.EntraRoles(Api, rolePrincipals, Flags),
            Lookups.GroupPim(Api, "principalId", oid, showGroup: true),
            Lookups.AzureRoles(Api, oid),
            Lookups.AdminUnits(Api, $"users/{oid}/memberOf"),
            Lookups.AccessPackages(Api, oid),
            Lookups.AppRoleAssignments(Api, "App role assignments", $"users/{oid}/appRoleAssignments?$top=999"),
            Lookups.UserConsents(Api, oid),
            Lookups.Objects(Api, "Owned objects", $"users/{oid}/ownedObjects?{Lookups.ObjectSelect}&$top=999"),
            Lookups.Devices(Api, oid),
            Lookups.Manager(Api, oid),
            Lookups.Objects(Api, "Direct reports", $"users/{oid}/directReports?{Lookups.ObjectSelect}&$top=999"),
        };
        if (isGuest) tasks.Add(Lookups.Objects(Api, "Sponsors", $"users/{oid}/sponsors?{Lookups.ObjectSelect}"));
        tasks.Add(Lifecycle(u));
        tasks.Add(Task.FromResult(OnPremises(u)));
        tasks.Add(Task.FromResult(Addresses(u)));
        tasks.Add(Lookups.AuditHistory(Api, oid));
        tasks.Add(Lookups.RawJson(Api, ApiClient.Beta($"users/{oid}")));

        AddSections(await Task.WhenAll(tasks));
    });

    void AddPropertySections(JsonElement u, bool isGuest)
    {
        Sections.Add(KeyValues("Properties",
            ("Object ID", u.Str("id")),
            ("User principal name", u.Str("userPrincipalName")),
            ("Mail", u.Str("mail")),
            ("Account enabled", Status(u.YesNo("accountEnabled"))),
            ("User type", u.Str("userType")),
            ("Job title", u.Str("jobTitle")),
            ("Department", u.Str("department")),
            ("Company", u.Str("companyName")),
            ("Office", u.Str("officeLocation")),
            ("City / country", $"{u.Str("city")} {u.Str("country")}".Trim()),
            ("Usage location", u.Str("usageLocation")),
            ("Preferred language", u.Str("preferredLanguage")),
            ("Mobile phone", u.Str("mobilePhone")),
            ("Business phones", u.Str("businessPhones"))));

        var pwPolicies = u.Str("passwordPolicies");
        Sections.Add(KeyValues("Account & password",
            ("Created", Json.Date(u.Str("createdDateTime"))),
            ("Creation type", u.Str("creationType")),
            ("Guest invitation", u.Str("externalUserState") == "" ? ""
                : $"{u.Str("externalUserState")} since {Json.Date(u.Str("externalUserStateChangeDateTime"))}"),
            ("Last password change", Json.Date(u.Str("lastPasswordChangeDateTime"))),
            ("Password policies", pwPolicies.OrIfEmpty("Default")),
            ("Sessions valid from", Json.Date(u.Str("signInSessionsValidFromDateTime"))),
            ("Cloud SID", u.Str("securityIdentifier"))));

        // Health flags from properties
        var licensed = u.Arr("assignedLicenses").Any();
        if (!u.Bool("accountEnabled") && licensed)
            Flags.Add(new Flag("warn", "Account disabled but still licensed"));
        if (pwPolicies.Contains("DisablePasswordExpiration"))
            Flags.Add(new Flag("info", "Password never expires"));
        if (pwPolicies.Contains("DisableStrongPassword"))
            Flags.Add(new Flag("warn", "Strong password requirement disabled"));
        if (isGuest && u.Str("externalUserState") == "PendingAcceptance")
            Flags.Add(new Flag("warn", "Guest invitation not accepted"));
        if (u.Arr("onPremisesProvisioningErrors").Any())
            Flags.Add(new Flag("bad", "On-premises sync (provisioning) errors"));
        if (u.Arr("licenseAssignmentStates").Any(st => st.Str("error") is not ("None" or "")))
            Flags.Add(new Flag("bad", "License assignment error"));
    }

    Task<Section> Lifecycle(JsonElement u) =>
        Load("Lifecycle", Array.Empty<string>(), async s =>
        {
            s.AddPair("Employee ID", u.Str("employeeId"));
            s.AddPair("Employee type", u.Str("employeeType"));
            s.AddPair("Hire date", Json.Date(u.Str("employeeHireDate")));
            s.AddPair("Cost center", u.Str("employeeOrgData.costCenter"));
            s.AddPair("Division", u.Str("employeeOrgData.division"));
            try
            {
                // Separate call: reading the leave date needs User-LifeCycleInfo.Read.All
                var l = await Api.Graph($"users/{u.Str("id")}?$select=employeeLeaveDateTime");
                var leave = l.Str("employeeLeaveDateTime");
                s.AddPair("Leave date", Json.Date(leave));
                if (Json.DaysUntil(leave) is < 0 && u.Bool("accountEnabled"))
                    Flags.Add(new Flag("warn", "Leave date has passed but the account is still enabled"));
            }
            catch (ApiException)
            {
                s.Note = "Leave date not readable (needs User-LifeCycleInfo.Read.All).";
            }
        });

    static Section OnPremises(JsonElement u)
    {
        var s = KeyValues("On-premises sync",
            ("Synced from on-premises", u.YesNo("onPremisesSyncEnabled")),
            ("Last sync", Json.Date(u.Str("onPremisesLastSyncDateTime"))),
            ("Domain", u.Str("onPremisesDomainName")),
            ("sAMAccountName", u.Str("onPremisesSamAccountName")),
            ("On-premises UPN", u.Str("onPremisesUserPrincipalName")),
            ("Distinguished name", u.Str("onPremisesDistinguishedName")),
            ("Immutable ID (sourceAnchor)", u.Str("onPremisesImmutableId")),
            ("On-premises SID", u.Str("onPremisesSecurityIdentifier")));
        for (var i = 1; i <= 15; i++)
            s.AddPair($"extensionAttribute{i}", u.Str($"onPremisesExtensionAttributes.extensionAttribute{i}"));
        foreach (var e in u.Arr("onPremisesProvisioningErrors"))
            s.AddPair("Provisioning error", new Cell(
                $"{e.Str("category")} on {e.Str("propertyCausingError")}: {e.Str("value")} ({Json.Date(e.Str("occurredDateTime"))})", Css: "bad"));
        if (s.Pairs == null || s.Pairs.Count == 0) s.Note = "Cloud-only account.";
        return s;
    }

    static Section Addresses(JsonElement u)
    {
        var s = new Section("Addresses & sign-in identities", "Type", "Value", "Detail");
        foreach (var p in u.Strings("proxyAddresses").OrderBy(p => p.StartsWith("SMTP:", StringComparison.Ordinal) ? 0 : 1))
        {
            var primary = p.StartsWith("SMTP:", StringComparison.Ordinal);
            var colon = p.IndexOf(':');
            s.Add(new Cell("Proxy address"), new Cell(colon > 0 ? p[(colon + 1)..] : p, Css: primary ? "ok" : null),
                new Cell(primary ? "Primary SMTP" : colon > 0 ? p[..colon].ToLowerInvariant() : ""));
        }
        foreach (var m in u.Strings("otherMails")) s.Add(new Cell("Other email"), new Cell(m), new Cell(""));
        foreach (var i in u.Arr("identities"))
            s.Add(new Cell("Sign-in identity"), new Cell(i.Str("issuerAssignedId").OrIfEmpty(i.Str("issuer"))),
                new Cell($"{i.Str("signInType")} @ {i.Str("issuer")}"));
        return s;
    }

    Task<Section> Licenses(JsonElement u, Dictionary<string, string> groupNames) =>
        Load("Licenses", new[] { "License (SKU)", "Assigned via", "State", "Disabled plans", "Error" }, async s =>
        {
            var skus = await Api.SkuNames();
            var states = u.Arr("licenseAssignmentStates").ToList();

            var missing = states.Select(st => st.Str("assignedByGroup"))
                .Where(g => g != "" && !groupNames.ContainsKey(g)).ToList();
            if (missing.Count > 0)
            {
                foreach (var (gid, obj) in await Api.GetByIds(missing))
                    groupNames[gid] = obj.Str("displayName");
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
                    var status = p.Str("provisioningStatus") switch
                    {
                        "Success" => "Enabled",
                        "Disabled" => "Disabled",
                        "PendingProvisioning" => "Pending (provisioning)",
                        "PendingInput" => "Pending (input needed)",
                        "PendingActivation" => "Pending (activation)",
                        var x => x
                    };
                    s.Add(new Cell(d.Str("skuPartNumber")), new Cell(p.Str("servicePlanName")), Status(status),
                        new Cell(p.Str("appliesTo") == "Company" ? "Tenant" : p.Str("appliesTo")));
                }
            }
            s.Note = "Enabled = provisioned and usable. Disabled = switched off in the license assignment. "
                     + "Pending (input needed) usually means the usage location is missing. Tenant = organization-wide service.";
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
