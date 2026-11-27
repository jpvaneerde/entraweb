using System.Collections.Concurrent;
using System.Text.Json;
using static EntraWeb.Services.Section;

namespace EntraWeb.Services;

/// <summary>Who/what a Conditional Access lookup is for.</summary>
public sealed class CaTarget
{
    public string? UserId { get; init; }
    public bool IsGuest { get; init; }

    /// <summary>Groups that count for targeting: the user's transitive groups, or the group itself + its parents.</summary>
    public Dictionary<string, string> Groups { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Active directory roles by template id → name.</summary>
    public Dictionary<string, string> Roles { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    public string? AppId { get; init; }
    public string? ServicePrincipalId { get; init; }
}

public static partial class Lookups
{
    // =====================================================================
    // Conditional Access reverse lookup
    // =====================================================================

    public static Task<Section> ConditionalAccess(ApiClient api, CaTarget t, ConcurrentBag<Flag>? flags = null) =>
        Load("Conditional Access", new[] { "Policy", "State", "Result", "Why", "Grant controls", "Applies to apps" }, async s =>
        {
            var policies = await api.CaPolicies();
            var strengths = await api.AuthStrengthNames();
            var rows = new List<(int Sort, Cell[] Cells)>();
            int enabledIncluded = 0, enabledExcluded = 0, mfaIncluded = 0;

            foreach (var p in policies)
            {
                var (result, why) = Evaluate(p, t);
                if (result == null) continue;

                var state = p.Str("state");
                var stateText = state switch
                {
                    "enabled" => "On",
                    "disabled" => "Off",
                    "enabledForReportingButNotEnforced" => "Report-only",
                    _ => state
                };

                var grant = p.Strings("grantControls.builtInControls");
                var strengthId = p.Str("grantControls.authenticationStrength.id");
                if (strengthId != "")
                    grant.Add("Auth strength: " + strengths.GetValueOrDefault(strengthId,
                        p.Str("grantControls.authenticationStrength.displayName").OrIfEmpty(strengthId)));
                var op = p.Str("grantControls.operator");
                var grantText = grant.Count == 0 ? SessionSummary(p) : string.Join(op == "AND" ? " + " : " or ", grant);

                var requiresMfa = grant.Any(g => g == "mfa" || g.StartsWith("Auth strength", StringComparison.Ordinal));
                if (state == "enabled")
                {
                    if (result == "Included") { enabledIncluded++; if (requiresMfa) mfaIncluded++; }
                    else enabledExcluded++;
                }

                rows.Add(((state == "enabled" ? 0 : 1) * 10 + (result == "Excluded" ? 0 : 1), new[]
                {
                    new Cell(p.Str("displayName")),
                    new Cell(stateText, Css: state == "enabled" ? "ok" : state == "disabled" ? "muted" : "warn"),
                    new Cell(result, Css: result == "Excluded" ? "warn" : "ok"),
                    new Cell(why),
                    new Cell(grantText),
                    new Cell(AppsSummary(p))
                }));
            }

            foreach (var r in rows.OrderBy(r => r.Sort).ThenBy(r => r.Cells[0].Text)) s.Add(r.Cells);

            s.Note = $"{policies.Count} policies checked. Includes targeting through groups (incl. nested), roles, guest status and "
                     + "'All users'. Conditions such as locations, platforms and risk are not evaluated here.";

            if (flags != null && t.UserId != null)
            {
                if (enabledExcluded > 0)
                    flags.Add(new Flag("warn", $"Excluded from {enabledExcluded} enabled Conditional Access polic{(enabledExcluded == 1 ? "y" : "ies")}"));
                if (mfaIncluded == 0)
                    flags.Add(new Flag("bad", "No enabled Conditional Access policy requires MFA for this account"));
            }
            if (flags != null && t.UserId == null && t.AppId == null && enabledIncluded + enabledExcluded > 0)
                flags.Add(new Flag("info", $"Used in {enabledIncluded + enabledExcluded} enabled Conditional Access polic{(enabledIncluded + enabledExcluded == 1 ? "y" : "ies")}"));
        });

    static (string? Result, string Why) Evaluate(JsonElement p, CaTarget t)
    {
        string? include = null, exclude = null;

        if (t.UserId != null)
        {
            var incUsers = p.Strings("conditions.users.includeUsers");
            var excUsers = p.Strings("conditions.users.excludeUsers");
            if (incUsers.Contains("All")) include = "All users";
            if (incUsers.Contains(t.UserId, StringComparer.OrdinalIgnoreCase)) include = "User directly";
            if (excUsers.Contains(t.UserId, StringComparer.OrdinalIgnoreCase)) exclude = "User directly";
            if (t.IsGuest)
            {
                if (incUsers.Contains("GuestsOrExternalUsers") || p.Has("conditions.users.includeGuestsOrExternalUsers"))
                    include ??= "Guests / external users";
                if (excUsers.Contains("GuestsOrExternalUsers") || p.Has("conditions.users.excludeGuestsOrExternalUsers"))
                    exclude ??= "Guests / external users";
            }
        }

        foreach (var g in p.Strings("conditions.users.includeGroups"))
            if (t.Groups.TryGetValue(g, out var name)) include ??= "Group: " + name;
        foreach (var g in p.Strings("conditions.users.excludeGroups"))
            if (t.Groups.TryGetValue(g, out var name)) exclude ??= "Group: " + name;
        foreach (var r in p.Strings("conditions.users.includeRoles"))
            if (t.Roles.TryGetValue(r, out var name)) include ??= "Role: " + name;
        foreach (var r in p.Strings("conditions.users.excludeRoles"))
            if (t.Roles.TryGetValue(r, out var name)) exclude ??= "Role: " + name;

        if (t.AppId != null)
        {
            var incApps = p.Strings("conditions.applications.includeApplications");
            var excApps = p.Strings("conditions.applications.excludeApplications");
            if (incApps.Contains(t.AppId, StringComparer.OrdinalIgnoreCase)) include ??= "App targeted explicitly";
            if (excApps.Contains(t.AppId, StringComparer.OrdinalIgnoreCase)) exclude ??= "App excluded explicitly";
        }

        if (t.ServicePrincipalId != null)
        {
            var incSp = p.Strings("conditions.clientApplications.includeServicePrincipals");
            var excSp = p.Strings("conditions.clientApplications.excludeServicePrincipals");
            if (incSp.Contains(t.ServicePrincipalId, StringComparer.OrdinalIgnoreCase)) include ??= "Workload identity (directly)";
            else if (incSp.Contains("ServicePrincipalsInMyTenant")) include ??= "Workload identity (all in tenant)";
            if (excSp.Contains(t.ServicePrincipalId, StringComparer.OrdinalIgnoreCase)) exclude ??= "Workload identity (directly)";
        }

        if (exclude != null) return ("Excluded", exclude + (include != null ? $" (would be included: {include})" : ""));
        return include != null ? ("Included", include) : (null, "");
    }

    static string AppsSummary(JsonElement p)
    {
        var inc = p.Strings("conditions.applications.includeApplications");
        var actions = p.Strings("conditions.applications.includeUserActions");
        var exc = p.Strings("conditions.applications.excludeApplications");
        var parts = new List<string>();
        if (inc.Contains("All")) parts.Add("All apps");
        else if (inc.Contains("Office365")) parts.Add("Office 365");
        else if (inc.Contains("MicrosoftAdminPortals")) parts.Add("Admin portals");
        if (inc.Count > 0 && !inc.Contains("All") && !inc.Contains("Office365") && !inc.Contains("MicrosoftAdminPortals"))
            parts.Add($"{inc.Count} app(s)");
        if (actions.Count > 0) parts.Add(string.Join(", ", actions.Select(a => a.Replace("urn:user:", ""))));
        if (exc.Count > 0) parts.Add($"except {exc.Count}");
        return string.Join("; ", parts);
    }

    static string SessionSummary(JsonElement p)
    {
        var parts = new List<string>();
        if (p.Bool("sessionControls.signInFrequency.isEnabled"))
            parts.Add($"Sign-in frequency {p.Str("sessionControls.signInFrequency.value")} {p.Str("sessionControls.signInFrequency.type")}".Trim());
        if (p.Bool("sessionControls.persistentBrowser.isEnabled"))
            parts.Add("Persistent browser: " + p.Str("sessionControls.persistentBrowser.mode"));
        if (p.Bool("sessionControls.applicationEnforcedRestrictions.isEnabled")) parts.Add("App enforced restrictions");
        if (p.Bool("sessionControls.cloudAppSecurity.isEnabled")) parts.Add("Defender for Cloud Apps");
        if (p.Strings("grantControls.builtInControls").Contains("block")) parts.Add("Block");
        return parts.Count == 0 ? "Session controls only" : "Session: " + string.Join(", ", parts);
    }

    // =====================================================================
    // Audit history, raw JSON
    // =====================================================================

    public static Task<Section> AuditHistory(ApiClient api, string objectId) =>
        Load("Change history (audit log)", new[] { "When (UTC)", "Activity", "By", "Result", "Changed" }, async s =>
        {
            var filter = Q($"targetResources/any(t:t/id eq '{objectId}')");
            var items = await api.GraphList($"auditLogs/directoryAudits?$filter={filter}&$top=50", max: 50);
            foreach (var a in items)
            {
                var by = a.Str("initiatedBy.user.userPrincipalName")
                    .OrIfEmpty(a.Str("initiatedBy.app.displayName"))
                    .OrIfEmpty(a.Str("initiatedBy.user.displayName"));
                var target = a.Arr("targetResources")
                    .FirstOrDefault(t => t.Str("id").Equals(objectId, StringComparison.OrdinalIgnoreCase));
                var changed = target.ValueKind == JsonValueKind.Object
                    ? string.Join(", ", target.Arr("modifiedProperties").Select(m => m.Str("displayName")).Where(n => n != ""))
                    : "";
                s.Add(new Cell(Json.Date(a.Str("activityDateTime"))), new Cell(a.Str("activityDisplayName")),
                    new Cell(by), Status(a.Str("result") == "success" ? "Success" : a.Str("result")), new Cell(changed));
            }
            s.Note = "Last 50 directory audit events where this object was the target (audit logs keep 30 days with P1/P2).";
        });

    public static Task<Section> RawJson(ApiClient api, string url) =>
        Load("All properties (raw JSON)", Array.Empty<string>(), async s =>
        {
            var obj = await api.Graph(url);
            s.Raw = Json.Pretty(obj);
        });

    // =====================================================================
    // Credentials (app registrations and service principals)
    // =====================================================================

    public static Section Credentials(JsonElement obj, string title, ConcurrentBag<Flag>? flags, string what)
    {
        var s = new Section(title, "Type", "Description", "Key ID", "Start", "End", "Status");
        var creds = obj.Arr("passwordCredentials").Select(c => (Type: "Secret", C: c))
            .Concat(obj.Arr("keyCredentials").Select(c => (Type: c.Str("usage") == "Sign" ? "Signing certificate" : "Certificate", C: c)))
            .OrderBy(x => x.C.Str("endDateTime"));

        foreach (var (type, c) in creds)
        {
            var days = Json.DaysUntil(c.Str("endDateTime"));
            var status = days == null ? "" : days < 0 ? $"Expired {-days} day(s) ago" : days <= 30 ? $"Expires in {days} day(s)" : "Valid";
            if (flags != null && days is >= 0 and <= 30) flags.Add(new Flag("warn", $"{type} on the {what} expires in {days} day(s)"));
            s.Add(new Cell(type), new Cell(c.Str("displayName").OrIfEmpty(c.Str("hint"))), new Cell(c.Str("keyId")),
                new Cell(Json.Date(c.Str("startDateTime"))), new Cell(Json.Date(c.Str("endDateTime"))), Status(status));
        }

        // Only flag "all expired" when nothing valid is left
        if (flags != null && s.Rows.Count > 0 && s.Rows.All(r => r[5].Text.StartsWith("Expired", StringComparison.Ordinal)))
            flags.Add(new Flag("info", $"All credentials on the {what} have expired"));
        return s;
    }

    /// <summary>Last use per credential (beta report, needs AuditLog.Read.All + Entra ID P1/P2).</summary>
    public static Task<Section> CredentialUsage(ApiClient api, string appId) =>
        Load("Credential usage", new[] { "Key ID", "Type", "Usage", "Origin", "Expires", "Last sign-in" }, async s =>
        {
            var items = await api.GraphList(ApiClient.Beta(
                $"reports/appCredentialSignInActivities?$filter={Q($"appId eq '{appId}'")}"));
            foreach (var c in items.OrderByDescending(c => c.Str("signInActivity.lastSignInDateTime")))
            {
                var last = c.Str("signInActivity.lastSignInDateTime");
                s.Add(new Cell(c.Str("keyId")), new Cell(c.Str("keyType")), new Cell(c.Str("keyUsage")),
                    new Cell(c.Str("credentialOrigin")), new Cell(Json.Date(c.Str("expirationDateTime"))),
                    new Cell(last == "" ? "Never (in report window)" : Json.Date(last), Css: last == "" ? "muted" : null));
            }
            s.Note = "Shows which secret or certificate is actually used, so unused ones can be removed.";
        });

    /// <summary>Service principal sign-in activity (beta report).</summary>
    public static Task<Section> ServicePrincipalSignIns(ApiClient api, string appId, ConcurrentBag<Flag>? flags, bool flagStale) =>
        Load("Sign-in activity", Array.Empty<string>(), async s =>
        {
            var items = await api.GraphList(ApiClient.Beta(
                $"reports/servicePrincipalSignInActivities?$filter={Q($"appId eq '{appId}'")}"), max: 1);
            if (items.Count == 0)
            {
                s.Note = "No sign-ins recorded for this app.";
                if (flags != null && flagStale) flags.Add(new Flag("warn", "No sign-in activity recorded (possibly unused)"));
                return;
            }
            var a = items[0];
            var last = a.Str("lastSignInActivity.lastSignInDateTime");
            var kv = KeyValues("Sign-in activity",
                ("Last sign-in (any)", Json.Date(last)),
                ("As client, for users (delegated)", Json.Date(a.Str("delegatedClientSignInActivity.lastSignInDateTime"))),
                ("As client, app-only", Json.Date(a.Str("applicationAuthenticationClientSignInActivity.lastSignInDateTime"))),
                ("As resource/API, delegated", Json.Date(a.Str("delegatedResourceSignInActivity.lastSignInDateTime"))),
                ("As resource/API, app-only", Json.Date(a.Str("applicationAuthenticationResourceSignInActivity.lastSignInDateTime"))));
            foreach (var p in kv.Pairs!) s.AddPair(p.Key, p.Value);
            var days = Json.DaysUntil(last);
            if (flags != null && flagStale && days is < -90)
                flags.Add(new Flag("warn", $"No sign-ins for {-days} days"));
        });

    // =====================================================================
    // User-specific sections
    // =====================================================================

    public static Task<Section> UserSignIns(ApiClient api, string userId, bool isGuest, string createdIso, ConcurrentBag<Flag> flags) =>
        Load("Sign-in activity", Array.Empty<string>(), async s =>
        {
            var u = await api.Graph($"users/{userId}?$select=signInActivity");
            var last = u.Str("signInActivity.lastSignInDateTime");
            var lastNon = u.Str("signInActivity.lastNonInteractiveSignInDateTime");
            var lastOk = u.Str("signInActivity.lastSuccessfulSignInDateTime");
            s.AddPair("Last interactive sign-in", Json.Date(last).OrIfEmpty("Never"));
            s.AddPair("Last non-interactive sign-in", Json.Date(lastNon).OrIfEmpty("Never"));
            s.AddPair("Last successful sign-in", Json.Date(lastOk).OrIfEmpty("Never"));

            var newest = new[] { last, lastNon, lastOk }.Where(x => x != "").DefaultIfEmpty("").Max() ?? "";
            var days = Json.DaysUntil(newest);
            var age = Json.DaysUntil(createdIso);
            if (newest == "" && age is < -14)
                flags.Add(new Flag(isGuest ? "warn" : "info", isGuest ? "Guest has never signed in" : "Account has never signed in"));
            else if (days is < -90)
                flags.Add(new Flag("warn", $"No sign-ins for {-days} days (stale?)"));
        });

    public static Task<Section> AuthMethods(ApiClient api, string userId, ConcurrentBag<Flag> flags) =>
        Load("Authentication methods", new[] { "Method", "Detail", "Registered" }, async s =>
        {
            var methods = await api.GraphList($"users/{userId}/authentication/methods");
            var nonPassword = 0;
            foreach (var m in methods)
            {
                var type = m.ODataType();
                var name = type switch
                {
                    "passwordAuthenticationMethod" => "Password",
                    "microsoftAuthenticatorAuthenticationMethod" => "Microsoft Authenticator",
                    "fido2AuthenticationMethod" => "Passkey (FIDO2)",
                    "phoneAuthenticationMethod" => "Phone",
                    "emailAuthenticationMethod" => "Email (SSPR)",
                    "windowsHelloForBusinessAuthenticationMethod" => "Windows Hello for Business",
                    "temporaryAccessPassAuthenticationMethod" => "Temporary Access Pass",
                    "softwareOathAuthenticationMethod" => "Software OATH token",
                    "platformCredentialAuthenticationMethod" => "Platform credential (macOS)",
                    "x509CertificateAuthenticationMethod" => "Certificate (CBA)",
                    _ => type.Replace("AuthenticationMethod", "")
                };
                if (type != "passwordAuthenticationMethod" && type != "emailAuthenticationMethod") nonPassword++;
                var detail = m.Str("displayName").OrIfEmpty(m.Str("phoneNumber")).OrIfEmpty(m.Str("emailAddress"))
                    .OrIfEmpty(m.Str("model")).OrIfEmpty(m.Str("deviceTag"));
                if (type == "phoneAuthenticationMethod") detail = $"{m.Str("phoneType")}: {m.Str("phoneNumber")}";
                if (type == "temporaryAccessPassAuthenticationMethod")
                    detail = $"{(m.Bool("isUsable") ? "usable" : "not usable")}, {m.Str("lifetimeInMinutes")} min";
                s.Add(new Cell(name), new Cell(detail), new Cell(Json.Date(m.Str("createdDateTime"))));
            }
            if (nonPassword == 0) flags.Add(new Flag("bad", "No MFA method registered"));

            try
            {
                var req = await api.Graph(ApiClient.Beta($"users/{userId}/authentication/requirements"));
                var state = req.Str("perUserMfaState");
                if (state != "") s.Note = $"Legacy per-user MFA: {state}.";
                if (state is "enabled" or "enforced")
                    flags.Add(new Flag("info", $"Legacy per-user MFA is {state} (prefer Conditional Access)"));
            }
            catch (ApiException) { }
        });

    public static Task<Section> UserRisk(ApiClient api, string userId, ConcurrentBag<Flag> flags) =>
        Load("Identity Protection risk", Array.Empty<string>(), async s =>
        {
            try
            {
                var r = await api.Graph($"identityProtection/riskyUsers/{userId}");
                s.AddPair("Risk level", Status(r.Str("riskLevel")));
                s.AddPair("Risk state", r.Str("riskState"));
                s.AddPair("Risk detail", r.Str("riskDetail"));
                s.AddPair("Last updated", Json.Date(r.Str("riskLastUpdatedDateTime")));
                if (r.Str("riskState") is "atRisk" or "confirmedCompromised" && r.Str("riskLevel") is "high" or "medium")
                    flags.Add(new Flag("bad", $"User risk {r.Str("riskLevel")} ({r.Str("riskState")})"));
            }
            catch (ApiException ex) when (ex.Status == 404)
            {
                s.Note = "No risk recorded.";
            }
        });

    public static Task<Section> Devices(ApiClient api, string userId) =>
        Load("Devices", new[] { "Device", "Relation", "OS", "Join type", "Compliant", "Managed", "Enabled", "Last sign-in" }, async s =>
        {
            const string sel = "$select=id,displayName,operatingSystem,operatingSystemVersion,trustType,isCompliant,isManaged,accountEnabled,approximateLastSignInDateTime";
            var reg = api.GraphList($"users/{userId}/registeredDevices/microsoft.graph.device?{sel}");
            var own = api.GraphList($"users/{userId}/ownedDevices/microsoft.graph.device?{sel}");
            await Task.WhenAll(reg, own);
            var ownedIds = own.Result.Select(d => d.Str("id")).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var regIds = reg.Result.Select(d => d.Str("id")).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var d in reg.Result.Concat(own.Result).GroupBy(d => d.Str("id")).Select(g => g.First())
                         .OrderByDescending(d => d.Str("approximateLastSignInDateTime")))
            {
                var id = d.Str("id");
                var relation = ownedIds.Contains(id) && regIds.Contains(id) ? "Owner + registered" : ownedIds.Contains(id) ? "Owner" : "Registered";
                var join = d.Str("trustType") switch
                {
                    "AzureAd" => "Entra joined",
                    "ServerAd" => "Hybrid joined",
                    "Workplace" => "Entra registered",
                    var x => x
                };
                s.Add(new Cell(d.Str("displayName")), new Cell(relation),
                    new Cell($"{d.Str("operatingSystem")} {d.Str("operatingSystemVersion")}".Trim()), new Cell(join),
                    Status(d.YesNo("isCompliant")), new Cell(d.YesNo("isManaged")), Status(d.YesNo("accountEnabled")),
                    new Cell(Json.Date(d.Str("approximateLastSignInDateTime"))));
            }
        });

    public static Task<Section> AdminUnits(ApiClient api, string memberOfPath) =>
        Load("Administrative units", new[] { "Administrative unit", "Restricted management", "Dynamic" }, async s =>
        {
            var aus = await api.GraphList($"{memberOfPath}/microsoft.graph.administrativeUnit?$select=id,displayName,isMemberManagementRestricted,membershipType");
            foreach (var a in aus.OrderBy(a => a.Str("displayName")))
                s.Add(new Cell(a.Str("displayName")), new Cell(a.YesNo("isMemberManagementRestricted")),
                    new Cell(a.Str("membershipType") == "Dynamic" ? "Yes" : ""));
            s.Note = "Roles scoped to an administrative unit show the unit as scope under Entra roles.";
        });

    /// <summary>Delegated consents a user gave to apps (apps acting on their behalf).</summary>
    public static Task<Section> UserConsents(ApiClient api, string userId) =>
        Load("Apps this user consented to", new[] { "App", "API", "Scopes" }, async s =>
        {
            var grants = await api.GraphList($"users/{userId}/oauth2PermissionGrants");
            var names = await api.GetByIds(grants.SelectMany(g => new[] { g.Str("clientId"), g.Str("resourceId") }));
            foreach (var g in grants)
            {
                names.TryGetValue(g.Str("clientId"), out var client);
                names.TryGetValue(g.Str("resourceId"), out var res);
                var scopes = g.Str("scope").Trim();
                var risky = scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries).Any(Risky.DelegatedScopes.Contains);
                s.Add(Link(Name(client, g.Str("clientId")), $"/ServicePrincipal/{g.Str("clientId")}"),
                    Link(Name(res, g.Str("resourceId")), $"/ServicePrincipal/{g.Str("resourceId")}"),
                    new Cell(scopes, Css: risky ? "warn" : null));
            }
            s.Note = "Per-user consents only; tenant-wide admin consents show on each enterprise application.";
        });

    public static Task<Section> AccessPackages(ApiClient api, string userId) =>
        Load("Access packages", new[] { "Access package", "State", "Status", "Expires" }, async s =>
        {
            var filter = Q($"target/objectId eq '{userId}'");
            var items = await api.GraphList($"identityGovernance/entitlementManagement/assignments?$filter={filter}&$expand=accessPackage");
            foreach (var a in items)
                s.Add(new Cell(a.Str("accessPackage.displayName")), Status(a.Str("state") == "delivered" ? "Active" : a.Str("state")),
                    new Cell(a.Str("status")), new Cell(Json.End(a.Str("schedule.expiration.endDateTime"))));
        });

    public static Task<Section> Manager(ApiClient api, string userId) =>
        Load("Manager", new[] { "Name", "UPN" }, async s =>
        {
            try
            {
                var m = await api.Graph($"users/{userId}/manager?$select=id,displayName,userPrincipalName");
                s.Add(Link(m.Str("displayName"), $"/User/{m.Str("id")}"), new Cell(m.Str("userPrincipalName")));
            }
            catch (ApiException ex) when (ex.Status == 404) { }
        });

    // =====================================================================
    // Group-specific sections
    // =====================================================================

    public static Task<Section> LicenseErrors(ApiClient api, string groupId, ConcurrentBag<Flag> flags) =>
        Load("Members with license errors", new[] { "User", "License", "Error" }, async s =>
        {
            var members = await api.GraphList($"groups/{groupId}/membersWithLicenseErrors/microsoft.graph.user?$select=id,displayName,userPrincipalName", max: 200);
            if (members.Count == 0) return;
            flags.Add(new Flag("bad", $"{members.Count} member(s) with license assignment errors"));
            var skus = await api.SkuNames();
            foreach (var m in members.Take(50))
            {
                var u = await api.Graph($"users/{m.Str("id")}?$select=licenseAssignmentStates");
                foreach (var st in u.Arr("licenseAssignmentStates")
                             .Where(st => st.Str("assignedByGroup").Equals(groupId, StringComparison.OrdinalIgnoreCase)
                                          && st.Str("error") is not ("None" or "")))
                    s.Add(Link(m.Str("displayName"), $"/User/{m.Str("id")}"),
                        new Cell(skus.GetValueOrDefault(st.Str("skuId"), st.Str("skuId"))), new Cell(st.Str("error"), Css: "bad"));
            }
            if (members.Count > 50) s.Note = $"Showing details for the first 50 of {members.Count}.";
        });

    /// <summary>Access packages that hand out membership/ownership of this group.</summary>
    public static Task<Section> GroupAccessPackages(ApiClient api, string groupId) =>
        Load("Access packages granting this group", new[] { "Access package", "Role" }, async s =>
        {
            var packages = await api.GraphList(
                "identityGovernance/entitlementManagement/accessPackages?$expand=resourceRoleScopes($expand=role,scope)", max: 2000);
            foreach (var p in packages)
                foreach (var rrs in p.Arr("resourceRoleScopes")
                             .Where(r => r.Str("scope.originId").Equals(groupId, StringComparison.OrdinalIgnoreCase)
                                         || r.Str("role.originId").EndsWith(groupId, StringComparison.OrdinalIgnoreCase)))
                    s.Add(new Cell(p.Str("displayName")), new Cell(rrs.Str("role.displayName")));
        });

    static string Name(JsonElement obj, string fallback) =>
        obj.ValueKind == JsonValueKind.Object ? obj.Str("displayName").OrIfEmpty(fallback) : fallback;
}
