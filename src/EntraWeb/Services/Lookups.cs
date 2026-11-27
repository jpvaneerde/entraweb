using System.Collections.Concurrent;
using System.Text.Json;
using static EntraWeb.Services.Section;

namespace EntraWeb.Services;

/// <summary>Sections shared by the user, group, service principal and app pages.</summary>
public static partial class Lookups
{
    static string Q(string s) => ApiClient.Q(s);

    /// <summary>
    /// Entra directory roles via PIM: eligible + active schedule instances for one or more principals
    /// (e.g. the user itself plus the role-assignable groups it is a member of).
    /// </summary>
    public static Task<Section> EntraRoles(ApiClient api, IReadOnlyList<(string Id, Cell Via)> principals,
        ConcurrentBag<Flag>? flags = null) =>
        Load("Entra roles (PIM)", new[] { "Role", "Status", "Assignment", "Via", "Scope", "Start", "End" }, async s =>
        {
            var defs = await api.RoleDefs();
            var rows = new ConcurrentBag<(string Role, string Status, Cell[] Cells)>();
            var scopes = new ConcurrentBag<string>();

            await Task.WhenAll(principals.Select(async p =>
            {
                var filter = Q($"principalId eq '{p.Id}'");
                var elig = api.GraphList($"roleManagement/directory/roleEligibilityScheduleInstances?$filter={filter}");
                var act = api.GraphList($"roleManagement/directory/roleAssignmentScheduleInstances?$filter={filter}");
                await Task.WhenAll(elig, act);

                foreach (var (items, status) in new[] { (elig.Result, "Eligible"), (act.Result, "Active") })
                {
                    foreach (var i in items)
                    {
                        defs.TryGetValue(i.Str("roleDefinitionId"), out var def);
                        var role = def?.Name ?? i.Str("roleDefinitionId");
                        var scopeId = i.Str("directoryScopeId");
                        var scope = scopeId is "/" or "" ? "Directory" : scopeId;
                        if (scope != "Directory") scopes.Add(scopeId);
                        var type = status == "Eligible" ? "Eligible" : i.Str("assignmentType"); // Assigned | Activated
                        var permanent = status == "Active" && type == "Assigned" && i.Str("endDateTime") == "";
                        if (flags != null && permanent && def?.Privileged == true)
                            flags.Add(new Flag("bad", $"Permanent active privileged role: {role} (make it PIM-eligible)"));
                        rows.Add((role, status, new[]
                        {
                            new Cell(role + (def?.Privileged == true ? " ★" : ""), Css: def?.Privileged == true ? "priv" : null),
                            Status(status), new Cell(type, Css: permanent ? "warn" : null), p.Via, new Cell(scope),
                            new Cell(Json.Date(i.Str("startDateTime"))), new Cell(Json.End(i.Str("endDateTime")))
                        }));
                    }
                }
            }));

            // Resolve scopes like /administrativeUnits/{id} or /{objectId} to names
            if (!scopes.IsEmpty)
            {
                var ids = scopes.Select(x => x.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "").Distinct();
                var objs = await api.GetByIds(ids);
                foreach (var r in rows)
                {
                    var raw = r.Cells[4].Text;
                    var id = raw.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "";
                    if (objs.TryGetValue(id, out var o))
                        r.Cells[4] = new Cell($"{o.ODataType().Replace("administrativeUnit", "Admin unit")}: {o.Str("displayName")}",
                            Json.LinkFor(o.Str("@odata.type"), id));
                }
            }

            foreach (var r in rows.OrderBy(r => r.Status == "Active" ? 0 : 1).ThenBy(r => r.Role))
                s.Add(r.Cells);
            s.Note = "★ = privileged role.";
        });

    /// <summary>PIM for Groups: eligible + active member/owner assignments, filtered by principal or by group.</summary>
    public static Task<Section> GroupPim(ApiClient api, string filterField, string id, bool showGroup) =>
        Load(showGroup ? "PIM for Groups" : "PIM assignments on this group",
            new[] { showGroup ? "Group" : "Principal", "Access", "Status", "Assignment", "Member type", "Start", "End" },
            async s =>
            {
                var filter = Q($"{filterField} eq '{id}'");
                var elig = api.GraphList($"identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?$filter={filter}");
                var act = api.GraphList($"identityGovernance/privilegedAccess/group/assignmentScheduleInstances?$filter={filter}");
                await Task.WhenAll(elig, act);

                var all = elig.Result.Select(i => (Item: i, Status: "Eligible"))
                    .Concat(act.Result.Select(i => (Item: i, Status: "Active"))).ToList();

                var otherIds = all.Select(x => x.Item.Str(showGroup ? "groupId" : "principalId"));
                var objects = await api.GetByIds(otherIds);

                foreach (var (i, status) in all.OrderBy(x => x.Status == "Active" ? 0 : 1))
                {
                    var otherId = i.Str(showGroup ? "groupId" : "principalId");
                    objects.TryGetValue(otherId, out var obj);
                    var name = obj.ValueKind == JsonValueKind.Object ? obj.Str("displayName") : otherId;
                    var link = obj.ValueKind == JsonValueKind.Object ? Json.LinkFor(obj.Str("@odata.type"), otherId)
                        : showGroup ? $"/Group/{otherId}" : null;

                    s.Add(Link(name, link), new Cell(i.Str("accessId")), Status(status),
                        new Cell(status == "Eligible" ? "Eligible" : i.Str("assignmentType")),
                        new Cell(i.Str("memberType")),
                        new Cell(Json.Date(i.Str("startDateTime"))), new Cell(Json.End(i.Str("endDateTime"))));
                }
            });

    /// <summary>
    /// Azure RBAC via PIM: eligible + active role instances for a principal, across every subscription
    /// the signed-in user can read. assignedTo() includes assignments that come in via groups.
    /// </summary>
    public static Task<Section> AzureRoles(ApiClient api, string principalId) =>
        Load("Azure resource roles (PIM)",
            new[] { "Role", "Scope", "Scope type", "Status", "Assignment", "Member type", "Start", "End" },
            async s =>
            {
                var subs = await api.Subscriptions();
                var rows = new ConcurrentBag<(string Sort, Cell[] Cells)>();
                var errors = new ConcurrentBag<string>();
                var filter = Q($"assignedTo('{principalId}')");

                await Task.WhenAll(subs.Select(async sub =>
                {
                    var subId = sub.Str("subscriptionId");
                    var subName = sub.Str("displayName");
                    var basePath = $"subscriptions/{subId}/providers/Microsoft.Authorization";
                    try
                    {
                        var elig = api.ArmList($"{basePath}/roleEligibilityScheduleInstances?api-version=2020-10-01&$filter={filter}");
                        var act = api.ArmList($"{basePath}/roleAssignmentScheduleInstances?api-version=2020-10-01&$filter={filter}");
                        await Task.WhenAll(elig, act);

                        foreach (var (items, status) in new[] { (elig.Result, "Eligible"), (act.Result, "Active") })
                        {
                            foreach (var i in items)
                            {
                                var role = i.Str("properties.expandedProperties.roleDefinition.displayName");
                                var scope = i.Str("properties.expandedProperties.scope.displayName")
                                    .OrIfEmpty(i.Str("properties.scope"));
                                rows.Add(($"{(status == "Active" ? 0 : 1)}{role}{scope}", new[]
                                {
                                    new Cell(role), new Cell(scope),
                                    new Cell(i.Str("properties.expandedProperties.scope.type")),
                                    Status(status),
                                    new Cell(status == "Eligible" ? "Eligible" : i.Str("properties.assignmentType")),
                                    new Cell(i.Str("properties.memberType")),
                                    new Cell(Json.Date(i.Str("properties.startDateTime"))),
                                    new Cell(Json.End(i.Str("properties.endDateTime")))
                                }));
                            }
                        }
                    }
                    catch (ApiException ex)
                    {
                        errors.Add($"{subName}: {ex.Message}");
                    }
                }));

                // The same assignment can show up under several subscriptions (management group scope)
                foreach (var r in rows.GroupBy(r => string.Join("|", r.Cells.Select(c => c.Text)))
                             .Select(g => g.First()).OrderBy(r => r.Sort))
                    s.Add(r.Cells);

                s.Note = subs.Count == 0
                    ? "You can't see any subscriptions."
                    : $"Searched {subs.Count} subscription(s) you can read."
                      + (errors.IsEmpty ? "" : " Not readable: " + string.Join("; ", errors));
            });

    /// <summary>App role assignments (application permissions / app assignments) from a Graph collection.</summary>
    public static Task<Section> AppRoleAssignments(ApiClient api, string title, string path, bool showPrincipal = false,
        ConcurrentBag<Flag>? flags = null) =>
        Load(title, showPrincipal
                ? new[] { "Principal", "Type", "Role", "Assigned" }
                : new[] { "Application / API", "Role", "Assigned" },
            async s =>
            {
                var items = await api.GraphList(path);
                foreach (var a in items.OrderBy(a => showPrincipal ? a.Str("principalDisplayName") : a.Str("resourceDisplayName")))
                {
                    var roleName = await api.AppRoleName(a.Str("resourceId"), a.Str("appRoleId"));
                    if (showPrincipal)
                    {
                        var type = a.Str("principalType");
                        var link = Json.LinkFor(type.ToLowerInvariant() == "serviceprincipal" ? "servicePrincipal" : type.ToLowerInvariant(),
                            a.Str("principalId"));
                        s.Add(Link(a.Str("principalDisplayName"), link), new Cell(type), new Cell(roleName),
                            new Cell(Json.Date(a.Str("createdDateTime"))));
                    }
                    else
                    {
                        var risky = Risky.AppPermissions.Contains(roleName);
                        if (risky && flags != null)
                            flags.Add(new Flag("bad", $"High-risk application permission: {roleName} on {a.Str("resourceDisplayName")}"));
                        s.Add(Link(a.Str("resourceDisplayName"), $"/ServicePrincipal/{a.Str("resourceId")}"),
                            new Cell(roleName, Css: risky ? "bad" : null), new Cell(Json.Date(a.Str("createdDateTime"))));
                    }
                }
            });

    /// <summary>Any collection of directory objects (owners, members, memberOf, ownedObjects).</summary>
    public static Task<Section> Objects(ApiClient api, string title, string path, int max = 500) =>
        Load(title, new[] { "Name", "Type", "Detail" }, async s =>
        {
            var items = await api.GraphList(path, max: max);
            foreach (var o in items.OrderBy(o => o.ODataType()).ThenBy(o => o.Str("displayName")))
            {
                var type = o.ODataType();
                var detail = type switch
                {
                    "user" => o.Str("userPrincipalName"),
                    "group" => o.GroupKind(),
                    "servicePrincipal" => o.Str("servicePrincipalType"),
                    "application" => o.Str("appId"),
                    _ => ""
                };
                s.Add(Link(o.Str("displayName").OrIfEmpty(o.Str("id")), Json.LinkFor(type, o.Str("id"))),
                    new Cell(type), new Cell(detail));
            }
            if (items.Count >= max) s.Note = $"Showing the first {max}.";
        });

    public const string ObjectSelect =
        "$select=id,displayName,userPrincipalName,groupTypes,securityEnabled,mailEnabled,servicePrincipalType,appId";
}
