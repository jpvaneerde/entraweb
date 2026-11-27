using System.Text.Json;
using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

/// <summary>Side-by-side diff of two users: groups, licenses, roles, PIM, app roles, Azure roles.</summary>
public class CompareModel(ApiClient api) : LookupPageModel(api)
{
    [BindProperty(SupportsGet = true)] public string? A { get; set; }
    [BindProperty(SupportsGet = true)] public string? B { get; set; }

    public string? NameA { get; set; }
    public string? NameB { get; set; }

    record Facts(JsonElement User, Dictionary<string, Dictionary<string, Cell>> Categories);

    public Task<IActionResult> OnGetAsync() => Run(async () =>
    {
        if (string.IsNullOrWhiteSpace(A) || string.IsNullOrWhiteSpace(B)) return;

        var fa = LoadFacts(A.Trim());
        var fb = LoadFacts(B.Trim());
        await Task.WhenAll(fa, fb);
        var (a, b) = (fa.Result, fb.Result);
        NameA = a.User.Str("displayName");
        NameB = b.User.Str("displayName");
        Heading = $"{NameA}  ↔  {NameB}";
        Subtitle = $"{a.User.Str("userPrincipalName")}  ↔  {b.User.Str("userPrincipalName")}";
        Kind = "Compare";

        var summary = new Section("Summary", "Category", "Only " + NameA, "Only " + NameB, "Both");
        foreach (var cat in a.Categories.Keys.Union(b.Categories.Keys))
        {
            var ca = a.Categories.GetValueOrDefault(cat) ?? new Dictionary<string, Cell>();
            var cb = b.Categories.GetValueOrDefault(cat) ?? new Dictionary<string, Cell>();
            var s = new Section(cat, "Item", NameA ?? "A", NameB ?? "B");
            var keys = ca.Keys.Union(cb.Keys).ToList();
            int onlyA = 0, onlyB = 0, both = 0;
            foreach (var k in keys.OrderBy(k => ca.ContainsKey(k) && cb.ContainsKey(k) ? 2 : ca.ContainsKey(k) ? 0 : 1)
                         .ThenBy(k => k))
            {
                var inA = ca.ContainsKey(k);
                var inB = cb.ContainsKey(k);
                if (inA && inB) both++; else if (inA) onlyA++; else onlyB++;
                var css = inA && inB ? "both" : inA ? "only-a" : "only-b";
                var label = inA ? ca[k] : cb[k];
                s.Add(label, new Cell(inA ? "✓" : "", Css: css), new Cell(inB ? "✓" : "", Css: css));
            }
            s.Note = $"{onlyA} only for {NameA}, {onlyB} only for {NameB}, {both} shared.";
            summary.Add(new Cell(cat, "#" + s.Anchor), new Cell(onlyA.ToString(), Css: onlyA > 0 ? "only-a" : null),
                new Cell(onlyB.ToString(), Css: onlyB > 0 ? "only-b" : null), new Cell(both.ToString()));
            Sections.Add(s);
        }
        Sections.Insert(0, summary);
    });

    async Task<Facts> LoadFacts(string who)
    {
        var u = await Api.Graph($"users/{Uri.EscapeDataString(who)}?$select=id,displayName,userPrincipalName,assignedLicenses");
        var oid = u.Str("id");
        var cats = new Dictionary<string, Dictionary<string, Cell>>();

        var groupsT = Api.GraphList($"users/{oid}/transitiveMemberOf/microsoft.graph.group?$select=id,displayName,isAssignableToRole&$top=999", max: 5000);
        var skusT = Api.SkuNames();
        await Task.WhenAll(groupsT, skusT);

        cats["Group memberships"] = groupsT.Result.GroupBy(g => g.Str("id"))
            .ToDictionary(g => g.First().Str("displayName") + "|" + g.Key,
                g => Link(g.First().Str("displayName"), $"/Group/{g.Key}"));
        cats["Licenses"] = u.Arr("assignedLicenses").Select(l => skusT.Result.GetValueOrDefault(l.Str("skuId"), l.Str("skuId")))
            .Distinct().ToDictionary(x => x, x => new Cell(x));

        var principals = new List<(string, Cell)> { (oid, new Cell("Direct")) };
        principals.AddRange(groupsT.Result.Where(g => g.Bool("isAssignableToRole"))
            .Select(g => (g.Str("id"), new Cell("Group: " + g.Str("displayName")))));

        var sections = await Task.WhenAll(
            Lookups.EntraRoles(Api, principals),
            Lookups.GroupPim(Api, "principalId", oid, showGroup: true),
            Lookups.AppRoleAssignments(Api, "App roles", $"users/{oid}/appRoleAssignments?$top=999"),
            Lookups.AzureRoles(Api, oid));

        cats["Entra roles"] = FromRows(sections[0], r => $"{r[0].Text} · {r[1].Text} · {r[4].Text}");
        cats["PIM for Groups"] = FromRows(sections[1], r => $"{r[0].Text} · {r[1].Text} · {r[2].Text}");
        cats["App role assignments"] = FromRows(sections[2], r => $"{r[0].Text} · {r[1].Text}");
        cats["Azure resource roles"] = FromRows(sections[3], r => $"{r[0].Text} @ {r[1].Text} · {r[3].Text}");
        return new Facts(u, cats);
    }

    static Dictionary<string, Cell> FromRows(Section s, Func<Cell[], string> key)
    {
        var d = new Dictionary<string, Cell>();
        if (s.Error != null)
        {
            d["⚠ " + s.Error] = new Cell("⚠ could not read: " + s.Error, Css: "bad");
            return d;
        }
        foreach (var r in s.Rows) d.TryAdd(key(r), new Cell(key(r), r[0].Href));
        return d;
    }
}
