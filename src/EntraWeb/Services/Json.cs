using System.Globalization;
using System.Text.Json;

namespace EntraWeb.Services;

/// <summary>Small helpers to read Graph/ARM JSON without a model class per object type.</summary>
public static class Json
{
    /// <summary>Value at a dotted path ("properties.scope") as text; "" when missing/null.</summary>
    public static string Str(this JsonElement e, string path)
    {
        if (!TryResolve(e, path, out var cur)) return "";
        return cur.ValueKind switch
        {
            JsonValueKind.String => cur.GetString() ?? "",
            JsonValueKind.Number => cur.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            JsonValueKind.Array => string.Join(", ", cur.EnumerateArray().Select(x =>
                x.ValueKind == JsonValueKind.String ? x.GetString() : x.GetRawText())),
            _ => ""
        };
    }

    public static IEnumerable<JsonElement> Arr(this JsonElement e, string path)
    {
        if (!TryResolve(e, path, out var cur) || cur.ValueKind != JsonValueKind.Array)
            return Enumerable.Empty<JsonElement>();
        return cur.EnumerateArray().ToList();
    }

    /// <summary>
    /// Finds a property by dotted path. A property whose own name contains dots
    /// (e.g. "@odata.type") is matched as a whole first.
    /// </summary>
    static bool TryResolve(JsonElement e, string path, out JsonElement value)
    {
        value = default;
        if (e.ValueKind != JsonValueKind.Object) return false;
        if (e.TryGetProperty(path, out value)) return true;

        var cur = e;
        foreach (var part in path.Split('.'))
        {
            if (cur.ValueKind != JsonValueKind.Object || !cur.TryGetProperty(part, out var next))
                return false;
            cur = next;
        }
        value = cur;
        return true;
    }

    public static bool Bool(this JsonElement e, string path) => e.Str(path) == "true";

    /// <summary>True when the path exists and is an object or array (not null).</summary>
    public static bool Has(this JsonElement e, string path) =>
        TryResolve(e, path, out var v) && v.ValueKind is JsonValueKind.Object or JsonValueKind.Array;

    /// <summary>String values of an array at a path.</summary>
    public static List<string> Strings(this JsonElement e, string path) =>
        e.Arr(path).Select(x => x.ValueKind == JsonValueKind.String ? x.GetString() ?? "" : x.GetRawText()).ToList();

    /// <summary>Days from now until an ISO timestamp (negative = in the past); null when empty/invalid.</summary>
    public static int? DaysUntil(string iso) =>
        DateTimeOffset.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d)
            ? (int)Math.Floor((d - DateTimeOffset.UtcNow).TotalDays)
            : null;

    public static string Pretty(JsonElement e) =>
        JsonSerializer.Serialize(e, new JsonSerializerOptions { WriteIndented = true });

    public static string OrIfEmpty(this string s, string fallback) => string.IsNullOrEmpty(s) ? fallback : s;

    public static string YesNo(this JsonElement e, string path) => e.Str(path) switch
    {
        "true" => "Yes",
        "false" => "No",
        _ => ""
    };

    /// <summary>ISO timestamp → "yyyy-MM-dd HH:mm" (UTC); "" when empty.</summary>
    public static string Date(string iso)
    {
        if (string.IsNullOrEmpty(iso)) return "";
        return DateTimeOffset.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d)
            ? d.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
            : iso;
    }

    /// <summary>End date for an assignment: empty means permanent.</summary>
    public static string End(string iso) => string.IsNullOrEmpty(iso) ? "Permanent" : Date(iso);

    /// <summary>"#microsoft.graph.servicePrincipal" → "servicePrincipal".</summary>
    public static string ODataType(this JsonElement e) =>
        e.Str("@odata.type").Replace("#microsoft.graph.", "");

    /// <summary>Link to the detail page for a directory object type.</summary>
    public static string? LinkFor(string odataType, string id) => odataType.Replace("#microsoft.graph.", "") switch
    {
        "user" => $"/User/{id}",
        "group" => $"/Group/{id}",
        "servicePrincipal" => $"/ServicePrincipal/{id}",
        "application" => $"/Application/{id}",
        _ => null
    };

    public static string GroupKind(this JsonElement g)
    {
        var types = g.Arr("groupTypes").Select(t => t.GetString()).ToList();
        var kind = types.Contains("Unified") ? "Microsoft 365"
            : g.Bool("securityEnabled") && g.Bool("mailEnabled") ? "Mail-enabled security"
            : g.Bool("securityEnabled") ? "Security"
            : g.Bool("mailEnabled") ? "Distribution"
            : "Other";
        if (types.Contains("DynamicMembership")) kind += " (dynamic)";
        return kind;
    }
}
