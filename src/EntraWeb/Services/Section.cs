namespace EntraWeb.Services;

/// <summary>A health flag shown at the top of a page. Level: bad | warn | info.</summary>
public sealed record Flag(string Level, string Text);

public sealed record Cell(string Text, string? Href = null, string? Css = null)
{
    public static implicit operator Cell(string text) => new(text);
}

/// <summary>One block on a detail page: either key/value pairs or a table.</summary>
public sealed class Section
{
    public Section(string title, params string[] columns)
    {
        Title = title;
        Columns = columns;
    }

    public string Title { get; }
    public string[] Columns { get; }
    public List<Cell[]> Rows { get; } = new();
    public List<(string Key, Cell Value)>? Pairs { get; private set; }
    public string? Note { get; set; }
    public string? Error { get; set; }

    /// <summary>Pretty-printed JSON (raw view). When set, the section renders collapsed.</summary>
    public string? Raw { get; set; }

    public string Anchor => new string(Title.ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) ? c : '-').ToArray());
    public int Count => Raw != null ? 1 : Pairs?.Count ?? Rows.Count;

    public void Add(params Cell[] cells) => Rows.Add(cells);

    /// <summary>Add a key/value row (turns the section into a key/value list). Empty values are skipped.</summary>
    public void AddPair(string key, Cell value)
    {
        if (string.IsNullOrEmpty(value.Text)) return;
        Pairs ??= new List<(string Key, Cell Value)>();
        Pairs.Add((key, value));
    }

    public static Section KeyValues(string title, params (string Key, Cell Value)[] pairs)
    {
        var s = new Section(title)
        {
            Pairs = pairs.Where(p => !string.IsNullOrEmpty(p.Value.Text)).ToList()
        };
        return s;
    }

    /// <summary>Build a section; API errors are shown inside the section instead of failing the page.</summary>
    public static async Task<Section> Load(string title, string[] columns, Func<Section, Task> fill)
    {
        var s = new Section(title, columns);
        try
        {
            await fill(s);
        }
        catch (Exception ex) when (!ApiClient.NeedsSignIn(ex))
        {
            s.Error = ex is ApiException api ? api.Message : ex.Message;
        }
        return s;
    }

    // Cell helpers
    public static Cell Link(string text, string? href) => new(text, href);
    /// <summary>
    /// Colour for a status value. Only states that need attention get a colour (red = act now, amber = watch);
    /// anything unrecognised is shown neutral rather than amber.
    /// </summary>
    public static Cell Status(string text)
    {
        var t = text.Trim().ToLowerInvariant();
        string? css = t switch
        {
            "" => null,
            "active" or "success" or "enabled" or "yes" or "valid" or "delivered" or "on" or "compliant" => "ok",
            "eligible" => "elig",
            "disabled" or "no" or "off" or "none" or "low" or "hidden" => "muted",
            "high" or "failure" or "failed" or "error" => "bad",
            "medium" or "warning" or "suspended" or "lockedout" or "paused" or "unknown" => "warn",
            _ when t.StartsWith("expired", StringComparison.Ordinal) => "bad",
            _ when t.StartsWith("expires in", StringComparison.Ordinal) => "warn",
            _ when t.StartsWith("pending", StringComparison.Ordinal) => "warn",
            _ => null
        };
        return new Cell(text, Css: css);
    }
}
