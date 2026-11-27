namespace EntraWeb.Services;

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

    public string Anchor => new string(Title.ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) ? c : '-').ToArray());
    public int Count => Pairs?.Count ?? Rows.Count;

    public void Add(params Cell[] cells) => Rows.Add(cells);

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
    public static Cell Status(string text) => new(text, Css: text switch
    {
        "Active" or "Success" or "Enabled" or "Yes" or "Valid" => "ok",
        "Eligible" => "elig",
        "Disabled" or "No" => "muted",
        "" => null,
        _ when text.StartsWith("Expired", StringComparison.Ordinal) => "bad",
        _ when text.StartsWith("Expires in", StringComparison.Ordinal) => "warn",
        _ => "warn"
    });
}
