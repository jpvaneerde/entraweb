using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Identity.Client;
using Microsoft.Identity.Web;

namespace EntraWeb.Services;

/// <summary>Error returned by Microsoft Graph or Azure Resource Manager.</summary>
public sealed class ApiException(int status, string message) : Exception(message)
{
    public int Status { get; } = status;
}

/// <summary>
/// Calls Microsoft Graph and Azure Resource Manager on behalf of the signed-in user (delegated),
/// so every page only shows what that user is allowed to read.
/// </summary>
public sealed class ApiClient(
    IHttpClientFactory httpFactory,
    ITokenAcquisition tokens,
    IMemoryCache cache,
    IHttpContextAccessor http)
{
    public const string GraphScope = "https://graph.microsoft.com/.default";
    public const string ArmScope = "https://management.azure.com/user_impersonation";

    const string GraphBase = "https://graph.microsoft.com/v1.0/";
    const string BetaBase = "https://graph.microsoft.com/beta/";

    /// <summary>Full URL for a Graph beta path (used for properties/reports not in v1.0).</summary>
    public static string Beta(string path) => BetaBase + path.TrimStart('/');
    const string ArmBase = "https://management.azure.com";

    static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    // ---------- sign-in detection ----------

    /// <summary>True when the token cache has no usable token and the user must sign in again.</summary>
    public static bool NeedsSignIn(Exception? ex)
    {
        for (var e = ex; e != null; e = e.InnerException)
        {
            if (e is MsalUiRequiredException || e is MicrosoftIdentityWebChallengeUserException)
                return true;
        }
        return false;
    }

    // ---------- low level ----------

    async Task<JsonElement> SendAsync(HttpMethod method, string url, string scope, bool eventual = false, object? body = null)
    {
        var token = await tokens.GetAccessTokenForUserAsync(new[] { scope });
        var client = httpFactory.CreateClient("api");

        for (var attempt = 1; ; attempt++)
        {
            using var req = new HttpRequestMessage(method, url);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (eventual) req.Headers.Add("ConsistencyLevel", "eventual");
            if (body != null)
                req.Content = new StringContent(JsonSerializer.Serialize(body, JsonOpts), Encoding.UTF8, "application/json");

            using var resp = await client.SendAsync(req);
            var text = await resp.Content.ReadAsStringAsync();

            if ((resp.StatusCode == HttpStatusCode.TooManyRequests || (int)resp.StatusCode >= 500) && attempt < 3)
            {
                var wait = resp.Headers.RetryAfter?.Delta ?? TimeSpan.FromSeconds(2 * attempt);
                await Task.Delay(wait > TimeSpan.FromSeconds(20) ? TimeSpan.FromSeconds(20) : wait);
                continue;
            }

            if (!resp.IsSuccessStatusCode)
                throw new ApiException((int)resp.StatusCode, ErrorText(resp.StatusCode, text));

            if (string.IsNullOrWhiteSpace(text)) return default;
            using var doc = JsonDocument.Parse(text);
            return doc.RootElement.Clone();
        }
    }

    static string ErrorText(HttpStatusCode status, string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var err))
            {
                var code = err.Str("code");
                var msg = err.Str("message");
                return $"{(int)status} {code}: {msg}".Trim();
            }
        }
        catch (JsonException) { }
        return $"{(int)status} {status}";
    }

    static string GraphUrl(string path) =>
        path.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? path : GraphBase + path.TrimStart('/');

    static string ArmUrl(string path) =>
        path.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? path : ArmBase + "/" + path.TrimStart('/');

    // ---------- Graph ----------

    public Task<JsonElement> Graph(string path, bool eventual = false) =>
        SendAsync(HttpMethod.Get, GraphUrl(path), GraphScope, eventual);

    public Task<JsonElement> GraphPost(string path, object body) =>
        SendAsync(HttpMethod.Post, GraphUrl(path), GraphScope, body: body);

    /// <summary>GET a collection and follow @odata.nextLink up to <paramref name="max"/> items.</summary>
    public async Task<List<JsonElement>> GraphList(string path, bool eventual = false, int max = 2000)
    {
        var items = new List<JsonElement>();
        string? url = GraphUrl(path);
        while (url != null && items.Count < max)
        {
            var page = await SendAsync(HttpMethod.Get, url, GraphScope, eventual);
            items.AddRange(page.Arr("value"));
            url = page.TryGetProperty("@odata.nextLink", out var next) ? next.GetString() : null;
        }
        return items.Count > max ? items.GetRange(0, max) : items;
    }

    /// <summary>Resolve object ids to directory objects (id, displayName, @odata.type, ...).</summary>
    public async Task<Dictionary<string, JsonElement>> GetByIds(IEnumerable<string> ids)
    {
        var result = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        var list = ids.Where(i => !string.IsNullOrWhiteSpace(i)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var chunk in list.Chunk(1000))
        {
            var res = await GraphPost("directoryObjects/getByIds", new { ids = chunk });
            foreach (var o in res.Arr("value"))
                result[o.Str("id")] = o;
        }
        return result;
    }

    // ---------- ARM ----------

    public async Task<List<JsonElement>> ArmList(string path)
    {
        var items = new List<JsonElement>();
        string? url = ArmUrl(path);
        while (url != null && items.Count < 5000)
        {
            var page = await SendAsync(HttpMethod.Get, url, ArmScope);
            items.AddRange(page.Arr("value"));
            url = page.TryGetProperty("nextLink", out var next) && next.ValueKind == JsonValueKind.String
                ? next.GetString() : null;
        }
        return items;
    }

    // ---------- cached lookups (cached per signed-in user) ----------

    string UserKey => http.HttpContext?.User.GetObjectId() ?? "anon";

    async Task<T> Cached<T>(string name, Func<Task<T>> load)
    {
        var key = $"{UserKey}:{name}";
        if (cache.TryGetValue(key, out T? value) && value != null) return value;
        value = await load();
        cache.Set(key, value, TimeSpan.FromMinutes(30));
        return value;
    }

    /// <summary>skuId → skuPartNumber (e.g. ENTERPRISEPACK).</summary>
    public Task<Dictionary<string, string>> SkuNames() => Cached("skus", async () =>
    {
        var skus = await GraphList("subscribedSkus?$select=skuId,skuPartNumber");
        return skus.ToDictionary(s => s.Str("skuId"), s => s.Str("skuPartNumber"), StringComparer.OrdinalIgnoreCase);
    });

    public sealed record RoleDef(string Id, string Name, bool Privileged, string TemplateId);

    /// <summary>Entra role definitions (beta: includes isPrivileged), keyed by id.</summary>
    public Task<Dictionary<string, RoleDef>> RoleDefs() => Cached("roledefs2", async () =>
    {
        List<JsonElement> defs;
        try
        {
            defs = await GraphList(Beta("roleManagement/directory/roleDefinitions?$select=id,displayName,isPrivileged,templateId"));
        }
        catch (ApiException)
        {
            defs = await GraphList("roleManagement/directory/roleDefinitions?$select=id,displayName,templateId");
        }
        return defs.ToDictionary(d => d.Str("id"),
            d => new RoleDef(d.Str("id"), d.Str("displayName"), d.Bool("isPrivileged"), d.Str("templateId").OrIfEmpty(d.Str("id"))),
            StringComparer.OrdinalIgnoreCase);
    });

    /// <summary>Entra role definition id → display name.</summary>
    public async Task<Dictionary<string, string>> RoleNames() =>
        (await RoleDefs()).ToDictionary(kv => kv.Key, kv => kv.Value.Name, StringComparer.OrdinalIgnoreCase);

    /// <summary>All Conditional Access policies (needs Policy.Read.All).</summary>
    public Task<List<JsonElement>> CaPolicies() => Cached("capolicies", () =>
        GraphList("identity/conditionalAccess/policies"));

    /// <summary>Authentication strength policies, id → name (used in CA grant controls).</summary>
    public Task<Dictionary<string, string>> AuthStrengthNames() => Cached("authstrengths", async () =>
    {
        try
        {
            var list = await GraphList("policies/authenticationStrengthPolicies?$select=id,displayName");
            return list.ToDictionary(x => x.Str("id"), x => x.Str("displayName"), StringComparer.OrdinalIgnoreCase);
        }
        catch (ApiException)
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
    });

    public string TenantId => http.HttpContext?.User.GetTenantId() ?? "";

    /// <summary>App roles and delegated scopes exposed by a service principal (by object id).</summary>
    public Task<JsonElement> ServicePrincipalPermissions(string spId) => Cached($"sp:{spId}", () =>
        Graph($"servicePrincipals/{spId}?$select=id,appId,displayName,appRoles,oauth2PermissionScopes"));

    /// <summary>Same, looked up by appId (used for an app registration's requested API permissions).</summary>
    public Task<JsonElement?> ServicePrincipalByAppId(string appId) => Cached($"spapp:{appId}", async () =>
    {
        var list = await GraphList(
            $"servicePrincipals?$filter={Q($"appId eq '{appId}'")}&$select=id,appId,displayName,appRoles,oauth2PermissionScopes",
            max: 1);
        return list.Count > 0 ? list[0] : (JsonElement?)null;
    });

    public async Task<string> AppRoleName(string resourceSpId, string appRoleId)
    {
        if (appRoleId == Guid.Empty.ToString()) return "Default access";
        try
        {
            var sp = await ServicePrincipalPermissions(resourceSpId);
            var role = sp.Arr("appRoles").FirstOrDefault(r => r.Str("id").Equals(appRoleId, StringComparison.OrdinalIgnoreCase));
            return role.ValueKind == JsonValueKind.Object ? role.Str("value").OrIfEmpty(role.Str("displayName")) : appRoleId;
        }
        catch (ApiException)
        {
            return appRoleId;
        }
    }

    /// <summary>Subscriptions the signed-in user can see.</summary>
    public Task<List<JsonElement>> Subscriptions() => Cached("subs", () =>
        ArmList("subscriptions?api-version=2022-12-01"));

    public static string Q(string value) => Uri.EscapeDataString(value);
}
