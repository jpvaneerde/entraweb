using EntraWeb.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Identity.Web;
using Microsoft.Identity.Web.UI;

var builder = WebApplication.CreateBuilder(args);

// Sign-in with OpenID Connect (Entra ID) + delegated tokens for Graph.
// Client authentication: in AKS the workload identity token (AzureAd:ClientCredentials, set via env);
// locally a client secret from user-secrets (see README).
builder.Services
    .AddMicrosoftIdentityWebAppAuthentication(builder.Configuration, "AzureAd")
    .EnableTokenAcquisitionToCallDownstreamApi(new[] { ApiClient.GraphScope })
    .AddInMemoryTokenCaches();

// Everything requires a signed-in user unless marked [AllowAnonymous]
builder.Services.AddAuthorization(o => o.FallbackPolicy = o.DefaultPolicy);

builder.Services.AddRazorPages().AddMicrosoftIdentityUI();
builder.Services.AddHttpClient("api", c => c.Timeout = TimeSpan.FromSeconds(60));
builder.Services.AddHttpContextAccessor();
builder.Services.AddMemoryCache();
builder.Services.AddScoped<ApiClient>();

// Root filesystem is read-only in the container; keep data protection keys in a writable folder.
// (Single replica: after a pod restart users simply sign in again.)
var keyPath = builder.Configuration["DataProtection:KeyPath"]
              ?? Path.Combine(Path.GetTempPath(), "entraweb-keys");
builder.Services.AddDataProtection()
    .SetApplicationName("EntraWeb")
    .PersistKeysToFileSystem(new DirectoryInfo(keyPath));

var app = builder.Build();

// Behind Traefik: X-Forwarded-Proto/For are honoured via ASPNETCORE_FORWARDEDHEADERS_ENABLED=true
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/healthz", () => Results.Text("ok")).AllowAnonymous();
app.MapRazorPages();
app.MapControllers(); // sign-in / sign-out endpoints from Microsoft.Identity.Web.UI

app.Run();
