using System.Text.Json;
using EntraWeb.Services;
using Microsoft.AspNetCore.Mvc;
using static EntraWeb.Services.Section;

namespace EntraWeb.Pages;

/// <summary>App registrations.</summary>
public class ApplicationModel(ApiClient api) : LookupPageModel(api)
{
    const string AppSelect =
        "id,appId,displayName,signInAudience,createdDateTime,publisherDomain,verifiedPublisher,identifierUris," +
        "web,spa,publicClient,api,optionalClaims,groupMembershipClaims,isFallbackPublicClient,isDeviceOnlyAuthSupported," +
        "servicePrincipalLockConfiguration,defaultRedirectUri,tags,info,notes,serviceManagementReference," +
        "passwordCredentials,keyCredentials,requiredResourceAccess";

    public Task<IActionResult> OnGetAsync(string id) => Run(async () =>
    {
        var app = await Api.Graph($"applications/{Uri.EscapeDataString(id)}?$select={AppSelect}");
        var objId = app.Str("id");
        var appId = app.Str("appId");
        Kind = "App registration";
        Heading = app.Str("displayName");
        Subtitle = appId;
        Links.Add(("Open in Entra", $"{EntraPortal}Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/Overview/appId/{appId}"));

        Cell enterprise = new("");
        string? spId = null;
        try
        {
            var sps = await Api.GraphList(
                $"servicePrincipals?$filter={ApiClient.Q($"appId eq '{appId}'")}&$select=id", max: 1);
            spId = sps.Count > 0 ? sps[0].Str("id") : null;
            enterprise = spId != null ? Link("Open enterprise application", $"/ServicePrincipal/{spId}")
                : new Cell("None (no service principal in this tenant)");
        }
        catch (ApiException) { }

        Sections.Add(KeyValues("Properties",
            ("Object ID", objId),
            ("Application (client) ID", appId),
            ("Sign-in audience", app.Str("signInAudience")),
            ("Publisher domain", app.Str("publisherDomain")),
            ("Verified publisher", app.Str("verifiedPublisher.displayName")),
            ("Identifier URIs", app.Str("identifierUris")),
            ("Web redirect URIs", app.Str("web.redirectUris")),
            ("SPA redirect URIs", app.Str("spa.redirectUris")),
            ("Mobile/desktop redirect URIs", app.Str("publicClient.redirectUris")),
            ("Front-channel logout URL", app.Str("web.logoutUrl")),
            ("Enterprise application", enterprise),
            ("Service tree / management reference", app.Str("serviceManagementReference")),
            ("Notes", app.Str("notes")),
            ("Created", Json.Date(app.Str("createdDateTime")))));

        Sections.Add(KeyValues("Token & client settings",
            ("Access token version", app.Str("api.requestedAccessTokenVersion").OrIfEmpty("1 (default)")),
            ("Group claims", app.Str("groupMembershipClaims").OrIfEmpty("None")),
            ("Optional claims (ID token)", string.Join(", ", app.Arr("optionalClaims.idToken").Select(c => c.Str("name")))),
            ("Optional claims (access token)", string.Join(", ", app.Arr("optionalClaims.accessToken").Select(c => c.Str("name")))),
            ("Optional claims (SAML)", string.Join(", ", app.Arr("optionalClaims.saml2Token").Select(c => c.Str("name")))),
            ("Public client flows allowed", app.YesNo("isFallbackPublicClient")),
            ("Implicit grant: access tokens", app.YesNo("web.implicitGrantSettings.enableAccessTokenIssuance")),
            ("Implicit grant: ID tokens", app.YesNo("web.implicitGrantSettings.enableIdTokenIssuance")),
            ("Exposed scopes", string.Join(", ", app.Arr("api.oauth2PermissionScopes").Select(sc => sc.Str("value")))),
            ("Pre-authorized clients", app.Arr("api.preAuthorizedApplications").Count().ToString()),
            ("App instance property lock", app.Bool("servicePrincipalLockConfiguration.isEnabled") ? "Enabled" : "Off"),
            ("Terms of service", app.Str("info.termsOfServiceUrl")),
            ("Privacy statement", app.Str("info.privacyStatementUrl"))));

        if (app.Bool("web.implicitGrantSettings.enableAccessTokenIssuance"))
            Flags.Add(new Flag("warn", "Implicit grant for access tokens is enabled (legacy, avoid)"));
        if (app.Bool("isFallbackPublicClient"))
            Flags.Add(new Flag("info", "Public client flows (e.g. device code / ROPC) are allowed"));
        if (!app.Bool("servicePrincipalLockConfiguration.isEnabled") && app.Str("signInAudience") != "AzureADMyOrg")
            Flags.Add(new Flag("info", "App instance property lock is off for a multi-tenant app"));

        Sections.Add(Lookups.Credentials(app, "Secrets and certificates", Flags, "app registration"));

        var tasks = new List<Task<Section>>
        {
            Lookups.CredentialUsage(Api, appId),
            FederatedCredentials(objId),
            RequestedPermissions(app),
            Owners(objId),
            Lookups.ConditionalAccess(Api, new CaTarget { AppId = appId, ServicePrincipalId = spId }, Flags),
            Lookups.AuditHistory(Api, objId),
            Lookups.RawJson(Api, $"applications/{objId}")
        };
        AddSections(await Task.WhenAll(tasks));
    });

    Task<Section> Owners(string objId) =>
        Load("Owners", new[] { "Name", "Type", "Detail" }, async s =>
        {
            var inner = await Lookups.Objects(Api, "Owners", $"applications/{objId}/owners?{Lookups.ObjectSelect}");
            if (inner.Error != null) throw new ApiException(0, inner.Error);
            foreach (var r in inner.Rows) s.Add(r);
            if (inner.Rows.Count == 0) Flags.Add(new Flag("warn", "App registration has no owners"));
        });

    Task<Section> FederatedCredentials(string objId) =>
        Load("Federated credentials", new[] { "Name", "Issuer", "Subject", "Audiences" }, async s =>
        {
            foreach (var f in await Api.GraphList($"applications/{objId}/federatedIdentityCredentials"))
                s.Add(new Cell(f.Str("name")), new Cell(f.Str("issuer")), new Cell(f.Str("subject")), new Cell(f.Str("audiences")));
        });

    Task<Section> RequestedPermissions(JsonElement app) =>
        Load("API permissions (requested)", new[] { "API", "Permission", "Type" }, async s =>
        {
            foreach (var rra in app.Arr("requiredResourceAccess"))
            {
                var resAppId = rra.Str("resourceAppId");
                JsonElement? res = null;
                try { res = await Api.ServicePrincipalByAppId(resAppId); } catch (ApiException) { }

                var apiName = res?.Str("displayName") ?? resAppId;
                var apiLink = res != null ? $"/ServicePrincipal/{res.Value.Str("id")}" : null;

                foreach (var ra in rra.Arr("resourceAccess"))
                {
                    var isRole = ra.Str("type") == "Role";
                    var permId = ra.Str("id");
                    var name = permId;
                    if (res != null)
                    {
                        var list = res.Value.Arr(isRole ? "appRoles" : "oauth2PermissionScopes");
                        var match = list.FirstOrDefault(p => p.Str("id").Equals(permId, StringComparison.OrdinalIgnoreCase));
                        if (match.ValueKind == JsonValueKind.Object) name = match.Str("value");
                    }
                    var risky = isRole ? Risky.AppPermissions.Contains(name) : Risky.DelegatedScopes.Contains(name);
                    if (risky && isRole) Flags.Add(new Flag("bad", $"Requests high-risk application permission {name}"));
                    s.Add(Link(apiName, apiLink), new Cell(name, Css: risky ? (isRole ? "bad" : "warn") : null),
                        new Cell(isRole ? "Application" : "Delegated"));
                }
            }
            s.Note = "What the app asks for. Whether it is actually granted shows on the enterprise application page.";
        });
}
