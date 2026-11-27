# JPEntra (EntraWeb)

Part of the JPlay family (same look as JPlay and JPlaying Now). A small web app for looking up Entra ID objects. You sign in with OpenID Connect, and every query runs **as you**, using delegated Microsoft Graph and Azure Resource Manager permissions. You only ever see what your own account can read.

| Page | Shows |
|---|---|
| **User** | Health flags; properties; account & password (last change, never-expires, session revocation, guest invite state, cloud SID); sign-in activity; authentication methods (+ legacy per-user MFA); Identity Protection risk; **Conditional Access policies that include/exclude the user and why**; licenses and service plans; group memberships; Entra roles via PIM (privileged roles marked, AU-scoped roles resolved); PIM for Groups; Azure resource roles; administrative units; access packages; app role assignments; apps the user consented to; owned objects; devices; manager and direct reports; sponsors (guests); lifecycle dates; on-premises sync (immutableId, SID, extensionAttribute1–15, sync errors); proxy addresses and sign-in identities; change history (audit log); raw JSON |
| **Group** | Health flags (paused dynamic rule, expiry, license errors); properties incl. Team / expiry / writeback / labels; licenses assigned; members with license errors; Conditional Access usage (incl. via parent groups); PIM assignments; Entra roles; owners, members, member of; Azure roles; app roles; access packages that grant it; admin units; change history; raw JSON |
| **Enterprise app / managed identity** | Health flags (no owners, risky permissions, expiring SAML certs, unused); properties; sign-in activity; Azure roles; Entra roles; application permissions (high-risk marked); delegated grants (tenant-wide sensitive consents flagged); Conditional Access; assigned users/groups; owners; certificates & secrets on the service principal; credential usage; workload identity risk; change history; raw JSON |
| **App registration** | Health flags; properties; token & client settings (token version, group/optional claims, implicit grant, public client, instance lock); secrets/certificates with expiry; credential usage; federated credentials; requested permissions (high-risk marked); owners; Conditional Access; change history; raw JSON |
| **Compare** | Two users side by side: groups, licenses, Entra roles, PIM for Groups, app roles, Azure roles |
| **Reports** | Expiring secrets/certificates, privileged role assignments (permanent vs eligible), stale users, unused apps, guests, disabled-but-licensed, license errors, apps without owners, high-risk permissions and consents |

Every data table has a CSV button, and every object links to the Entra or Azure portal.

The search box accepts names, UPNs, object IDs and app (client) IDs.

## Stack

- ASP.NET Core (.NET 10) with Razor Pages and Microsoft.Identity.Web
- Tokens stay on the server. The browser only holds an httpOnly session cookie.
- No client secret: in AKS, the pod authenticates to Entra with a **workload identity** federated token
- Container: chiseled .NET runtime image, non-root, read-only root filesystem
- Image: `ghcr.io/jpvaneerde/entraweb`, built by GitHub Actions on every push to `main`

## Entra app registration ("Web-app")

| Setting | Value |
|---|---|
| Client ID | `8279a68c-bd68-4b1e-a6ce-5f0b867c9436` |
| Tenant ID | `da71b1aa-0178-41c2-a31c-75c6b7064ad9` |
| Redirect URI (Web) | `https://entra.intherapy.eu/signin-oidc` (+ `https://localhost:5001/signin-oidc` for local dev) |
| Front-channel logout URL | `https://entra.intherapy.eu/signout-callback-oidc` |
| Federated credential | `k8s/fic.json`. Subject `system:serviceaccount:entra-gui:entra-gui` |
| Delegated permissions (admin consent) | Microsoft Graph: `User.Read.All`, `GroupMember.Read.All`, `Directory.Read.All`, `Application.Read.All`, `RoleManagement.Read.Directory`, `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.Read.Directory`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, `AuditLog.Read.All`, `Policy.Read.All`, `UserAuthenticationMethod.Read.All`, `IdentityRiskyUser.Read.All`, `IdentityRiskyServicePrincipal.Read.All`, `Device.Read.All`, `EntitlementManagement.Read.All`, `User-LifeCycleInfo.Read.All`, `offline_access`. Azure Service Management: `user_impersonation` |
| Enterprise app | Assignment required = **Yes**, with yourself assigned |

```bash
az ad app update --id 8279a68c-bd68-4b1e-a6ce-5f0b867c9436 --web-redirect-uris https://entra.intherapy.eu/signin-oidc
az ad app federated-credential create --id 8279a68c-bd68-4b1e-a6ce-5f0b867c9436 --parameters k8s/fic.json
```

## Build the image

Push to `main`, and the workflow in `.github/workflows/build.yml` builds and pushes:

- `ghcr.io/jpvaneerde/entraweb:latest`
- `ghcr.io/jpvaneerde/entraweb:sha-<short>`

**The first time:** GHCR packages start out **private**. Either:
- make the package public: GitHub → your profile → Packages → `entraweb` → Package settings → Change visibility → Public. The image contains no secrets.
- or keep it private and give the cluster a pull secret, then uncomment `imagePullSecrets` in `k8s/10-entraweb.yaml`:
  ```bash
  kubectl create namespace entra-gui
  kubectl create secret docker-registry ghcr -n entra-gui \
    --docker-server=ghcr.io --docker-username=jpvaneerde --docker-password=<PAT with read:packages>
  ```

## Deploy to AKS (jp-cl)

Prerequisites, all set up once:
- OIDC issuer + workload identity enabled on the cluster
- Traefik with the Gateway API provider
- Gateway API CRDs v1.7.0
- cert-manager with `config.enableGatewayAPI=true`

```bash
kubectl apply -f k8s/00-gateway.yaml    # Gateway "public" + Let's Encrypt ClusterIssuer (once)
kubectl apply -f k8s/10-entraweb.yaml   # the app
kubectl rollout status deploy/entraweb -n entra-gui
```

DNS: `entra.intherapy.eu` → A record → EXTERNAL-IP of `svc/traefik -n traefik`.

To roll out a new image: `kubectl rollout restart deploy/entraweb -n entra-gui`.

## Run locally

Needs the .NET 10 SDK. Locally there's no workload identity, so use a client secret: create one on the app registration and keep it out of git with user-secrets:

```bash
cd src/EntraWeb
dotnet user-secrets init
dotnet user-secrets set "AzureAd:ClientSecret" "<secret>"
dotnet run --urls https://localhost:5001
```

Add `https://localhost:5001/signin-oidc` as a redirect URI on the app registration. Delete the secret again when you're done.

Sign-in activity, credential usage and risk need Entra ID P1/P2 in the tenant. Everything else works without.
After adding permissions and granting consent: **sign out and back in** so the app gets a token with the new scopes.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Sign-in error `AADSTS700213` / "no matching federated identity record" | The FIC subject must be exactly `system:serviceaccount:entra-gui:entra-gui`, and the issuer must match `az aks show --query oidcIssuerProfile.issuerUrl` |
| Sign-in error `AADSTS50011` (redirect URI mismatch) | Redirect URI missing, or the app sees `http://`: check that `ASPNETCORE_FORWARDEDHEADERS_ENABLED=true` is set |
| A section shows `403 Authorization_RequestDenied` | Missing delegated permission or admin consent, or your account lacks the directory role to read it (e.g. PIM data needs a reader role) |
| Azure roles: "Not readable" for a subscription | Your account can't read role assignments on that subscription |
| `AADSTS50105` "not assigned" | Assignment required is on and your account isn't assigned to the enterprise app |
