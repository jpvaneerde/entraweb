namespace EntraWeb.Services;

/// <summary>Permissions that effectively give tenant-wide control or broad data access.</summary>
public static class Risky
{
    /// <summary>Application permissions (app roles) on Microsoft Graph / Exchange / SharePoint.</summary>
    public static readonly HashSet<string> AppPermissions = new(StringComparer.OrdinalIgnoreCase)
    {
        // can escalate to Global Admin
        "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All",
        "Directory.ReadWrite.All", "PrivilegedAccess.ReadWrite.AzureADGroup", "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
        "RoleAssignmentSchedule.ReadWrite.Directory", "RoleEligibilitySchedule.ReadWrite.Directory",
        "UserAuthenticationMethod.ReadWrite.All", "Policy.ReadWrite.ConditionalAccess", "Policy.ReadWrite.AuthenticationMethod",
        "Domain.ReadWrite.All", "Organization.ReadWrite.All", "GroupMember.ReadWrite.All", "Group.ReadWrite.All",
        "User.ReadWrite.All", "ServicePrincipalEndpoint.ReadWrite.All",
        // broad data access
        "Mail.ReadWrite", "Mail.Send", "Mail.Read", "Files.ReadWrite.All", "Files.Read.All", "Sites.FullControl.All",
        "Sites.ReadWrite.All", "Chat.Read.All", "ChannelMessage.Read.All", "full_access_as_app", "Exchange.ManageAsApp"
    };

    /// <summary>Delegated scopes worth flagging when consented for all users.</summary>
    public static readonly HashSet<string> DelegatedScopes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "Application.ReadWrite.All",
        "AppRoleAssignment.ReadWrite.All", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All",
        "Sites.FullControl.All", "User.ReadWrite.All", "Group.ReadWrite.All"
    };
}
