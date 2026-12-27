using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Seeding;
using BlueID.Application.Security;
using FluentValidation;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.Application;

public static class ApplicationServices
{
    /// <summary>Services every BlueID process needs (Web, Api, Worker).</summary>
    public static IServiceCollection AddBlueIdApplication(this IServiceCollection services)
    {
        services.AddHttpContextAccessor();
        services.AddMediatR(c => c.RegisterServicesFromAssembly(typeof(ApplicationServices).Assembly));
        services.AddValidatorsFromAssembly(typeof(ApplicationServices).Assembly, includeInternalTypes: true);
        services.AddScoped<IDirectoryWriter, DirectoryWriter>();
        services.AddScoped<GroupGraph>();
        services.AddScoped<Themes>();
        services.AddScoped<ReleaseTracks>();
        services.AddScoped<Licensing>();
        services.AddScoped<DirectoryQueries>();
        services.AddScoped<ProfileCards>();
        services.AddScoped<OwnerClaims>();
        services.AddScoped<OAuth.DirectoryClaims>();
        services.AddScoped<OAuth.OptionalClaims>();
        services.AddScoped<PasswordService>();
        services.AddScoped<SessionService>();
        services.AddScoped<SignInService>();
        services.AddScoped<PolicyReader>();
        services.AddScoped<OAuth.TokenLifetimes>();
        services.AddScoped<Features.Tenants.TenantExport>();
        services.AddScoped<PasswordRules>();
        services.AddScoped<FactorLimiter>();
        services.AddScoped<MfaService>();
        services.AddScoped<WebAuthnService>();
        services.AddScoped<PasswordResetService>();
        services.AddScoped<SelfServiceSignUp>();
        services.AddScoped<CertificateSignIn>();
        services.AddScoped<ManagedDevices>();
        services.AddScoped<Directory.LifecycleWorkflows>();
        services.AddScoped<Mail.MailQueue>();
        services.AddScoped<Mail.SecurityNotices>();
        services.AddScoped<Features.Me.RecentSignIn>();
        services.AddScoped<AppPasswords>();
        services.AddScoped<Mail.MailReturns>();
        services.AddScoped<OAuth.ExchangeRules>();
        services.AddScoped<OAuth.OAuthTargets>();
        services.AddScoped<Guests.GuestAccess>();
        services.AddScoped<Guests.Invitations>();
        services.AddScoped<OAuth.ConsentRequests>();
        services.AddScoped<Directory.LicenseRequests>();
        services.AddScoped<Directory.RoleActivationRequests>();
        services.AddScoped<Directory.GroupJoinRequests>();
        services.AddScoped<Apps.AppCatalog>();
        services.AddScoped<Guests.GuestInvitationRules>();
        services.AddScoped<OAuth.ConsentTokens>();
        services.AddScoped<Access.ConditionalAccess>();
        services.AddScoped<Access.SessionAccessCheck>();
        services.AddScoped<Federation.FederatedSignIn>();
        services.AddScoped<Scim.ScimService>();
        services.AddScoped<Scim.ScimBulk>();
        services.AddScoped<Provisioning.ProvisioningAuth>();
        services.AddScoped<Provisioning.PassThrough>();
        services.AddScoped<Apps.SamlCertificates>();
        services.AddScoped<Federation.SamlSingleLogout>();
        services.AddScoped<Apps.AppAccess>();
        services.AddScoped<OAuth.ClientLookup>();
        services.AddSingleton<Monitoring.OwnCertificate>();
        services.AddSingleton<Monitoring.DiskSpace>();
        services.AddSingleton<Events.SetFactory>();
        services.AddSingleton<Events.EventPoll>();
        services.AddScoped<Events.PlatformNotices>();
        services.AddScoped<PermissionService>();
        services.AddScoped<AdminReach>();
        services.AddScoped<PrivilegedGroups>();
        services.AddScoped<SelfServiceGroups>();
        services.AddScoped<Directory.GroupExpiry>();
        services.AddScoped<Directory.LicenseAutoClaim>();
        services.AddScoped<SampleDataSeeder>();
        services.AddScoped<OAuthSeeder>();
        return services;
    }
}
