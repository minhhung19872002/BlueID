using BlueID.Domain;
using BlueID.Infrastructure.Tenancy;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace BlueID.Infrastructure.Persistence;

public sealed class BlueIdDbContext(DbContextOptions<BlueIdDbContext> options, ITenantContext tenant)
    : DbContext(options), IDataProtectionKeyContext
{
    /// <summary>Read by the global query filters (EF evaluates it per query).</summary>
    public Guid? CurrentTenantId => tenant.TenantId;

    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<TenantSlug> TenantSlugs => Set<TenantSlug>();
    public DbSet<TenantDomain> Domains => Set<TenantDomain>();
    public DbSet<User> Users => Set<User>();
    public DbSet<UserAddress> UserAddresses => Set<UserAddress>();
    public DbSet<ChangeLogEntry> ChangeLog => Set<ChangeLogEntry>();
    public DbSet<OutboxEvent> Outbox => Set<OutboxEvent>();
    public DbSet<SubjectSequence> SubjectSequences => Set<SubjectSequence>();
    public DbSet<TenantSequence> TenantSequences => Set<TenantSequence>();
    public DbSet<PasswordRecord> Passwords => Set<PasswordRecord>();
    public DbSet<Session> Sessions => Set<Session>();
    public DbSet<SignInLog> SignInLogs => Set<SignInLog>();
    public DbSet<Lockout> Lockouts => Set<Lockout>();
    public DbSet<AdminRole> AdminRoles => Set<AdminRole>();
    public DbSet<AdminRoleAssignment> AdminRoleAssignments => Set<AdminRoleAssignment>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<ApiResource> ApiResources => Set<ApiResource>();
    public DbSet<ClientApplication> ClientApplications => Set<ClientApplication>();
    public DbSet<AppCertificate> AppCertificates => Set<AppCertificate>();
    public DbSet<Consent> Consents => Set<Consent>();
    public DbSet<LicenseRequest> LicenseRequests => Set<LicenseRequest>();
    public DbSet<LicenseRequestPolicy> LicenseRequestPolicies => Set<LicenseRequestPolicy>();
    public DbSet<ReleaseTrackPolicy> ReleaseTrackPolicies => Set<ReleaseTrackPolicy>();
    public DbSet<ConsentRequest> ConsentRequests => Set<ConsentRequest>();
    public DbSet<BlockedApplication> BlockedApplications => Set<BlockedApplication>();
    public DbSet<AppOwner> AppOwners => Set<AppOwner>();
    public DbSet<AppCollection> AppCollections => Set<AppCollection>();
    public DbSet<ApiRoleAssignment> ApiRoleAssignments => Set<ApiRoleAssignment>();
    public DbSet<CatalogListing> CatalogListings => Set<CatalogListing>();
    public DbSet<SessionClient> SessionClients => Set<SessionClient>();
    public DbSet<LogoutDelivery> LogoutDeliveries => Set<LogoutDelivery>();
    public DbSet<UsedToken> UsedTokens => Set<UsedToken>();
    public DbSet<MfaMethod> MfaMethods => Set<MfaMethod>();
    public DbSet<RecoveryCode> RecoveryCodes => Set<RecoveryCode>();
    public DbSet<EmailToken> EmailTokens => Set<EmailToken>();
    public DbSet<KnownDevice> KnownDevices => Set<KnownDevice>();
    public DbSet<PasswordPolicy> PasswordPolicies => Set<PasswordPolicy>();
    public DbSet<MfaPolicy> MfaPolicies => Set<MfaPolicy>();
    public DbSet<TokenPolicy> TokenPolicies => Set<TokenPolicy>();
    public DbSet<SelfServiceResetPolicy> SelfServiceResetPolicies => Set<SelfServiceResetPolicy>();
    public DbSet<GroupPolicy> GroupPolicies => Set<GroupPolicy>();
    public DbSet<LicenseAutoClaimPolicy> LicenseAutoClaimPolicies => Set<LicenseAutoClaimPolicy>();
    public DbSet<SelfServiceSignUpPolicy> SelfServiceSignUpPolicies => Set<SelfServiceSignUpPolicy>();
    public DbSet<SignUpRequest> SignUpRequests => Set<SignUpRequest>();
    public DbSet<LifecycleWorkflow> LifecycleWorkflows => Set<LifecycleWorkflow>();
    public DbSet<LifecycleRun> LifecycleRuns => Set<LifecycleRun>();
    public DbSet<CertificateAuthority> CertificateAuthorities => Set<CertificateAuthority>();
    public DbSet<CertificateAuthPolicy> CertificateAuthPolicies => Set<CertificateAuthPolicy>();
    public DbSet<ProfileFieldPolicy> ProfileFieldPolicies => Set<ProfileFieldPolicy>();
    public DbSet<ExtensionAttribute> ExtensionAttributes => Set<ExtensionAttribute>();
    public DbSet<GuestInvitationPolicy> GuestInvitationPolicies => Set<GuestInvitationPolicy>();
    public DbSet<SupportGrant> SupportGrants => Set<SupportGrant>();
    public DbSet<PartnerRelationship> PartnerRelationships => Set<PartnerRelationship>();
    public DbSet<PartnerPerson> PartnerPeople => Set<PartnerPerson>();
    public DbSet<SupportRequest> SupportRequests => Set<SupportRequest>();
    public DbSet<TenantAppLink> TenantAppLinks => Set<TenantAppLink>();
    public DbSet<ExpiryNotice> ExpiryNotices => Set<ExpiryNotice>();
    public DbSet<ConnectionProblem> ConnectionProblems => Set<ConnectionProblem>();
    public DbSet<BackgroundJob> BackgroundJobs => Set<BackgroundJob>();
    public DbSet<AuditChainCheck> AuditChainChecks => Set<AuditChainCheck>();
    public DbSet<MailMessage> MailMessages => Set<MailMessage>();
    public DbSet<Group> Groups => Set<Group>();
    public DbSet<GroupMember> GroupMembers => Set<GroupMember>();
    public DbSet<GroupOwner> GroupOwners => Set<GroupOwner>();
    public DbSet<OrgUnit> OrgUnits => Set<OrgUnit>();
    public DbSet<Subscription> Subscriptions => Set<Subscription>();
    public DbSet<SubscriptionChange> SubscriptionChanges => Set<SubscriptionChange>();
    public DbSet<LicenseAssignment> LicenseAssignments => Set<LicenseAssignment>();
    public DbSet<AppRoleAssignment> AppRoleAssignments => Set<AppRoleAssignment>();
    public DbSet<UserPhoto> UserPhotos => Set<UserPhoto>();
    public DbSet<EventDelivery> EventDeliveries => Set<EventDelivery>();
    public DbSet<AppPassword> AppPasswords => Set<AppPassword>();
    public DbSet<TemporaryAccessPass> TemporaryAccessPasses => Set<TemporaryAccessPass>();
    public DbSet<ExchangeRule> ExchangeRules => Set<ExchangeRule>();
    public DbSet<CrossTenantPolicy> CrossTenantPolicies => Set<CrossTenantPolicy>();
    public DbSet<TenantLogo> TenantLogos => Set<TenantLogo>();
    public DbSet<GroupJoinRequest> GroupJoinRequests => Set<GroupJoinRequest>();
    public DbSet<GroupOwnerClaim> GroupOwnerClaims => Set<GroupOwnerClaim>();
    public DbSet<TenantTheme> TenantThemes => Set<TenantTheme>();
    public DbSet<AccessPolicy> AccessPolicies => Set<AccessPolicy>();
    public DbSet<NamedLocation> NamedLocations => Set<NamedLocation>();
    public DbSet<EmergencyAccount> EmergencyAccounts => Set<EmergencyAccount>();
    public DbSet<TermsOfUse> TermsOfUse => Set<TermsOfUse>();
    public DbSet<TermsAcceptance> TermsAcceptances => Set<TermsAcceptance>();
    public DbSet<PermissionClassification> PermissionClassifications => Set<PermissionClassification>();
    public DbSet<AuthenticationStrength> AuthenticationStrengths => Set<AuthenticationStrength>();
    public DbSet<UserRisk> UserRisks => Set<UserRisk>();
    public DbSet<LogStream> LogStreams => Set<LogStream>();
    public DbSet<AdminRoleEligibility> AdminRoleEligibilities => Set<AdminRoleEligibility>();
    public DbSet<RoleActivationRequest> RoleActivationRequests => Set<RoleActivationRequest>();
    public DbSet<AccessReview> AccessReviews => Set<AccessReview>();
    public DbSet<AccessReviewItem> AccessReviewItems => Set<AccessReviewItem>();
    public DbSet<AccessPackage> AccessPackages => Set<AccessPackage>();
    public DbSet<AccessPackageAssignment> AccessPackageAssignments => Set<AccessPackageAssignment>();
    public DbSet<LegalHold> LegalHolds => Set<LegalHold>();
    public DbSet<IdentityProvider> IdentityProviders => Set<IdentityProvider>();
    public DbSet<FederatedIdentity> FederatedIdentities => Set<FederatedIdentity>();
    public DbSet<ProvisioningClient> ProvisioningClients => Set<ProvisioningClient>();
    public DbSet<PassThroughRequest> PassThroughRequests => Set<PassThroughRequest>();
    public DbSet<SamlApplication> SamlApplications => Set<SamlApplication>();
    public DbSet<AppAssignment> AppAssignments => Set<AppAssignment>();
    public DbSet<SamlCertificate> SamlCertificates => Set<SamlCertificate>();
    public DbSet<SamlAppSession> SamlAppSessions => Set<SamlAppSession>();
    public DbSet<FederatedSession> FederatedSessions => Set<FederatedSession>();
    public DbSet<OutboundProvisioning> OutboundProvisionings => Set<OutboundProvisioning>();
    public DbSet<ProvisionedObject> ProvisionedObjects => Set<ProvisionedObject>();
    public DbSet<ProvisionedGroup> ProvisionedGroups => Set<ProvisionedGroup>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.HasPostgresExtension("citext");
        b.HasDbFunction(typeof(JsonText).GetMethod(nameof(JsonText.Of))!, f =>
        {
            f.HasName("jsonb_extract_path_text").IsBuiltIn();
            f.HasParameter("json").HasStoreType("jsonb");
        });

        Owned<Tenant>(b, "tenant", "tenants", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.Slug).HasMaxLength(63);
            e.HasIndex(x => x.Slug).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_tenants_slug");
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Type).UpperEnum().HasMaxLength(16);
            // "Only one platform tenant" is a database rule.
            e.HasIndex(x => x.Type).IsUnique().HasFilter("type = 'PLATFORM'").HasDatabaseName("ux_tenants_single_platform");
            e.Property(x => x.Branding).HasColumnType("jsonb");
            e.Property(x => x.Profile).HasColumnType("jsonb").HasDefaultValueSql("'{}'::jsonb");
            e.Property(x => x.Settings).HasColumnType("jsonb");
        });
        Owned<TenantSlug>(b, "tenant", "tenant_slugs", e =>
        {
            e.Property(x => x.Slug).HasMaxLength(63);
            // Over every row, removed organisations included: a name is never handed on (docs/00 D161).
            e.HasIndex(x => x.Slug).IsUnique().HasDatabaseName("ux_tenant_slugs_slug");
        });
        Owned<TenantDomain>(b, "tenant", "domains", e =>
        {
            e.Property(x => x.Domain).HasMaxLength(253);
            // A verified domain belongs to one tenant in the whole system; an unverified claim blocks nobody (no squatting, D18).
            e.HasIndex(x => x.Domain).IsUnique().HasFilter("verified_at IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_domains_domain");
            e.HasIndex(x => new { x.TenantId, x.Domain }, "ux_domains_tenant_domain").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_domains_tenant_domain");
            e.HasIndex(x => x.TenantId).IsUnique().HasFilter("is_default AND deleted_at IS NULL").HasDatabaseName("ux_domains_one_default");
            e.HasIndex(x => x.TenantId, "ux_domains_one_fallback").IsUnique().HasFilter("is_fallback AND deleted_at IS NULL").HasDatabaseName("ux_domains_one_fallback");
            // Domains that existed before contract 1.21 carried mail (D53).
            e.Property(x => x.SupportedServices).HasDefaultValueSql("'{email}'::text[]");
        });

        Owned<User>(b, "directory", "users", e =>
        {
            e.Property(x => x.UserPrincipalName).HasColumnType("citext").HasMaxLength(320);
            e.HasIndex(x => x.UserPrincipalName).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_users_upn");
            e.Property(x => x.DisplayName).HasMaxLength(256);
            e.Property(x => x.Mail).HasColumnType("citext").HasMaxLength(320);
            e.Property(x => x.AccountType).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Source).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.Property(x => x.SecurityStamp).HasMaxLength(64);
            e.HasIndex(x => new { x.TenantId, x.DisplayName, x.Id });
            e.HasIndex(x => new { x.TenantId, x.ExternalId }).IsUnique().HasFilter("external_id IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_users_external_id");
            e.HasIndex(x => x.ManagerId);
            e.Property(x => x.UpnSkeleton).HasMaxLength(320);
            e.Property(x => x.DisplayNameSkeleton).HasMaxLength(256);
            e.HasIndex(x => x.UpnSkeleton);
            e.HasIndex(x => new { x.TenantId, x.DisplayNameSkeleton });
            e.HasIndex(x => x.OrgUnitId);
            // A person is a guest in a tenant at most once (PROMPT 6.4).
            e.HasIndex(x => new { x.TenantId, x.HomeUserId }).IsUnique().HasFilter("account_type = 'GUEST' AND home_user_id IS NOT NULL AND deleted_at IS NULL")
                .HasDatabaseName("ux_users_guest_home");
            e.Property(x => x.InvitationState).HasMaxLength(32);
            // One invitation per e-mail address per tenant.
            e.HasIndex(x => new { x.TenantId, x.Mail }).IsUnique().HasFilter("account_type = 'GUEST' AND deleted_at IS NULL").HasDatabaseName("ux_users_guest_mail");
            e.Property(x => x.EmployeeId).HasMaxLength(64);
            e.Property(x => x.UsageLocation).HasMaxLength(2);
            e.Property(x => x.Pronouns).HasMaxLength(40);
            e.Property(x => x.NamePronunciation).HasMaxLength(100);
            e.Property(x => x.Extensions).HasColumnType("jsonb").HasDefaultValueSql("'{}'::jsonb");
            e.Property(x => x.SecurityAttributes).HasColumnType("jsonb").HasDefaultValueSql("'{}'::jsonb");
            e.Property(x => x.ResourceKind).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Location).HasMaxLength(256);
            // Contract 1.19: a resource account has a kind and nothing else does; a capacity only for rooms.
            e.ToTable(t =>
            {
                t.HasCheckConstraint("ck_users_resource_kind", "(account_type = 'RESOURCE') = (resource_kind IS NOT NULL)");
                t.HasCheckConstraint("ck_users_capacity", "capacity IS NULL OR (resource_kind = 'ROOM' AND capacity BETWEEN 1 AND 100000)");
                t.HasCheckConstraint("ck_users_location", "location IS NULL OR account_type = 'RESOURCE'");
            });
        });
        Owned<UserAddress>(b, "directory", "user_addresses", e =>
        {
            e.Property(x => x.Address).HasColumnType("citext").HasMaxLength(320);
            e.HasIndex(x => x.Address).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_user_addresses_address");
            e.HasIndex(x => x.UserId).IsUnique().HasFilter("type = 'PRIMARY' AND deleted_at IS NULL").HasDatabaseName("ux_user_addresses_one_primary");
            e.HasIndex(x => x.GroupId);
            // An address belongs to exactly one user or one group.
            e.ToTable(t => t.HasCheckConstraint("ck_user_addresses_owner", "(user_id IS NULL) <> (group_id IS NULL)"));
            e.Property(x => x.Type).UpperEnum().HasMaxLength(16);
        });
        b.Entity<ChangeLogEntry>(e =>
        {
            e.ToTable("change_log", "directory");
            e.HasIndex(x => new { x.TenantId, x.ChangeSeq }).IsUnique();
            e.Property(x => x.ObjectType).HasMaxLength(32);
            e.Property(x => x.Change).HasMaxLength(32);
            e.Property(x => x.Payload).HasColumnType("jsonb");
            e.HasIndex(x => new { x.TenantId, x.ObjectType, x.ChangeSeq });
            e.HasQueryFilter(x => x.TenantId == CurrentTenantId);
        });
        b.Entity<TenantSequence>(e =>
        {
            e.ToTable("tenant_sequences", "directory");
            e.HasKey(x => x.TenantId);
        });

        b.Entity<OutboxEvent>(e =>
        {
            e.ToTable("outbox", "events");
            e.Property(x => x.Payload).HasColumnType("jsonb");
            e.Property(x => x.SubjectType).HasMaxLength(16);
            e.Property(x => x.EventType).HasMaxLength(64);
            e.HasIndex(x => new { x.SubjectType, x.SubjectId, x.SubjectSeq }).IsUnique();
        });
        b.Entity<SubjectSequence>(e =>
        {
            e.ToTable("subject_sequences", "events");
            e.HasKey(x => new { x.SubjectType, x.SubjectId });
            e.Property(x => x.SubjectType).HasMaxLength(16);
        });

        Owned<PasswordRecord>(b, "auth", "passwords", e =>
        {
            e.Property(x => x.Hash).HasMaxLength(512);
            e.HasIndex(x => new { x.UserId, x.CreatedAt });
        });
        Owned<Session>(b, "auth", "sessions", e =>
        {
            e.Property(x => x.Amr).HasColumnType("jsonb");
            e.Property(x => x.Ip).HasMaxLength(64);
            e.Property(x => x.UserAgent).HasMaxLength(512);
            e.Property(x => x.RevokeReason).HasMaxLength(64);
            e.HasIndex(x => new { x.UserId, x.RevokedAt });
            e.HasIndex(x => x.ParentSessionId);
        });
        b.Entity<SignInLog>(e =>
        {
            e.ToTable("sign_in_logs", "auth");
            e.Property(x => x.Result).UpperEnum().HasMaxLength(16);
            // Named as the sentinel: it is the default anyway, and EF would warn at every start and in the middle of "blueid add-operator".
            e.Property(x => x.Kind).UpperEnum().HasMaxLength(16).HasDefaultValueSql("'INTERACTIVE'").HasSentinel(SignInKind.Interactive);
            e.Property(x => x.ConditionalAccess).HasColumnType("jsonb");
            e.Property(x => x.Risk).HasColumnType("jsonb");
            e.Property(x => x.FailureCode).HasMaxLength(64);
            e.Property(x => x.Ip).HasMaxLength(64);
            e.Property(x => x.UserAgent).HasMaxLength(512);
            e.HasIndex(x => new { x.TenantId, x.OccurredAt });
            e.HasIndex(x => new { x.UserId, x.OccurredAt });
            // Mass-guessing detection counts recent failures of one IP (docs/00 D17).
            e.HasIndex(x => new { x.Ip, x.OccurredAt });
            e.HasQueryFilter(x => x.TenantId == CurrentTenantId);
        });
        Owned<MfaMethod>(b, "auth", "mfa_methods", e =>
        {
            e.Property(x => x.Type).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Email).HasColumnType("citext").HasMaxLength(320);
            e.Property(x => x.Transports).HasColumnType("jsonb");
            e.Property(x => x.AttestationFormat).HasMaxLength(32);
            e.HasIndex(x => new { x.UserId, x.Type });
            // A credential id belongs to one account in the whole system (WebAuthn L2 7.1 step 22).
            e.HasIndex(x => x.CredentialId).IsUnique().HasFilter("credential_id IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_mfa_methods_credential_id");
            e.Property(x => x.HardwareSerial).HasMaxLength(64);
            e.HasIndex(x => new { x.TenantId, x.HardwareSerial }).IsUnique().HasFilter("hardware_serial IS NOT NULL AND deleted_at IS NULL")
                .HasDatabaseName("ux_mfa_methods_hardware_serial");
            e.HasIndex(x => x.UserId, "ux_mfa_methods_one_default").IsUnique().HasFilter("is_default AND deleted_at IS NULL").HasDatabaseName("ux_mfa_methods_one_default");
            e.HasIndex(x => x.UserId, "ux_mfa_methods_one_recovery_set").IsUnique().HasFilter("type = 'RECOVERY_CODES' AND deleted_at IS NULL").HasDatabaseName("ux_mfa_methods_one_recovery_set");
            e.HasIndex(x => x.UserId, "ux_mfa_methods_one_email").IsUnique().HasFilter("type = 'EMAIL_OTP' AND deleted_at IS NULL").HasDatabaseName("ux_mfa_methods_one_email");
        });
        Owned<RecoveryCode>(b, "auth", "recovery_codes", e =>
        {
            e.HasIndex(x => new { x.UserId, x.UsedAt });
            e.HasIndex(x => x.MethodId);
        });
        Owned<EmailToken>(b, "auth", "email_tokens", e =>
        {
            e.Property(x => x.Purpose).UpperEnum().HasMaxLength(16);
            e.Property(x => x.SentTo).HasColumnType("citext").HasMaxLength(320);
            e.HasIndex(x => new { x.UserId, x.Purpose, x.CreatedAt });
            e.HasIndex(x => x.TokenHash);
        });
        Owned<KnownDevice>(b, "auth", "known_devices", e =>
        {
            e.Property(x => x.Ip).HasMaxLength(64);
            e.Property(x => x.UserAgent).HasMaxLength(512);
            e.HasIndex(x => new { x.UserId, x.DeviceHash }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_known_devices_user_device");
        });
        b.Entity<ExpiryNotice>(e =>
        {
            e.ToTable("expiry_notices", "auth");
            e.Property(x => x.Credential).HasMaxLength(400);
            e.HasIndex(x => new { x.TenantId, x.Credential, x.ExpiresAt, x.Days }).IsUnique().HasDatabaseName("ux_expiry_notices_reminder");
            e.HasIndex(x => x.ExpiresAt);
        });
        b.Entity<ConnectionProblem>(e =>
        {
            e.ToTable("connection_problems", "auth");
            e.Property(x => x.Kind).HasMaxLength(32);
            e.Property(x => x.Problem).HasMaxLength(16);
            e.HasIndex(x => new { x.ConnectionId, x.Problem }).IsUnique().HasDatabaseName("ux_connection_problems_connection");
            e.HasIndex(x => x.TenantId);
        });
        b.Entity<AuditChainCheck>(e =>
        {
            e.ToTable("chain_checks", "audit");
            e.Property(x => x.Id).ValueGeneratedNever();
        });
        b.Entity<BackgroundJob>(e =>
        {
            e.ToTable("background_jobs", "auth");
            e.HasKey(x => x.Name);
            e.Property(x => x.Name).HasMaxLength(32);
            e.Property(x => x.LastError).HasMaxLength(200);
        });
        b.Entity<MailMessage>(e =>
        {
            e.ToTable("mail_messages", "auth");
            e.Property(x => x.Template).HasMaxLength(64);
            e.Property(x => x.ToAddress).HasMaxLength(320);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.Property(x => x.LastError).HasMaxLength(512);
            e.Property(x => x.MessageId).HasMaxLength(64);
            e.HasIndex(x => x.MessageId).IsUnique().HasDatabaseName("ux_mail_messages_message_id");
            e.HasIndex(x => new { x.Status, x.NextAttemptAt });
            e.HasIndex(x => new { x.UserId, x.CreatedAt });
        });
        b.Entity<Lockout>(e =>
        {
            e.ToTable("lockouts", "auth");
            e.HasKey(x => x.Key);
            e.Property(x => x.Key).HasMaxLength(80);
        });

        b.Entity<AdminRole>(e =>
        {
            e.ToTable("admin_roles", "policy");
            e.HasKey(x => x.Code);
            e.Property(x => x.Code).HasMaxLength(64);
            e.Property(x => x.Permissions).HasColumnType("jsonb");
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.Description).HasMaxLength(1000);
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("tenant_id IS NOT NULL").HasDatabaseName("ux_admin_roles_custom_name");
        });
        Owned<AdminRoleAssignment>(b, "policy", "admin_role_assignments", e =>
        {
            e.Property(x => x.RoleCode).HasMaxLength(64);
            e.Property(x => x.Scope).UpperEnum().HasMaxLength(16);
            e.HasIndex(x => new { x.RoleCode, x.UserId, x.GroupId, x.Scope, x.ScopeId }).IsUnique()
                .HasFilter("deleted_at IS NULL").AreNullsDistinct(false).HasDatabaseName("ux_admin_role_assignments");
            e.HasOne<AdminRole>().WithMany().HasForeignKey(x => x.RoleCode).OnDelete(DeleteBehavior.Restrict);
            e.Property(x => x.Justification).HasMaxLength(500);
        });
        Owned<RoleActivationRequest>(b, "policy", "role_activation_requests", e =>
        {
            e.Property(x => x.Justification).HasMaxLength(500);
            e.Property(x => x.DecisionNote).HasMaxLength(500);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.HasIndex(x => x.EligibilityId).IsUnique().HasFilter("status = 'PENDING' AND deleted_at IS NULL").HasDatabaseName("ux_role_activation_requests_pending");
            e.HasIndex(x => x.UserId);
            e.HasOne<AdminRoleEligibility>().WithMany().HasForeignKey(x => x.EligibilityId).OnDelete(DeleteBehavior.Cascade);
        });
        Owned<AdminRoleEligibility>(b, "policy", "admin_role_eligibilities", e =>
        {
            e.Property(x => x.RoleCode).HasMaxLength(64);
            e.Property(x => x.Scope).UpperEnum().HasMaxLength(16);
            e.HasIndex(x => new { x.RoleCode, x.UserId, x.Scope, x.ScopeId }).IsUnique()
                .HasFilter("deleted_at IS NULL").AreNullsDistinct(false).HasDatabaseName("ux_admin_role_eligibilities");
            e.HasIndex(x => x.UserId);
            e.HasOne<AdminRole>().WithMany().HasForeignKey(x => x.RoleCode).OnDelete(DeleteBehavior.Restrict);
        });

        Owned<Group>(b, "directory", "groups", e =>
        {
            e.Property(x => x.DisplayName).HasMaxLength(256);
            e.Property(x => x.Description).HasMaxLength(1024);
            e.Property(x => x.Mail).HasColumnType("citext").HasMaxLength(320);
            e.Property(x => x.Type).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Membership).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Visibility).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Source).UpperEnum().HasMaxLength(16);
            e.Property(x => x.DynamicRule).HasMaxLength(2048);
            e.Ignore(x => x.GuestSetting);
            e.HasIndex(x => new { x.TenantId, x.DisplayName, x.Id });
            e.HasIndex(x => x.OrgUnitId);
            e.HasIndex(x => new { x.TenantId, x.ExternalId }, "ux_groups_external_id").IsUnique()
                .HasFilter("external_id IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_groups_external_id");
        });
        Owned<GroupMember>(b, "directory", "group_members", e =>
        {
            e.HasIndex(x => new { x.GroupId, x.MemberUserId }, "ux_group_members_user").IsUnique()
                .HasFilter("member_user_id IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_group_members_user");
            e.HasIndex(x => new { x.GroupId, x.MemberGroupId }, "ux_group_members_group").IsUnique()
                .HasFilter("member_group_id IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_group_members_group");
            e.HasIndex(x => x.MemberUserId);
            e.HasIndex(x => x.MemberGroupId);
            e.ToTable(t => t.HasCheckConstraint("ck_group_members_one", "(member_user_id IS NULL) <> (member_group_id IS NULL)"));
        });
        Owned<GroupOwner>(b, "directory", "group_owners", e =>
        {
            e.HasIndex(x => new { x.GroupId, x.UserId }, "ux_group_owners").IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_group_owners");
        });
        Owned<UserPhoto>(b, "directory", "user_photos", e =>
        {
            e.Property(x => x.ContentType).HasMaxLength(32);
            e.HasIndex(x => new { x.UserId, x.Size }, "ux_user_photos_size").IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_user_photos_size");
        });
        Owned<OrgUnit>(b, "directory", "org_units", e =>
        {
            e.Property(x => x.Name).HasMaxLength(256);
            e.HasIndex(x => new { x.TenantId, x.ParentId, x.Name }, "ux_org_units_name").IsUnique()
                .HasFilter("deleted_at IS NULL").AreNullsDistinct(false).HasDatabaseName("ux_org_units_name");
        });
        Owned<Subscription>(b, "tenant", "subscriptions", e =>
        {
            e.Property(x => x.ProductSku).HasMaxLength(64);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.HasIndex(x => new { x.TenantId, x.ProductSku });
            e.Property(x => x.Limits).HasColumnType("jsonb");
        });
        Owned<SubscriptionChange>(b, "tenant", "subscription_changes", e =>
        {
            e.Property(x => x.ProductSku).HasMaxLength(64);
            e.Property(x => x.ToSku).HasMaxLength(64);
            e.Property(x => x.FailureCode).HasMaxLength(64);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            // One waiting change per subscription and moment: two would have no order.
            e.HasIndex(x => new { x.TenantId, x.ProductSku, x.EffectiveAt }).IsUnique().HasFilter("status = 'PENDING' AND deleted_at IS NULL")
                .HasDatabaseName("ux_subscription_changes_pending");
            e.HasIndex(x => new { x.Status, x.EffectiveAt });
            e.ToTable(t => t.HasCheckConstraint("ck_subscription_changes_what", "seats IS NOT NULL OR to_sku IS NOT NULL"));
        });
        Owned<LicenseAssignment>(b, "tenant", "license_assignments", e =>
        {
            e.Property(x => x.ProductSku).HasMaxLength(64);
            e.HasIndex(x => new { x.UserId, x.ProductSku }, "ux_license_assignments_user").IsUnique()
                .HasFilter("user_id IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_license_assignments_user");
            e.HasIndex(x => new { x.GroupId, x.ProductSku }, "ux_license_assignments_group").IsUnique()
                .HasFilter("group_id IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_license_assignments_group");
            e.HasIndex(x => new { x.TenantId, x.ProductSku });
            e.ToTable(t => t.HasCheckConstraint("ck_license_assignments_one", "(user_id IS NULL) <> (group_id IS NULL)"));
        });
        Owned<LicenseRequest>(b, "tenant", "license_requests", e =>
        {
            e.Property(x => x.ProductSku).HasMaxLength(64);
            e.Property(x => x.Reason).HasMaxLength(500);
            e.Property(x => x.DecisionMessage).HasMaxLength(500);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            // One waiting request per person and SKU: asking again updates it (contract 1.46).
            e.HasIndex(x => new { x.UserId, x.ProductSku }).IsUnique().HasFilter("status = 'PENDING' AND deleted_at IS NULL")
                .HasDatabaseName("ux_license_requests_pending");
            e.HasIndex(x => new { x.TenantId, x.Status, x.RequestedAt });
        });
        Owned<LicenseRequestPolicy>(b, "policy", "license_request_policies", e =>
        {
            e.Property(x => x.Message).HasMaxLength(1000);
            e.Property(x => x.Url).HasMaxLength(2048);
            e.HasIndex(x => x.TenantId, "ux_license_request_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_license_request_policies_tenant");
        });
        Owned<ReleaseTrackPolicy>(b, "policy", "release_track_policies", e =>
        {
            e.Property(x => x.Track).UpperEnum().HasMaxLength(32);
            e.Property(x => x.GroupIds).HasDefaultValueSql("'{}'::uuid[]");
            e.HasIndex(x => x.TenantId, "ux_release_track_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_release_track_policies_tenant");
        });
        Owned<AppRoleAssignment>(b, "apps", "app_role_assignments", e =>
        {
            e.Property(x => x.Role).HasMaxLength(128);
            e.HasIndex(x => new { x.ResourceId, x.Role, x.UserId, x.GroupId, x.ApplicationId }, "ux_app_role_assignments").IsUnique()
                .HasFilter("deleted_at IS NULL").AreNullsDistinct(false).HasDatabaseName("ux_app_role_assignments");
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.GroupId);
            e.ToTable(t => t.HasCheckConstraint("ck_app_role_assignments_one",
                "(CASE WHEN user_id IS NULL THEN 0 ELSE 1 END + CASE WHEN group_id IS NULL THEN 0 ELSE 1 END + CASE WHEN application_id IS NULL THEN 0 ELSE 1 END) = 1"));
        });

        Owned<PasswordPolicy>(b, "policy", "password_policies", e =>
        {
            e.Property(x => x.BannedWords).HasDefaultValueSql("'{}'::text[]");
            e.HasIndex(x => x.TenantId, "ux_password_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_password_policies_tenant");
        });
        Owned<MfaPolicy>(b, "policy", "mfa_policies", e =>
        {
            e.Property(x => x.PasskeyAttestation).UpperEnum().HasMaxLength(16);
            e.Property(x => x.AllowedAaguids).HasDefaultValueSql("'{}'::uuid[]");
            e.HasIndex(x => x.TenantId, "ux_mfa_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_mfa_policies_tenant");
        });
        Owned<SupportGrant>(b, "auth", "support_grants", e =>
        {
            e.Property(x => x.OperatorName).HasMaxLength(320);
            e.Property(x => x.Reason).HasMaxLength(500);
            e.HasIndex(x => x.TicketHash).IsUnique().HasDatabaseName("ux_support_grants_ticket");
        });
        Owned<PartnerRelationship>(b, "tenant", "partner_relationships", e =>
        {
            e.Property(x => x.Name).HasMaxLength(128);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.Property(x => x.EndedBy).UpperEnum().HasMaxLength(16);
            e.HasIndex(x => x.CodeHash).IsUnique().HasDatabaseName("ux_partner_relationships_code");
            e.HasIndex(x => x.CustomerTenantId);
            e.HasIndex(x => x.EndsAt).HasFilter("status = 'ACTIVE'");
        });
        Owned<PartnerPerson>(b, "tenant", "partner_people", e =>
        {
            e.HasIndex(x => new { x.RelationshipId, x.UserId }).IsUnique().HasDatabaseName("ux_partner_people_user");
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.AccountId).IsUnique().HasFilter("account_id IS NOT NULL").HasDatabaseName("ux_partner_people_account");
            e.HasOne<PartnerRelationship>().WithMany().HasForeignKey(x => x.RelationshipId).OnDelete(DeleteBehavior.Cascade);
        });
        Owned<SupportRequest>(b, "auth", "support_requests", e =>
        {
            e.Property(x => x.OperatorName).HasMaxLength(320);
            e.Property(x => x.Reason).HasMaxLength(500);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.HasIndex(x => new { x.TenantId, x.RequestedAt });
        });
        Owned<SelfServiceResetPolicy>(b, "policy", "self_service_reset_policies", e =>
        {
            e.Property(x => x.Audience).UpperEnum().HasMaxLength(16);
            e.Property(x => x.SecondFactor).UpperEnum().HasMaxLength(16);
            e.Property(x => x.GroupIds).HasDefaultValueSql("'{}'::uuid[]");
            e.HasIndex(x => x.TenantId, "ux_self_service_reset_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_self_service_reset_policies_tenant");
        });
        Owned<GroupPolicy>(b, "policy", "group_policies", e =>
        {
            e.Property(x => x.NamePrefix).HasMaxLength(64);
            e.Property(x => x.NameSuffix).HasMaxLength(64);
            e.Property(x => x.BlockedWords).HasDefaultValueSql("'{}'::text[]");
            e.Property(x => x.ExpirationAudience).UpperEnum().HasMaxLength(16);
            e.Property(x => x.ExpirationGroupIds).HasDefaultValueSql("'{}'::uuid[]");
            e.HasIndex(x => x.TenantId, "ux_group_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_group_policies_tenant");
        });
        Owned<LicenseAutoClaimPolicy>(b, "policy", "license_auto_claim_policies", e =>
        {
            e.Property(x => x.Skus).HasDefaultValueSql("'{}'::text[]");
            e.HasIndex(x => x.TenantId, "ux_license_auto_claim_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_license_auto_claim_policies_tenant");
        });
        Owned<SelfServiceSignUpPolicy>(b, "policy", "self_service_signup_policies", e =>
        {
            e.Property(x => x.Domains).HasDefaultValueSql("'{}'::text[]");
            e.Property(x => x.GroupIds).HasDefaultValueSql("'{}'::uuid[]");
            e.HasIndex(x => x.TenantId, "ux_self_service_signup_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_self_service_signup_policies_tenant");
        });
        Owned<CertificateAuthority>(b, "directory", "certificate_authorities", e =>
        {
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Thumbprint).HasMaxLength(64);
            e.Property(x => x.Subject).HasMaxLength(1000);
            e.Property(x => x.CrlUrl).HasMaxLength(2048);
            e.HasIndex(x => new { x.TenantId, x.Thumbprint }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_certificate_authorities_thumbprint");
        });
        Owned<CertificateAuthPolicy>(b, "policy", "certificate_auth_policies", e =>
        {
            e.Property(x => x.UserBinding).HasMaxLength(16);
            e.HasIndex(x => x.TenantId, "ux_certificate_auth_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_certificate_auth_policies_tenant");
        });
        Owned<LifecycleWorkflow>(b, "directory", "lifecycle_workflows", e =>
        {
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Description).HasMaxLength(500);
            e.Property(x => x.Kind).HasMaxLength(16);
            e.Property(x => x.OrgUnitIds).HasDefaultValueSql("'{}'::uuid[]");
            e.Property(x => x.Tasks).HasColumnType("jsonb").HasDefaultValueSql("'[]'::jsonb");
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_lifecycle_workflows_name");
        });
        Owned<LifecycleRun>(b, "directory", "lifecycle_runs", e =>
        {
            e.Property(x => x.Status).HasMaxLength(16);
            e.Property(x => x.Results).HasColumnType("jsonb").HasDefaultValueSql("'[]'::jsonb");
            // One scheduled run per workflow, person and date: a second node (or a second pass) cannot run the same tasks again.
            e.HasIndex(x => new { x.WorkflowId, x.UserId, x.TriggerDate }).IsUnique().HasFilter("on_demand = false")
                .HasDatabaseName("ux_lifecycle_runs_scheduled");
            e.HasIndex(x => new { x.WorkflowId, x.CreatedAt });
            e.HasIndex(x => x.UserId);
        });
        Owned<SignUpRequest>(b, "auth", "signup_requests", e =>
        {
            e.Property(x => x.Email).HasColumnType("citext").HasMaxLength(320);
            e.HasIndex(x => x.TokenHash);
            e.HasIndex(x => new { x.Email, x.CreatedAt });
            e.HasIndex(x => x.UserId);
        });
        Owned<ExtensionAttribute>(b, "directory", "extension_attributes", e =>
        {
            e.Property(x => x.Name).HasMaxLength(40);
            e.Property(x => x.DisplayName).HasMaxLength(100);
            e.Property(x => x.Type).HasMaxLength(16);
            e.Property(x => x.Description).HasMaxLength(500);
            // One attribute per name per tenant (contract 1.41, D107).
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasDatabaseName("ux_extension_attributes_name");
        });
        Owned<ProfileFieldPolicy>(b, "policy", "profile_field_policies", e =>
        {
            e.HasIndex(x => x.TenantId, "ux_profile_field_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_profile_field_policies_tenant");
        });
        Owned<GuestInvitationPolicy>(b, "policy", "guest_invitation_policies", e =>
        {
            e.Property(x => x.WhoMayInvite).UpperEnum().HasMaxLength(16);
            e.Property(x => x.DomainMode).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Domains).HasDefaultValueSql("'{}'::text[]");
            e.HasIndex(x => x.TenantId, "ux_guest_invitation_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_guest_invitation_policies_tenant");
        });
        Owned<TokenPolicy>(b, "policy", "token_policies", e =>
        {
            e.HasIndex(x => x.TenantId, "ux_token_policies_tenant").IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_token_policies_tenant");
            e.ToTable(t =>
            {
                t.HasCheckConstraint("ck_token_policies_access", "access_token_minutes IS NULL OR access_token_minutes BETWEEN 5 AND 60");
                t.HasCheckConstraint("ck_token_policies_refresh", "refresh_token_days IS NULL OR refresh_token_days BETWEEN 1 AND 90");
            });
        });

        b.Entity<AuditLog>(e =>
        {
            e.ToTable("audit_logs", "audit");
            e.Property(x => x.Action).HasMaxLength(96);
            e.Property(x => x.Result).UpperEnum().HasMaxLength(16);
            e.Property(x => x.OldValue).HasColumnType("jsonb");
            e.Property(x => x.NewValue).HasColumnType("jsonb");
            e.HasIndex(x => new { x.TenantId, x.OccurredAt });
        });
        b.Entity<DataProtectionKey>().ToTable("data_protection_keys", "auth");

        b.Entity<SigningKey>(e =>
        {
            e.ToTable("signing_keys", "keys");
            e.Property(x => x.Kid).HasMaxLength(64);
            e.HasIndex(x => x.Kid).IsUnique().HasDatabaseName("ux_signing_keys_kid");
            e.Property(x => x.Algorithm).HasMaxLength(16);
            e.Property(x => x.PublicJwk).HasColumnType("jsonb");
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            // One ACTIVE key and at most one NEXT key per algorithm: database rules.
            e.HasIndex(x => x.Algorithm).IsUnique().HasFilter("status = 'ACTIVE'").HasDatabaseName("ux_signing_keys_one_active");
            e.HasIndex(x => new { x.Algorithm, x.Status }).IsUnique().HasFilter("status = 'NEXT'").HasDatabaseName("ux_signing_keys_one_next");
        });

        Owned<ApiResource>(b, "apps", "resources", e =>
        {
            e.Property(x => x.Identifier).HasMaxLength(512);
            e.HasIndex(x => x.Identifier).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_resources_identifier");
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.Scopes).HasColumnType("jsonb");
            e.Property(x => x.AppRoles).HasColumnType("jsonb");
            e.Property(x => x.LicenseSkus).HasColumnType("jsonb");
            e.Property(x => x.EventAuth).HasColumnType("jsonb");
            e.Property(x => x.EventTypes).HasColumnType("jsonb");
            e.Property(x => x.TokenLifetimeOverrides).HasColumnType("jsonb");
            e.Property(x => x.StatusBaseUrl).HasMaxLength(2048);
            e.Property(x => x.SkuLimits).HasColumnType("jsonb");
            e.Property(x => x.ServicePlans).HasColumnType("jsonb");
            e.Property(x => x.LaunchTiles).HasColumnType("jsonb").HasDefaultValueSql("'[]'::jsonb");
            e.Property(x => x.GroupClaims).UpperEnum().HasMaxLength(16);
        });
        Owned<ClientApplication>(b, "apps", "applications", e =>
        {
            e.Property(x => x.ClientId).HasMaxLength(200);
            e.HasIndex(x => x.ClientId).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_applications_client_id");
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.Kind).UpperEnum().HasMaxLength(16);
            e.Property(x => x.BackchannelLogoutUri).HasMaxLength(2048);
            e.Property(x => x.PreAuthorizedResources).HasColumnType("jsonb").HasDefaultValueSql("'[]'::jsonb");
            e.Property(x => x.OptionalClaims).HasColumnType("jsonb").HasDefaultValueSql("'[]'::jsonb");
            e.Property(x => x.ApiRoles).HasColumnType("jsonb").HasDefaultValueSql("'[]'::jsonb");
        });
        Owned<AppCertificate>(b, "apps", "app_certificates", e =>
        {
            e.Property(x => x.Thumbprint).HasMaxLength(64);
            e.HasIndex(x => new { x.ApplicationId, x.Thumbprint }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_app_certificates_app_thumbprint");
        });
        Owned<Consent>(b, "apps", "consents", e =>
        {
            e.Property(x => x.Scopes).HasColumnType("jsonb");
            // One live consent per (tenant, application, user); null user = tenant-wide administrator consent.
            e.HasIndex(x => new { x.TenantId, x.ApplicationId, x.UserId }).IsUnique()
                .HasFilter("revoked_at IS NULL AND deleted_at IS NULL").AreNullsDistinct(false).HasDatabaseName("ux_consents_live");
        });
        Owned<ConsentRequest>(b, "apps", "consent_requests", e =>
        {
            e.Property(x => x.Scopes).HasColumnType("jsonb");
            e.Property(x => x.Reason).HasMaxLength(500);
            e.Property(x => x.DecisionReason).HasMaxLength(500);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            // One pending request per (tenant, application, person): asking again updates it (contract 1.33).
            e.HasIndex(x => new { x.TenantId, x.ApplicationId, x.RequestedBy }).IsUnique()
                .HasFilter("status = 'PENDING' AND deleted_at IS NULL").HasDatabaseName("ux_consent_requests_pending");
            e.HasIndex(x => new { x.TenantId, x.Status, x.RequestedAt });
        });
        Owned<BlockedApplication>(b, "apps", "blocked_applications", e =>
        {
            e.Property(x => x.Reason).HasMaxLength(500);
            // One live block per (tenant, application) (contract 1.34); blocking again updates the reason.
            e.HasIndex(x => new { x.TenantId, x.ApplicationId }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_blocked_applications_live");
        });
        Owned<AppOwner>(b, "apps", "app_owners", e =>
        {
            // One row per (application, person) (contract 1.41, D105).
            e.HasIndex(x => new { x.ApplicationId, x.UserId }).IsUnique().HasDatabaseName("ux_app_owners");
            e.HasIndex(x => new { x.TenantId, x.UserId });
        });
        Owned<ApiRoleAssignment>(b, "apps", "api_role_assignments", e =>
        {
            // One live row per (application, role, person or group) (contract 1.42, D112).
            e.Property(x => x.Role).HasMaxLength(64);
            e.HasIndex(x => new { x.ApplicationId, x.Role, x.UserId }).IsUnique().HasFilter("user_id IS NOT NULL AND deleted_at IS NULL")
                .HasDatabaseName("ux_api_role_assignments_user");
            e.HasIndex(x => new { x.ApplicationId, x.Role, x.GroupId }).IsUnique().HasFilter("group_id IS NOT NULL AND deleted_at IS NULL")
                .HasDatabaseName("ux_api_role_assignments_group");
            e.HasIndex(x => new { x.TenantId, x.UserId });
        });
        Owned<AppCollection>(b, "apps", "app_collections", e =>
        {
            // Collection names are unique per tenant among live rows (contract 1.41, D109).
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.Description).HasMaxLength(500);
            e.Property(x => x.ApplicationIds).HasColumnType("jsonb").HasDefaultValueSql("'[]'::jsonb");
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_app_collections_name");
        });
        Owned<CatalogListing>(b, "apps", "catalog_listings", e =>
        {
            e.Property(x => x.Description).HasMaxLength(1000);
            e.Property(x => x.Category).HasMaxLength(32);
            e.Property(x => x.HomepageUrl).HasMaxLength(2000);
            e.Property(x => x.PrivacyUrl).HasMaxLength(2000);
            e.Property(x => x.TermsUrl).HasMaxLength(2000);
            e.Property(x => x.ReviewReason).HasMaxLength(500);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            // One listing per application (contract 1.35): the publisher edits it in place.
            e.HasIndex(x => x.ApplicationId).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_catalog_listings_app");
        });
        b.Entity<SessionClient>(e =>
        {
            e.ToTable("session_clients", "auth");
            e.HasKey(x => new { x.SessionId, x.ClientId });
            e.Property(x => x.ClientId).HasMaxLength(200);
        });
        b.Entity<LogoutDelivery>(e =>
        {
            e.ToTable("logout_deliveries", "auth");
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.Property(x => x.ClientId).HasMaxLength(200);
            e.Property(x => x.Uri).HasMaxLength(2048);
            e.HasIndex(x => new { x.SessionId, x.ClientId }).IsUnique().HasDatabaseName("ux_logout_deliveries_session_client");
            e.HasIndex(x => new { x.Status, x.NextAttemptAt });
        });

        b.Entity<EventDelivery>(e =>
        {
            e.ToTable("deliveries", "events");
            e.Property(x => x.SubjectType).HasMaxLength(16);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.Property(x => x.LastError).HasMaxLength(512);
            e.HasIndex(x => new { x.OutboxId, x.ResourceId }).IsUnique().HasDatabaseName("ux_deliveries_outbox_resource");
            e.HasIndex(x => new { x.Status, x.NextAttemptAt });
            e.HasIndex(x => new { x.ResourceId, x.SubjectType, x.SubjectId, x.SubjectSeq });
            e.HasIndex(x => x.Jti).IsUnique().HasDatabaseName("ux_deliveries_jti");
        });
        Owned<IdentityProvider>(b, "federation", "identity_providers", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.Type).UpperEnum().HasMaxLength(8);
            e.Property(x => x.Settings).HasColumnType("jsonb");
            e.Property(x => x.AttributeMapping).HasColumnType("jsonb");
        });
        Owned<FederatedIdentity>(b, "federation", "identities", e =>
        {
            e.Property(x => x.Subject).HasMaxLength(512);
            // One BlueID person per identity at a provider; one identity per person at a provider.
            e.HasIndex(x => new { x.ProviderId, x.Subject }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_federated_subject");
            e.HasIndex(x => new { x.ProviderId, x.UserId }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_federated_user");
        });
        Owned<ProvisioningClient>(b, "provisioning", "clients", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.Kind).UpperEnum().HasMaxLength(8);
            e.Property(x => x.LastSyncReport).HasColumnType("jsonb");
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_provisioning_clients_name");
            e.HasIndex(x => x.TokenHash).IsUnique().HasFilter("token_hash IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_provisioning_clients_token");
        });
        Owned<PassThroughRequest>(b, "provisioning", "pass_through_requests", e =>
        {
            e.Property(x => x.State).UpperEnum().HasMaxLength(8);
            e.HasIndex(x => new { x.TenantId, x.State, x.ExpiresAt }).HasDatabaseName("ix_pass_through_pending");
        });
        Owned<SamlApplication>(b, "apps", "saml_applications", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.EntityId).HasMaxLength(1024);
            e.Property(x => x.AcsUrl).HasMaxLength(2048);
            e.Property(x => x.NameIdFormat).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Attributes).HasColumnType("jsonb");
            e.Property(x => x.SloUrl).HasMaxLength(2048);
            e.Property(x => x.SigningCertificate).HasMaxLength(16384);
            e.Property(x => x.EncryptionCertificate).HasMaxLength(16384);
            e.Property(x => x.EncryptionMethod).UpperEnum().HasMaxLength(16);
            e.HasIndex(x => new { x.TenantId, x.EntityId }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_saml_applications_entity");
        });
        Owned<SamlAppSession>(b, "apps", "saml_sessions", e =>
        {
            e.Property(x => x.NameId).HasMaxLength(512);
            e.Property(x => x.NameIdFormat).HasMaxLength(256);
            e.HasIndex(x => new { x.SessionId, x.AppId }).IsUnique().HasDatabaseName("ux_saml_sessions_session_app");
        });
        Owned<FederatedSession>(b, "auth", "federated_sessions", e =>
        {
            e.Property(x => x.NameId).HasMaxLength(512);
            e.Property(x => x.NameIdFormat).HasMaxLength(256);
            e.Property(x => x.NameQualifier).HasMaxLength(1024);
            e.Property(x => x.SpNameQualifier).HasMaxLength(1024);
            e.Property(x => x.SessionIndex).HasMaxLength(256);
            e.HasIndex(x => x.SessionId).IsUnique().HasDatabaseName("ux_federated_sessions_session");
            e.HasIndex(x => new { x.ProviderId, x.NameId }).HasDatabaseName("ix_federated_sessions_subject");
        });
        Owned<TenantAppLink>(b, "apps", "tenant_links", e =>
        {
            e.HasIndex(x => new { x.TenantId, x.ApplicationId }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_app_tenant_links");
        });
        Owned<AppAssignment>(b, "apps", "assignments", e =>
        {
            e.HasIndex(x => new { x.AppId, x.UserId }).IsUnique().HasFilter("user_id IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_app_assignments_user");
            e.HasIndex(x => new { x.AppId, x.GroupId }).IsUnique().HasFilter("group_id IS NOT NULL AND deleted_at IS NULL").HasDatabaseName("ux_app_assignments_group");
        });
        Owned<SamlCertificate>(b, "apps", "saml_certificates", e =>
        {
            e.Property(x => x.Thumbprint).HasMaxLength(64);
            e.Property(x => x.Use).UpperEnum().HasMaxLength(8);
            e.HasIndex(x => new { x.TenantId, x.Use }, "ux_saml_certificates_active").IsUnique().HasFilter("active AND deleted_at IS NULL")
                .HasDatabaseName("ux_saml_certificates_active");
        });
        Owned<OutboundProvisioning>(b, "apps", "outbound_provisioning", e =>
        {
            e.Property(x => x.TargetUrl).HasMaxLength(2048);
            e.Property(x => x.Attributes).HasColumnType("jsonb").HasDefaultValueSql("'[]'::jsonb");
            e.Property(x => x.LastReport).HasColumnType("jsonb");
            e.HasIndex(x => x.AppId).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_outbound_provisioning_app");
        });
        Owned<ProvisionedObject>(b, "apps", "provisioned_objects", e =>
        {
            e.Property(x => x.RemoteId).HasMaxLength(256);
            e.Property(x => x.Hash).HasMaxLength(64);
            e.HasIndex(x => new { x.ProvisioningId, x.UserId }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_provisioned_objects_user");
        });
        Owned<ProvisionedGroup>(b, "apps", "provisioned_groups", e =>
        {
            e.Property(x => x.RemoteId).HasMaxLength(256);
            e.Property(x => x.DisplayName).HasMaxLength(256);
            e.Property(x => x.Hash).HasMaxLength(64);
            e.HasIndex(x => new { x.ProvisioningId, x.GroupId }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_provisioned_groups_group");
        });
        Owned<AccessPolicy>(b, "policy", "access_policies", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.State).UpperEnum().HasMaxLength(16);
            e.Property(x => x.Conditions).HasColumnType("jsonb");
            e.Property(x => x.Grant).HasColumnType("jsonb");
            e.Property(x => x.Session).HasColumnType("jsonb");
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_access_policies_name");
        });
        Owned<NamedLocation>(b, "policy", "named_locations", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.IpRanges).HasColumnType("jsonb");
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_named_locations_name");
        });
        Owned<TermsOfUse>(b, "policy", "terms_of_use", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_terms_of_use_name");
        });
        Owned<AuthenticationStrength>(b, "policy", "authentication_strengths", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.Combinations).HasColumnType("jsonb");
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_authentication_strengths_name");
        });
        Owned<PermissionClassification>(b, "policy", "permission_classifications", e =>
        {
            e.Property(x => x.Scope).HasMaxLength(200);
            e.HasIndex(x => new { x.TenantId, x.Scope }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_permission_classifications_scope");
        });
        Owned<AccessPackage>(b, "policy", "access_packages", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.Description).HasMaxLength(1000);
            e.Property(x => x.Approvers).HasMaxLength(16);
            e.Property(x => x.GroupIds).HasDefaultValueSql("'{}'::uuid[]");
            e.Property(x => x.AppIds).HasDefaultValueSql("'{}'::uuid[]");
            e.Property(x => x.RequestorGroupIds).HasDefaultValueSql("'{}'::uuid[]");
            e.Property(x => x.ApproverIds).HasDefaultValueSql("'{}'::uuid[]");
            e.Property(x => x.SecondApproverIds).HasDefaultValueSql("'{}'::uuid[]");
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_access_packages_name");
        });
        Owned<AccessPackageAssignment>(b, "policy", "access_package_assignments", e =>
        {
            e.Property(x => x.Status).HasMaxLength(16);
            e.Property(x => x.Justification).HasMaxLength(500);
            e.Property(x => x.DecisionNote).HasMaxLength(500);
            e.Property(x => x.FirstDecisionNote).HasMaxLength(500);
            e.Property(x => x.AddedGroupIds).HasDefaultValueSql("'{}'::uuid[]");
            e.Property(x => x.AddedAppIds).HasDefaultValueSql("'{}'::uuid[]");
            e.HasIndex(x => new { x.PackageId, x.UserId }).IsUnique().HasFilter("deleted_at IS NULL AND status IN ('PENDING', 'DELIVERED')")
                .HasDatabaseName("ux_access_package_assignments_live");
            e.HasIndex(x => new { x.Status, x.ExpiresAt });
            e.HasIndex(x => x.UserId);
            e.HasOne<AccessPackage>().WithMany().HasForeignKey(x => x.PackageId).OnDelete(DeleteBehavior.Cascade);
        });
        Owned<AccessReview>(b, "policy", "access_reviews", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.Kind).HasMaxLength(32);
            e.Property(x => x.Reviewers).HasMaxLength(16);
            e.Property(x => x.DefaultDecision).HasMaxLength(16);
            e.Property(x => x.Status).HasMaxLength(16);
            e.Property(x => x.ReviewerIds).HasDefaultValueSql("'{}'::uuid[]");
            e.Property(x => x.RepeatProblem).HasMaxLength(64);
            e.HasIndex(x => new { x.Status, x.EndsAt });
            // A round has one successor, whatever the number of nodes that run the monitor.
            e.HasIndex(x => x.PreviousReviewId).IsUnique().HasDatabaseName("ux_access_reviews_previous");
        });
        Owned<AccessReviewItem>(b, "policy", "access_review_items", e =>
        {
            e.Property(x => x.RoleCode).HasMaxLength(64);
            e.Property(x => x.Decision).HasMaxLength(16);
            e.Property(x => x.Outcome).HasMaxLength(32);
            e.Property(x => x.Justification).HasMaxLength(500);
            e.HasIndex(x => x.ReviewId);
            e.HasIndex(x => x.UserId);
            e.HasOne<AccessReview>().WithMany().HasForeignKey(x => x.ReviewId).OnDelete(DeleteBehavior.Cascade);
        });
        Owned<LogStream>(b, "policy", "log_streams", e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.Property(x => x.TargetUrl).HasMaxLength(2048);
            e.Property(x => x.Format).HasMaxLength(32);
            e.Property(x => x.HeaderName).HasMaxLength(100);
            e.Property(x => x.LastError).HasMaxLength(500);
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_log_streams_name");
        });
        Owned<UserRisk>(b, "auth", "user_risks", e =>
        {
            e.Property(x => x.Level).HasMaxLength(16);
            e.Property(x => x.State).HasMaxLength(32);
            e.Property(x => x.Reason).HasMaxLength(64);
            e.HasIndex(x => x.UserId).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_user_risks_user");
        });
        Owned<TermsAcceptance>(b, "auth", "terms_acceptances", e =>
        {
            e.Property(x => x.Ip).HasMaxLength(64);
            e.HasIndex(x => new { x.TermsId, x.UserId, x.Version }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_terms_acceptances_version");
            e.HasIndex(x => x.UserId);
        });
        Owned<EmergencyAccount>(b, "policy", "emergency_accounts", e =>
        {
            e.HasIndex(x => new { x.TenantId, x.UserId }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_emergency_accounts_user");
        });
        Owned<LegalHold>(b, "directory", "legal_holds", e =>
        {
            e.HasIndex(x => new { x.UserId, x.ResourceId }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_legal_holds_user_resource");
        });
        Owned<TenantLogo>(b, "tenant", "logos", e =>
        {
            e.Property(x => x.ContentType).HasMaxLength(32);
            e.Property(x => x.Purpose).HasMaxLength(16);
            e.HasIndex(x => new { x.TenantId, x.Purpose, x.ThemeId }).IsUnique().HasFilter("deleted_at IS NULL").AreNullsDistinct(false)
                .HasDatabaseName("ux_logos_tenant_purpose_theme");
        });
        Owned<GroupJoinRequest>(b, "directory", "group_join_requests", e =>
        {
            e.Property(x => x.Reason).HasMaxLength(500);
            e.Property(x => x.DecisionMessage).HasMaxLength(500);
            e.Property(x => x.Status).UpperEnum().HasMaxLength(16);
            e.HasIndex(x => new { x.GroupId, x.UserId }).IsUnique().HasFilter("status = 'PENDING' AND deleted_at IS NULL").HasDatabaseName("ux_group_join_requests_pending");
            e.HasIndex(x => x.UserId);
        });
        Owned<GroupOwnerClaim>(b, "directory", "group_owner_claims", e =>
        {
            e.HasIndex(x => x.TokenHash).IsUnique().HasDatabaseName("ux_group_owner_claims_token");
            e.HasIndex(x => new { x.GroupId, x.UserId }).IsUnique().HasFilter("decided_at IS NULL AND deleted_at IS NULL").HasDatabaseName("ux_group_owner_claims_waiting");
            e.HasIndex(x => x.UserId);
        });
        Owned<TenantTheme>(b, "tenant", "themes", e =>
        {
            e.Property(x => x.Name).HasMaxLength(64);
            e.Property(x => x.AccentColor).HasMaxLength(7);
            e.Property(x => x.GroupIds).HasDefaultValueSql("'{}'::uuid[]");
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_themes_name");
        });
        Owned<CrossTenantPolicy>(b, "policy", "cross_tenant", e =>
        {
            e.Property(x => x.Inbound).HasColumnType("jsonb");
            e.Property(x => x.Outbound).HasColumnType("jsonb");
            // One default row and one row per partner: NULL partner counts as one value.
            e.HasIndex(x => new { x.TenantId, x.PartnerTenantId }).IsUnique().AreNullsDistinct(false).HasFilter("deleted_at IS NULL")
                .HasDatabaseName("ux_cross_tenant_partner");
        });
        Owned<ExchangeRule>(b, "apps", "exchange_rules", e =>
        {
            e.Property(x => x.Scopes).HasColumnType("jsonb");
            e.HasIndex(x => new { x.FromResourceId, x.ToResourceId }).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_exchange_rules_pair");
        });
        Owned<AppPassword>(b, "auth", "app_passwords", e =>
        {
            e.Property(x => x.Name).HasMaxLength(100);
            e.Property(x => x.LastUsedIp).HasMaxLength(64);
            e.HasIndex(x => new { x.UserId, x.ResourceId });
        });

        // docs/00 D91: one live temporary access pass per person.
        Owned<TemporaryAccessPass>(b, "auth", "temporary_access_passes", e =>
        {
            e.HasIndex(x => x.UserId).IsUnique().HasFilter("deleted_at IS NULL").HasDatabaseName("ux_temporary_access_passes_user");
        });

        b.Entity<UsedToken>(e =>
        {
            e.ToTable("used_tokens", "auth");
            e.HasKey(x => new { x.Kind, x.Value });
            e.Property(x => x.Kind).HasMaxLength(16);
            e.Property(x => x.Value).HasMaxLength(512);
            e.HasIndex(x => x.ExpiresAt);
        });

        // OpenIddict's own tables (applications, authorizations, scopes, tokens) in their schema (PROMPT 4 oauth.*).
        b.UseOpenIddict<Guid>();
        b.Entity<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication<Guid>>().ToTable("applications", "oauth");
        b.Entity<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization<Guid>>().ToTable("authorizations", "oauth");
        b.Entity<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreScope<Guid>>().ToTable("scopes", "oauth");
        b.Entity<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreToken<Guid>>().ToTable("tokens", "oauth");
    }

    /// <summary>A tenant-owned table: schema, closed-by-default tenant filter plus soft-delete filter.</summary>
    private void Owned<T>(ModelBuilder b, string schema, string table, Action<EntityTypeBuilder<T>> configure) where T : Entity
    {
        b.Entity<T>(e =>
        {
            e.ToTable(table, schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.TenantId);
            e.HasQueryFilter(x => x.TenantId == CurrentTenantId && x.DeletedAt == null);
            configure(e);
        });
    }

    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        Stamp();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        Stamp();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    private void Stamp()
    {
        var now = DateTimeOffset.UtcNow;
        var actor = tenant.UserId;
        foreach (var entry in ChangeTracker.Entries<Entity>())
        {
            switch (entry.State)
            {
                case EntityState.Added:
                    if (entry.Entity.CreatedAt == default)
                    {
                        entry.Entity.CreatedAt = now;
                    }

                    entry.Entity.UpdatedAt = entry.Entity.CreatedAt;
                    entry.Entity.CreatedBy ??= actor;
                    entry.Entity.UpdatedBy ??= actor;
                    break;
                case EntityState.Modified:
                    entry.Entity.UpdatedAt = now;
                    entry.Entity.UpdatedBy = actor ?? entry.Entity.UpdatedBy;
                    break;
            }
        }
    }
}
