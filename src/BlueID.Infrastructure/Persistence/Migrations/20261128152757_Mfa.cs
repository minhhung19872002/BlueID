using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class Mfa : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "email_tokens",
                schema: "auth",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    purpose = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    token_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    sent_to = table.Column<string>(type: "citext", maxLength: 320, nullable: true),
                    method_id = table.Column<Guid>(type: "uuid", nullable: true),
                    attempts = table.Column<int>(type: "integer", nullable: false),
                    expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    used_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_email_tokens", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "known_devices",
                schema: "auth",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    device_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    last_seen_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ip = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    user_agent = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    mfa_remembered_until = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_known_devices", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "mail_messages",
                schema: "auth",
                columns: table => new
                {
                    id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: true),
                    template = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    to_address = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false),
                    content = table.Column<byte[]>(type: "bytea", nullable: true),
                    status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    attempts = table.Column<int>(type: "integer", nullable: false),
                    next_attempt_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    last_error = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    sent_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_mail_messages", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "mfa_methods",
                schema: "auth",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    type = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    secret_encrypted = table.Column<byte[]>(type: "bytea", nullable: true),
                    last_used_step = table.Column<long>(type: "bigint", nullable: true),
                    email = table.Column<string>(type: "citext", maxLength: 320, nullable: true),
                    credential_id = table.Column<byte[]>(type: "bytea", nullable: true),
                    public_key = table.Column<byte[]>(type: "bytea", nullable: true),
                    sign_count = table.Column<long>(type: "bigint", nullable: false),
                    aaguid = table.Column<Guid>(type: "uuid", nullable: true),
                    transports = table.Column<string>(type: "jsonb", nullable: false),
                    is_passkey = table.Column<bool>(type: "boolean", nullable: false),
                    attestation_format = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    is_default = table.Column<bool>(type: "boolean", nullable: false),
                    confirmed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    last_used_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_mfa_methods", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "mfa_policies",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    required = table.Column<bool>(type: "boolean", nullable: false),
                    email_otp_allowed = table.Column<bool>(type: "boolean", nullable: false),
                    remember_device_days = table.Column<int>(type: "integer", nullable: false),
                    passkey_attestation = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_mfa_policies", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "password_policies",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    min_length = table.Column<int>(type: "integer", nullable: false),
                    require_classes = table.Column<int>(type: "integer", nullable: false),
                    blocklist_enabled = table.Column<bool>(type: "boolean", nullable: false),
                    max_age_days = table.Column<int>(type: "integer", nullable: true),
                    history = table.Column<int>(type: "integer", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_password_policies", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "recovery_codes",
                schema: "auth",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    method_id = table.Column<Guid>(type: "uuid", nullable: false),
                    code_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    used_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_recovery_codes", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_sign_in_logs_ip_occurred_at",
                schema: "auth",
                table: "sign_in_logs",
                columns: new[] { "ip", "occurred_at" });

            migrationBuilder.CreateIndex(
                name: "ix_email_tokens_tenant_id",
                schema: "auth",
                table: "email_tokens",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_email_tokens_token_hash",
                schema: "auth",
                table: "email_tokens",
                column: "token_hash");

            migrationBuilder.CreateIndex(
                name: "ix_email_tokens_user_id_purpose_created_at",
                schema: "auth",
                table: "email_tokens",
                columns: new[] { "user_id", "purpose", "created_at" });

            migrationBuilder.CreateIndex(
                name: "ix_known_devices_tenant_id",
                schema: "auth",
                table: "known_devices",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_known_devices_user_device",
                schema: "auth",
                table: "known_devices",
                columns: new[] { "user_id", "device_hash" },
                unique: true,
                filter: "deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_mail_messages_status_next_attempt_at",
                schema: "auth",
                table: "mail_messages",
                columns: new[] { "status", "next_attempt_at" });

            migrationBuilder.CreateIndex(
                name: "ix_mail_messages_user_id_created_at",
                schema: "auth",
                table: "mail_messages",
                columns: new[] { "user_id", "created_at" });

            migrationBuilder.CreateIndex(
                name: "ix_mfa_methods_tenant_id",
                schema: "auth",
                table: "mfa_methods",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_mfa_methods_user_id_type",
                schema: "auth",
                table: "mfa_methods",
                columns: new[] { "user_id", "type" });

            migrationBuilder.CreateIndex(
                name: "ux_mfa_methods_credential_id",
                schema: "auth",
                table: "mfa_methods",
                column: "credential_id",
                unique: true,
                filter: "credential_id IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ux_mfa_methods_one_default",
                schema: "auth",
                table: "mfa_methods",
                column: "user_id",
                unique: true,
                filter: "is_default AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ux_mfa_methods_one_email",
                schema: "auth",
                table: "mfa_methods",
                column: "user_id",
                unique: true,
                filter: "type = 'EMAIL_OTP' AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ux_mfa_methods_one_recovery_set",
                schema: "auth",
                table: "mfa_methods",
                column: "user_id",
                unique: true,
                filter: "type = 'RECOVERY_CODES' AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_mfa_policies_tenant_id",
                schema: "policy",
                table: "mfa_policies",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_mfa_policies_tenant",
                schema: "policy",
                table: "mfa_policies",
                column: "tenant_id",
                unique: true,
                filter: "deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_password_policies_tenant_id",
                schema: "policy",
                table: "password_policies",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_password_policies_tenant",
                schema: "policy",
                table: "password_policies",
                column: "tenant_id",
                unique: true,
                filter: "deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_recovery_codes_method_id",
                schema: "auth",
                table: "recovery_codes",
                column: "method_id");

            migrationBuilder.CreateIndex(
                name: "ix_recovery_codes_tenant_id",
                schema: "auth",
                table: "recovery_codes",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_recovery_codes_user_id_used_at",
                schema: "auth",
                table: "recovery_codes",
                columns: new[] { "user_id", "used_at" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "email_tokens",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "known_devices",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "mail_messages",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "mfa_methods",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "mfa_policies",
                schema: "policy");

            migrationBuilder.DropTable(
                name: "password_policies",
                schema: "policy");

            migrationBuilder.DropTable(
                name: "recovery_codes",
                schema: "auth");

            migrationBuilder.DropIndex(
                name: "ix_sign_in_logs_ip_occurred_at",
                schema: "auth",
                table: "sign_in_logs");
        }
    }
}
