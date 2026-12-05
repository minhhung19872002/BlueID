using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class SamlSingleLogoutAndEncryption : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_saml_certificates_active",
                schema: "apps",
                table: "saml_certificates");

            migrationBuilder.AddColumn<string>(
                name: "use",
                schema: "apps",
                table: "saml_certificates",
                type: "character varying(8)",
                maxLength: 8,
                nullable: false,
                // Every certificate before this migration is a tenant IdP certificate.
                defaultValue: "IDP");

            migrationBuilder.AddColumn<string>(
                name: "encryption_certificate",
                schema: "apps",
                table: "saml_applications",
                type: "character varying(16384)",
                maxLength: 16384,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "encryption_method",
                schema: "apps",
                table: "saml_applications",
                type: "character varying(16)",
                maxLength: 16,
                nullable: false,
                defaultValue: "AES256_GCM");

            migrationBuilder.AddColumn<string>(
                name: "signing_certificate",
                schema: "apps",
                table: "saml_applications",
                type: "character varying(16384)",
                maxLength: 16384,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "slo_url",
                schema: "apps",
                table: "saml_applications",
                type: "character varying(2048)",
                maxLength: 2048,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "federated_sessions",
                schema: "auth",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    session_id = table.Column<Guid>(type: "uuid", nullable: false),
                    provider_id = table.Column<Guid>(type: "uuid", nullable: false),
                    name_id = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    name_id_format = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    name_qualifier = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    sp_name_qualifier = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    session_index = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_federated_sessions", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "saml_sessions",
                schema: "apps",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    session_id = table.Column<Guid>(type: "uuid", nullable: false),
                    app_id = table.Column<Guid>(type: "uuid", nullable: false),
                    name_id = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    name_id_format = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_saml_sessions", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ux_saml_certificates_active",
                schema: "apps",
                table: "saml_certificates",
                columns: new[] { "tenant_id", "use" },
                unique: true,
                filter: "active AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_federated_sessions_subject",
                schema: "auth",
                table: "federated_sessions",
                columns: new[] { "provider_id", "name_id" });

            migrationBuilder.CreateIndex(
                name: "ix_federated_sessions_tenant_id",
                schema: "auth",
                table: "federated_sessions",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_federated_sessions_session",
                schema: "auth",
                table: "federated_sessions",
                column: "session_id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_saml_sessions_tenant_id",
                schema: "apps",
                table: "saml_sessions",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_saml_sessions_session_app",
                schema: "apps",
                table: "saml_sessions",
                columns: new[] { "session_id", "app_id" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "federated_sessions",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "saml_sessions",
                schema: "apps");

            migrationBuilder.DropIndex(
                name: "ux_saml_certificates_active",
                schema: "apps",
                table: "saml_certificates");

            migrationBuilder.DropColumn(
                name: "use",
                schema: "apps",
                table: "saml_certificates");

            migrationBuilder.DropColumn(
                name: "encryption_certificate",
                schema: "apps",
                table: "saml_applications");

            migrationBuilder.DropColumn(
                name: "encryption_method",
                schema: "apps",
                table: "saml_applications");

            migrationBuilder.DropColumn(
                name: "signing_certificate",
                schema: "apps",
                table: "saml_applications");

            migrationBuilder.DropColumn(
                name: "slo_url",
                schema: "apps",
                table: "saml_applications");

            migrationBuilder.CreateIndex(
                name: "ux_saml_certificates_active",
                schema: "apps",
                table: "saml_certificates",
                column: "tenant_id",
                unique: true,
                filter: "active AND deleted_at IS NULL");
        }
    }
}
