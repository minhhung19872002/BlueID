using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class CertificateSignIn : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "certificate_auth_policies",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    enabled = table.Column<bool>(type: "boolean", nullable: false),
                    user_binding = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    multi_factor = table.Column<bool>(type: "boolean", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_certificate_auth_policies", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "certificate_authorities",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    certificate = table.Column<byte[]>(type: "bytea", nullable: false),
                    thumbprint = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    subject = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: false),
                    is_root = table.Column<bool>(type: "boolean", nullable: false),
                    not_after = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    crl_url = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    crl = table.Column<byte[]>(type: "bytea", nullable: true),
                    crl_next_update = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    crl_fetched_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_certificate_authorities", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_certificate_auth_policies_tenant_id",
                schema: "policy",
                table: "certificate_auth_policies",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_certificate_auth_policies_tenant",
                schema: "policy",
                table: "certificate_auth_policies",
                column: "tenant_id",
                unique: true,
                filter: "deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_certificate_authorities_tenant_id",
                schema: "directory",
                table: "certificate_authorities",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_certificate_authorities_thumbprint",
                schema: "directory",
                table: "certificate_authorities",
                columns: new[] { "tenant_id", "thumbprint" },
                unique: true,
                filter: "deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "certificate_auth_policies",
                schema: "policy");

            migrationBuilder.DropTable(
                name: "certificate_authorities",
                schema: "directory");
        }
    }
}
