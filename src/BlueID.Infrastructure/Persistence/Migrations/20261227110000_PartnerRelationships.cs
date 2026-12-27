using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class PartnerRelationships : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_users_guest_home",
                schema: "directory",
                table: "users");

            migrationBuilder.AddColumn<Guid>(
                name: "partnership_id",
                schema: "policy",
                table: "admin_role_assignments",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "partner_relationships",
                schema: "tenant",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    name = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    roles = table.Column<string[]>(type: "text[]", nullable: false),
                    days = table.Column<int>(type: "integer", nullable: false),
                    code_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    code_expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    customer_tenant_id = table.Column<Guid>(type: "uuid", nullable: true),
                    accepted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ends_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ended_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ended_by = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_partner_relationships", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "partner_people",
                schema: "tenant",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    relationship_id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    roles = table.Column<string[]>(type: "text[]", nullable: false),
                    account_id = table.Column<Guid>(type: "uuid", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_partner_people", x => x.id);
                    table.ForeignKey(
                        name: "fk_partner_people_partner_relationships_relationship_id",
                        column: x => x.relationship_id,
                        principalSchema: "tenant",
                        principalTable: "partner_relationships",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "ux_users_guest_home",
                schema: "directory",
                table: "users",
                columns: new[] { "tenant_id", "home_user_id" },
                unique: true,
                filter: "account_type = 'GUEST' AND home_user_id IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_partner_people_tenant_id",
                schema: "tenant",
                table: "partner_people",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_partner_people_user_id",
                schema: "tenant",
                table: "partner_people",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ux_partner_people_account",
                schema: "tenant",
                table: "partner_people",
                column: "account_id",
                unique: true,
                filter: "account_id IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "ux_partner_people_user",
                schema: "tenant",
                table: "partner_people",
                columns: new[] { "relationship_id", "user_id" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_partner_relationships_customer_tenant_id",
                schema: "tenant",
                table: "partner_relationships",
                column: "customer_tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_partner_relationships_ends_at",
                schema: "tenant",
                table: "partner_relationships",
                column: "ends_at",
                filter: "status = 'ACTIVE'");

            migrationBuilder.CreateIndex(
                name: "ix_partner_relationships_tenant_id",
                schema: "tenant",
                table: "partner_relationships",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_partner_relationships_code",
                schema: "tenant",
                table: "partner_relationships",
                column: "code_hash",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "partner_people",
                schema: "tenant");

            migrationBuilder.DropTable(
                name: "partner_relationships",
                schema: "tenant");

            migrationBuilder.DropIndex(
                name: "ux_users_guest_home",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "partnership_id",
                schema: "policy",
                table: "admin_role_assignments");

            migrationBuilder.CreateIndex(
                name: "ux_users_guest_home",
                schema: "directory",
                table: "users",
                columns: new[] { "tenant_id", "home_user_id" },
                unique: true,
                filter: "home_user_id IS NOT NULL AND deleted_at IS NULL");
        }
    }
}
