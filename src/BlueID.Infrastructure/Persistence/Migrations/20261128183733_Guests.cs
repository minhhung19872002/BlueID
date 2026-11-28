using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class Guests : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AlterColumn<string>(
                name: "invitation_state",
                schema: "directory",
                table: "users",
                type: "character varying(32)",
                maxLength: 32,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "text",
                oldNullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "guest_expires_at",
                schema: "directory",
                table: "users",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "home_user_id",
                schema: "directory",
                table: "users",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "parent_session_id",
                schema: "auth",
                table: "sessions",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "cross_tenant",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    partner_tenant_id = table.Column<Guid>(type: "uuid", nullable: true),
                    inbound = table.Column<string>(type: "jsonb", nullable: false),
                    outbound = table.Column<string>(type: "jsonb", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_cross_tenant", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ux_users_guest_home",
                schema: "directory",
                table: "users",
                columns: new[] { "tenant_id", "home_user_id" },
                unique: true,
                filter: "home_user_id IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ux_users_guest_mail",
                schema: "directory",
                table: "users",
                columns: new[] { "tenant_id", "mail" },
                unique: true,
                filter: "account_type = 'GUEST' AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_sessions_parent_session_id",
                schema: "auth",
                table: "sessions",
                column: "parent_session_id");

            migrationBuilder.CreateIndex(
                name: "ix_cross_tenant_tenant_id",
                schema: "policy",
                table: "cross_tenant",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_cross_tenant_partner",
                schema: "policy",
                table: "cross_tenant",
                columns: new[] { "tenant_id", "partner_tenant_id" },
                unique: true,
                filter: "deleted_at IS NULL")
                .Annotation("Npgsql:NullsDistinct", false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "cross_tenant",
                schema: "policy");

            migrationBuilder.DropIndex(
                name: "ux_users_guest_home",
                schema: "directory",
                table: "users");

            migrationBuilder.DropIndex(
                name: "ux_users_guest_mail",
                schema: "directory",
                table: "users");

            migrationBuilder.DropIndex(
                name: "ix_sessions_parent_session_id",
                schema: "auth",
                table: "sessions");

            migrationBuilder.DropColumn(
                name: "guest_expires_at",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "home_user_id",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "parent_session_id",
                schema: "auth",
                table: "sessions");

            migrationBuilder.AlterColumn<string>(
                name: "invitation_state",
                schema: "directory",
                table: "users",
                type: "text",
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(32)",
                oldMaxLength: 32,
                oldNullable: true);
        }
    }
}
