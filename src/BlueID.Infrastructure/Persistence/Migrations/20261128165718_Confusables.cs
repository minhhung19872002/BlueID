using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class Confusables : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "display_name_skeleton",
                schema: "directory",
                table: "users",
                type: "character varying(256)",
                maxLength: 256,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "upn_skeleton",
                schema: "directory",
                table: "users",
                type: "character varying(320)",
                maxLength: 320,
                nullable: false,
                defaultValue: "");

            migrationBuilder.CreateIndex(
                name: "ix_users_tenant_id_display_name_skeleton",
                schema: "directory",
                table: "users",
                columns: new[] { "tenant_id", "display_name_skeleton" });

            migrationBuilder.CreateIndex(
                name: "ix_users_upn_skeleton",
                schema: "directory",
                table: "users",
                column: "upn_skeleton");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ix_users_tenant_id_display_name_skeleton",
                schema: "directory",
                table: "users");

            migrationBuilder.DropIndex(
                name: "ix_users_upn_skeleton",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "display_name_skeleton",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "upn_skeleton",
                schema: "directory",
                table: "users");
        }
    }
}
