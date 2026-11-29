using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class BrandingBackground : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_logos_tenant",
                schema: "tenant",
                table: "logos");

            migrationBuilder.AddColumn<string>(
                name: "purpose",
                schema: "tenant",
                table: "logos",
                type: "character varying(16)",
                maxLength: 16,
                nullable: false,
                // Every picture stored before backgrounds existed is a logo.
                defaultValue: "logo");

            migrationBuilder.CreateIndex(
                name: "ix_logos_tenant_id",
                schema: "tenant",
                table: "logos",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_logos_tenant_purpose",
                schema: "tenant",
                table: "logos",
                columns: new[] { "tenant_id", "purpose" },
                unique: true,
                filter: "deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ix_logos_tenant_id",
                schema: "tenant",
                table: "logos");

            migrationBuilder.DropIndex(
                name: "ux_logos_tenant_purpose",
                schema: "tenant",
                table: "logos");

            migrationBuilder.DropColumn(
                name: "purpose",
                schema: "tenant",
                table: "logos");

            migrationBuilder.CreateIndex(
                name: "ux_logos_tenant",
                schema: "tenant",
                table: "logos",
                column: "tenant_id",
                unique: true,
                filter: "deleted_at IS NULL");
        }
    }
}
