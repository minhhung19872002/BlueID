using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class SessionPersistence : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "persistent",
                schema: "auth",
                table: "sessions",
                type: "boolean",
                nullable: false,
                defaultValue: true); // every session that exists today was kept by the browser (docs/00 D84)
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "persistent",
                schema: "auth",
                table: "sessions");
        }
    }
}
