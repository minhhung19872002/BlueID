using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class GroupRestore : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "restore_until",
                schema: "directory",
                table: "groups",
                type: "timestamp with time zone",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "restore_until",
                schema: "directory",
                table: "groups");
        }
    }
}
