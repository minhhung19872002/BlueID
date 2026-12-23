using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class GroupOrgUnits : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "org_unit_id",
                schema: "directory",
                table: "groups",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "ix_groups_org_unit_id",
                schema: "directory",
                table: "groups",
                column: "org_unit_id");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ix_groups_org_unit_id",
                schema: "directory",
                table: "groups");

            migrationBuilder.DropColumn(
                name: "org_unit_id",
                schema: "directory",
                table: "groups");
        }
    }
}
