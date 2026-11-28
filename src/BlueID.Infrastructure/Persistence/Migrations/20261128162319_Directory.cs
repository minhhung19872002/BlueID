using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class Directory : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_domains_domain",
                schema: "tenant",
                table: "domains");

            migrationBuilder.AlterColumn<string>(
                name: "usage_location",
                schema: "directory",
                table: "users",
                type: "character varying(2)",
                maxLength: 2,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "text",
                oldNullable: true);

            migrationBuilder.AlterColumn<string>(
                name: "employee_id",
                schema: "directory",
                table: "users",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "text",
                oldNullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "org_unit_id",
                schema: "directory",
                table: "users",
                type: "uuid",
                nullable: true);

            migrationBuilder.AlterColumn<Guid>(
                name: "user_id",
                schema: "directory",
                table: "user_addresses",
                type: "uuid",
                nullable: true,
                oldClrType: typeof(Guid),
                oldType: "uuid");

            migrationBuilder.AddColumn<Guid>(
                name: "group_id",
                schema: "directory",
                table: "user_addresses",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "payload",
                schema: "directory",
                table: "change_log",
                type: "jsonb",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "app_role_assignments",
                schema: "apps",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    resource_id = table.Column<Guid>(type: "uuid", nullable: false),
                    role = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: true),
                    group_id = table.Column<Guid>(type: "uuid", nullable: true),
                    application_id = table.Column<Guid>(type: "uuid", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_app_role_assignments", x => x.id);
                    table.CheckConstraint("ck_app_role_assignments_one", "(CASE WHEN user_id IS NULL THEN 0 ELSE 1 END + CASE WHEN group_id IS NULL THEN 0 ELSE 1 END + CASE WHEN application_id IS NULL THEN 0 ELSE 1 END) = 1");
                });

            migrationBuilder.CreateTable(
                name: "group_members",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    group_id = table.Column<Guid>(type: "uuid", nullable: false),
                    member_user_id = table.Column<Guid>(type: "uuid", nullable: true),
                    member_group_id = table.Column<Guid>(type: "uuid", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_group_members", x => x.id);
                    table.CheckConstraint("ck_group_members_one", "(member_user_id IS NULL) <> (member_group_id IS NULL)");
                });

            migrationBuilder.CreateTable(
                name: "group_owners",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    group_id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_group_owners", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "groups",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    display_name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    description = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    mail = table.Column<string>(type: "citext", maxLength: 320, nullable: true),
                    type = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    membership = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    dynamic_rule = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    visibility = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    source = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    external_id = table.Column<string>(type: "text", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_groups", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "license_assignments",
                schema: "tenant",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: true),
                    group_id = table.Column<Guid>(type: "uuid", nullable: true),
                    product_sku = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_license_assignments", x => x.id);
                    table.CheckConstraint("ck_license_assignments_one", "(user_id IS NULL) <> (group_id IS NULL)");
                });

            migrationBuilder.CreateTable(
                name: "org_units",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    parent_id = table.Column<Guid>(type: "uuid", nullable: true),
                    name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_org_units", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "subscriptions",
                schema: "tenant",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    product_sku = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    seats = table.Column<int>(type: "integer", nullable: false),
                    valid_from = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    valid_to = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_subscriptions", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "user_photos",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    size = table.Column<int>(type: "integer", nullable: false),
                    content_type = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    content = table.Column<byte[]>(type: "bytea", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_user_photos", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_users_manager_id",
                schema: "directory",
                table: "users",
                column: "manager_id");

            migrationBuilder.CreateIndex(
                name: "ix_users_org_unit_id",
                schema: "directory",
                table: "users",
                column: "org_unit_id");

            migrationBuilder.CreateIndex(
                name: "ix_user_addresses_group_id",
                schema: "directory",
                table: "user_addresses",
                column: "group_id");

            migrationBuilder.AddCheckConstraint(
                name: "ck_user_addresses_owner",
                schema: "directory",
                table: "user_addresses",
                sql: "(user_id IS NULL) <> (group_id IS NULL)");

            migrationBuilder.CreateIndex(
                name: "ux_domains_domain",
                schema: "tenant",
                table: "domains",
                column: "domain",
                unique: true,
                filter: "verified_at IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ux_domains_tenant_domain",
                schema: "tenant",
                table: "domains",
                columns: new[] { "tenant_id", "domain" },
                unique: true,
                filter: "deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_change_log_tenant_id_object_type_change_seq",
                schema: "directory",
                table: "change_log",
                columns: new[] { "tenant_id", "object_type", "change_seq" });

            migrationBuilder.CreateIndex(
                name: "ix_app_role_assignments_group_id",
                schema: "apps",
                table: "app_role_assignments",
                column: "group_id");

            migrationBuilder.CreateIndex(
                name: "ix_app_role_assignments_tenant_id",
                schema: "apps",
                table: "app_role_assignments",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_app_role_assignments_user_id",
                schema: "apps",
                table: "app_role_assignments",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ux_app_role_assignments",
                schema: "apps",
                table: "app_role_assignments",
                columns: new[] { "resource_id", "role", "user_id", "group_id", "application_id" },
                unique: true,
                filter: "deleted_at IS NULL")
                .Annotation("Npgsql:NullsDistinct", false);

            migrationBuilder.CreateIndex(
                name: "ix_group_members_member_group_id",
                schema: "directory",
                table: "group_members",
                column: "member_group_id");

            migrationBuilder.CreateIndex(
                name: "ix_group_members_member_user_id",
                schema: "directory",
                table: "group_members",
                column: "member_user_id");

            migrationBuilder.CreateIndex(
                name: "ix_group_members_tenant_id",
                schema: "directory",
                table: "group_members",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_group_members_group",
                schema: "directory",
                table: "group_members",
                columns: new[] { "group_id", "member_group_id" },
                unique: true,
                filter: "member_group_id IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ux_group_members_user",
                schema: "directory",
                table: "group_members",
                columns: new[] { "group_id", "member_user_id" },
                unique: true,
                filter: "member_user_id IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_group_owners_tenant_id",
                schema: "directory",
                table: "group_owners",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_group_owners",
                schema: "directory",
                table: "group_owners",
                columns: new[] { "group_id", "user_id" },
                unique: true,
                filter: "deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_groups_tenant_id",
                schema: "directory",
                table: "groups",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_groups_tenant_id_display_name_id",
                schema: "directory",
                table: "groups",
                columns: new[] { "tenant_id", "display_name", "id" });

            migrationBuilder.CreateIndex(
                name: "ux_groups_external_id",
                schema: "directory",
                table: "groups",
                columns: new[] { "tenant_id", "external_id" },
                unique: true,
                filter: "external_id IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_license_assignments_tenant_id",
                schema: "tenant",
                table: "license_assignments",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_license_assignments_tenant_id_product_sku",
                schema: "tenant",
                table: "license_assignments",
                columns: new[] { "tenant_id", "product_sku" });

            migrationBuilder.CreateIndex(
                name: "ux_license_assignments_group",
                schema: "tenant",
                table: "license_assignments",
                columns: new[] { "group_id", "product_sku" },
                unique: true,
                filter: "group_id IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ux_license_assignments_user",
                schema: "tenant",
                table: "license_assignments",
                columns: new[] { "user_id", "product_sku" },
                unique: true,
                filter: "user_id IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ix_org_units_tenant_id",
                schema: "directory",
                table: "org_units",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_org_units_name",
                schema: "directory",
                table: "org_units",
                columns: new[] { "tenant_id", "parent_id", "name" },
                unique: true,
                filter: "deleted_at IS NULL")
                .Annotation("Npgsql:NullsDistinct", false);

            migrationBuilder.CreateIndex(
                name: "ix_subscriptions_tenant_id",
                schema: "tenant",
                table: "subscriptions",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_subscriptions_tenant_id_product_sku",
                schema: "tenant",
                table: "subscriptions",
                columns: new[] { "tenant_id", "product_sku" });

            migrationBuilder.CreateIndex(
                name: "ix_user_photos_tenant_id",
                schema: "directory",
                table: "user_photos",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_user_photos_size",
                schema: "directory",
                table: "user_photos",
                columns: new[] { "user_id", "size" },
                unique: true,
                filter: "deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "app_role_assignments",
                schema: "apps");

            migrationBuilder.DropTable(
                name: "group_members",
                schema: "directory");

            migrationBuilder.DropTable(
                name: "group_owners",
                schema: "directory");

            migrationBuilder.DropTable(
                name: "groups",
                schema: "directory");

            migrationBuilder.DropTable(
                name: "license_assignments",
                schema: "tenant");

            migrationBuilder.DropTable(
                name: "org_units",
                schema: "directory");

            migrationBuilder.DropTable(
                name: "subscriptions",
                schema: "tenant");

            migrationBuilder.DropTable(
                name: "user_photos",
                schema: "directory");

            migrationBuilder.DropIndex(
                name: "ix_users_manager_id",
                schema: "directory",
                table: "users");

            migrationBuilder.DropIndex(
                name: "ix_users_org_unit_id",
                schema: "directory",
                table: "users");

            migrationBuilder.DropIndex(
                name: "ix_user_addresses_group_id",
                schema: "directory",
                table: "user_addresses");

            migrationBuilder.DropCheckConstraint(
                name: "ck_user_addresses_owner",
                schema: "directory",
                table: "user_addresses");

            migrationBuilder.DropIndex(
                name: "ux_domains_domain",
                schema: "tenant",
                table: "domains");

            migrationBuilder.DropIndex(
                name: "ux_domains_tenant_domain",
                schema: "tenant",
                table: "domains");

            migrationBuilder.DropIndex(
                name: "ix_change_log_tenant_id_object_type_change_seq",
                schema: "directory",
                table: "change_log");

            migrationBuilder.DropColumn(
                name: "org_unit_id",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "group_id",
                schema: "directory",
                table: "user_addresses");

            migrationBuilder.DropColumn(
                name: "payload",
                schema: "directory",
                table: "change_log");

            migrationBuilder.AlterColumn<string>(
                name: "usage_location",
                schema: "directory",
                table: "users",
                type: "text",
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(2)",
                oldMaxLength: 2,
                oldNullable: true);

            migrationBuilder.AlterColumn<string>(
                name: "employee_id",
                schema: "directory",
                table: "users",
                type: "text",
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(64)",
                oldMaxLength: 64,
                oldNullable: true);

            migrationBuilder.AlterColumn<Guid>(
                name: "user_id",
                schema: "directory",
                table: "user_addresses",
                type: "uuid",
                nullable: false,
                defaultValue: new Guid("00000000-0000-0000-0000-000000000000"),
                oldClrType: typeof(Guid),
                oldType: "uuid",
                oldNullable: true);

            migrationBuilder.CreateIndex(
                name: "ux_domains_domain",
                schema: "tenant",
                table: "domains",
                column: "domain",
                unique: true,
                filter: "deleted_at IS NULL");
        }
    }
}
