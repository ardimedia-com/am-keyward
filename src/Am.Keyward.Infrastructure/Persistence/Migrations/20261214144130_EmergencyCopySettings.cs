using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Am.Keyward.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class EmergencyCopySettings : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "EmergencyCopySettings",
                schema: "amkeyward",
                columns: table => new
                {
                    TenantId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Passphrase = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    UpdatedBy = table.Column<Guid>(type: "uniqueidentifier", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_EmergencyCopySettings", x => x.TenantId);
                });

            // Row-level security: tenant content. Reads use the same predicate as SecretVersions (tenant, or the
            // trusted system read bypass of the KEK re-wrap / integrity sweep and the nightly job's discovery);
            // writes only within the tenant.
            migrationBuilder.Sql(@"
                ALTER SECURITY POLICY amkeyward.TenantIsolationPolicy
                    ADD FILTER PREDICATE amkeyward.fn_SecretVersionReadFilter(TenantId) ON amkeyward.EmergencyCopySettings,
                    ADD BLOCK PREDICATE amkeyward.fn_TenantAccessPredicate(TenantId) ON amkeyward.EmergencyCopySettings AFTER INSERT,
                    ADD BLOCK PREDICATE amkeyward.fn_TenantAccessPredicate(TenantId) ON amkeyward.EmergencyCopySettings AFTER UPDATE;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(@"
                ALTER SECURITY POLICY amkeyward.TenantIsolationPolicy
                    DROP FILTER PREDICATE ON amkeyward.EmergencyCopySettings,
                    DROP BLOCK PREDICATE ON amkeyward.EmergencyCopySettings AFTER INSERT,
                    DROP BLOCK PREDICATE ON amkeyward.EmergencyCopySettings AFTER UPDATE;");

            migrationBuilder.DropTable(
                name: "EmergencyCopySettings",
                schema: "amkeyward");
        }
    }
}
