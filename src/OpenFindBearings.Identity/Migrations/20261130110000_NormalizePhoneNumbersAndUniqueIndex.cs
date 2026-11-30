using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace OpenFindBearings.Identity.Migrations
{
    /// <summary>
    /// 手机号治理（2026-11-30）：把存量手机号归一为 E.164，并给 (PhoneNumber, TenantId) 加唯一索引。
    /// 只处理能确定归属的形态（大陆 11 位裸号补 +86、86 开头 13 位补 +），
    /// 其他国际号原样保留；存在同号重复时迁移会因建索引失败而中止，需先人工清理。
    /// </summary>
    [DbContext(typeof(Data.ApplicationDbContext))]
    [Migration("20261130110000_NormalizePhoneNumbersAndUniqueIndex")]
    public partial class NormalizePhoneNumbersAndUniqueIndex : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // 大陆裸号 13800138000 -> +8613800138000
            migrationBuilder.Sql("""
                UPDATE "Users"
                SET "PhoneNumber" = '+86' || "PhoneNumber"
                WHERE "PhoneNumber" ~ '^1[3-9][0-9]{9}$';
                """);

            // 86 开头 13 位 -> +86 开头
            migrationBuilder.Sql("""
                UPDATE "Users"
                SET "PhoneNumber" = '+' || "PhoneNumber"
                WHERE "PhoneNumber" ~ '^86[1-9][0-9]{9,10}$';
                """);

            migrationBuilder.CreateIndex(
                name: "IX_Users_PhoneNumber_TenantId",
                table: "Users",
                columns: new[] { "PhoneNumber", "TenantId" },
                unique: true,
                filter: "\"PhoneNumber\" IS NOT NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Users_PhoneNumber_TenantId",
                table: "Users");
        }
    }
}