using System.ComponentModel.DataAnnotations;

namespace OpenFindBearings.Identity.Models.Requests
{
    /// <summary>
    /// 管理员创建用户请求
    /// </summary>
    public class AdminCreateUserRequest
    {
        [Required(ErrorMessage = "用户名不能为空")]
        public string UserName { get; set; } = string.Empty;

        // 改动说明（2026-11-30）：邮箱与密码改为可选——Admin 后台建号表单不采集密码，
        // 由 Admin 服务端按运营配置生成后传入；邮箱也常留空。
        [EmailAddress(ErrorMessage = "邮箱格式不正确")]
        public string? Email { get; set; }

        /// <summary>
        /// 初始密码（由业务侧生成后传入，Identity 不内置生成规则）
        /// </summary>
        public string? Password { get; set; }

        /// <summary>
        /// 是否要求首次登录必须改密（业务侧为管理员代设密码时传 true）
        /// </summary>
        public bool MustChangePassword { get; set; } = true;

        [Required(ErrorMessage = "请选择租户")]
        public Guid TenantId { get; set; }

        public string? PhoneNumber { get; set; }
        public string? Name { get; set; }
        public string? GivenName { get; set; }
        public string? FamilyName { get; set; }
        public string? Nickname { get; set; }
        public List<string>? Roles { get; set; }
    }
}
