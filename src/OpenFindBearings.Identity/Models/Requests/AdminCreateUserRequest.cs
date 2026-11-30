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

        // 改动说明（2026-11-30）：邮箱与密码改为可选——Admin 后台建号表单不采集密码（用系统初始密码兜底），
        // 邮箱也常留空；原来的 [Required] 会让后台建号永远 400（Email/Password 校验失败）
        [EmailAddress(ErrorMessage = "邮箱格式不正确")]
        public string? Email { get; set; }

        public string? Password { get; set; }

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
