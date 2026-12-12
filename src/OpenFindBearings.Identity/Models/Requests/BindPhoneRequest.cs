using System.ComponentModel.DataAnnotations;

namespace OpenFindBearings.Identity.Models.Requests
{
    /// <summary>
    /// 绑定或更换手机号请求。
    /// mode=bind：当前账号无手机号，验证新号即可绑定；
    /// mode=change：当前账号已有手机号，需旧号 + 新号双验证；
    /// 旧号丢失时用 VerifyProvider + VerifyCode 以已绑定第三方身份替代旧号验证。
    /// </summary>
    public class BindPhoneRequest
    {
        /// <summary>操作模式：bind（绑定）/ change（更换）</summary>
        [Required(ErrorMessage = "请指定操作模式")]
        public string Mode { get; set; } = "bind";

        /// <summary>bind 模式下的手机号</summary>
        public string? Phone { get; set; }

        /// <summary>bind 模式下的新号验证码</summary>
        public string? Code { get; set; }

        /// <summary>change 模式下的旧手机号</summary>
        public string? OldPhone { get; set; }

        /// <summary>change 模式下旧手机号的验证码</summary>
        public string? OldCode { get; set; }

        /// <summary>change 模式下的新手机号</summary>
        public string? NewPhone { get; set; }

        /// <summary>change 模式下新手机号的验证码</summary>
        public string? NewCode { get; set; }

        /// <summary>旧号丢失时用于替代验证的平台键，如 wechat-mini</summary>
        public string? VerifyProvider { get; set; }

        /// <summary>旧号丢失时用于替代验证的平台登录 code</summary>
        public string? VerifyCode { get; set; }
    }
}