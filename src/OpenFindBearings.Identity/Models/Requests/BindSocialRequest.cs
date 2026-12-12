using System.ComponentModel.DataAnnotations;

namespace OpenFindBearings.Identity.Models.Requests
{
    /// <summary>
    /// 绑定第三方账号请求：登录成功后用小程序 code 把平台身份绑定到当前账号。
    /// </summary>
    public class BindSocialRequest
    {
        /// <summary>平台键，如 wechat-mini、douyin-mini</summary>
        [Required(ErrorMessage = "请指定登录平台")]
        public string Provider { get; set; } = string.Empty;

        /// <summary>平台登录 code（wx.login / tt.login 返回）</summary>
        [Required(ErrorMessage = "缺少平台登录凭证")]
        public string Code { get; set; } = string.Empty;
    }
}
