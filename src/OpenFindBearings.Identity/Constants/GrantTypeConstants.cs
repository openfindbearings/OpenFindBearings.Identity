using static OpenIddict.Abstractions.OpenIddictConstants;

namespace OpenFindBearings.Identity.Constants
{
    public static class GrantTypeConstants
    {
        public const string Sms = "sms";

        /// <summary>
        /// 第三方登录统一 grant：外部平台只负责证明"这是谁"，本地账号与令牌仍由本服务签发。
        /// 具体平台通过请求参数 provider 区分（wechat-mini / douyin-mini），新增平台不再新增 grant。
        /// </summary>
        public const string Social = "social";

        public const string WeChat = "wechat";
        public const string QQ = "qq";
        public const string Biometric = "biometric";

        public const string AuthorizationCode = GrantTypes.AuthorizationCode;
        public const string ClientCredentials = GrantTypes.ClientCredentials;
        public const string Password = GrantTypes.Password;
        public const string RefreshToken = GrantTypes.RefreshToken;
    }
}
