using OpenFindBearings.Identity.Models.Enums;

namespace OpenFindBearings.Identity.Services.ExternalAuth;

/// <summary>
/// 外部身份提供者接口：把各平台小程序的登录 code 换成 openid。
/// 新增平台（抖音、支付宝等）只需实现本接口并在依赖注入中登记，不改授权控制器。
/// </summary>
public interface IExternalAuthProvider
{
    /// <summary>请求参数中的平台键，如 wechat-mini、douyin-mini</summary>
    string Key { get; }

    /// <summary>对应的登录提供者枚举，用于写入 UserLogins 的 LoginProvider 字段</summary>
    LoginProviders ProviderType { get; }

    /// <summary>凭证是否已配置；未配置时授权控制器直接拒绝，不发起外部请求</summary>
    bool IsConfigured { get; }

    /// <summary>用小程序登录 code 换取外部身份（openid 与可选 unionid）</summary>
    Task<ExternalIdentity> ExchangeCodeAsync(string code, CancellationToken cancellationToken);

    /// <summary>
    /// 用手机号授权 code 换取手机号。
    /// 微信该能力仅企业主体且已认证的小程序可用，未开通时抛出 PhoneNotSupported。
    /// </summary>
    Task<string?> ExchangePhoneCodeAsync(string phoneCode, CancellationToken cancellationToken);
}

/// <summary>
/// 外部平台返回的身份标识。
/// </summary>
/// <param name="OpenId">平台内应用唯一标识，绑定到本地账号的主键</param>
/// <param name="UnionId">同主体多应用间的统一标识，可能为空</param>
public sealed record ExternalIdentity(string OpenId, string? UnionId);

/// <summary>
/// 外部登录共用常量。
/// </summary>
public static class ExternalAuthDefaults
{
    /// <summary>调用外部平台接口的 HTTP 客户端名称</summary>
    public const string HttpClientName = "external-auth";

    /// <summary>unionid 绑定时在 openid 登录提供者键后追加的后缀</summary>
    public const string UnionIdSuffix = "-union";
}
