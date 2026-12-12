namespace OpenFindBearings.Identity.Configuration;

/// <summary>
/// 第三方登录配置：按平台分组保存小程序凭证。
/// 对应 appsettings 的 ExternalAuth 节。AppSecret 属机密，生产环境应通过密钥管理注入，不入库。
/// </summary>
public class ExternalAuthOptions
{
    /// <summary>配置节名称</summary>
    public const string SectionName = "ExternalAuth";

    /// <summary>微信小程序配置</summary>
    public ExternalAuthPlatformOptions WeChat { get; set; } = new();

    /// <summary>抖音小程序配置</summary>
    public ExternalAuthPlatformOptions Douyin { get; set; } = new();
}

/// <summary>
/// 单个外部平台的凭证配置。
/// </summary>
public class ExternalAuthPlatformOptions
{
    /// <summary>平台分配的 AppId</summary>
    public string AppId { get; set; } = string.Empty;

    /// <summary>平台分配的 AppSecret（机密）</summary>
    public string AppSecret { get; set; } = string.Empty;

    /// <summary>是否启用；关闭时该平台的登录请求直接返回未开通，不发起外部请求</summary>
    public bool Enabled { get; set; }

    /// <summary>开关与凭证是否齐备，缺一即视为未配置</summary>
    public bool IsConfigured =>
        Enabled && !string.IsNullOrWhiteSpace(AppId) && !string.IsNullOrWhiteSpace(AppSecret);
}
