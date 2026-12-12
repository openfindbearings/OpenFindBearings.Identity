using System.Text.Json;
using Microsoft.Extensions.Options;
using OpenFindBearings.Identity.Configuration;
using OpenFindBearings.Identity.Models.Enums;

namespace OpenFindBearings.Identity.Services.ExternalAuth;

/// <summary>
/// 微信小程序身份提供者。
/// 用 wx.login 的 code 调 jscode2session 换 openid；该接口个人主体与未认证小程序同样可调用。
/// 手机号快速验证需企业主体且已完成微信认证，当前版本不实现，固定返回不支持。
/// </summary>
public class WeChatMiniProgramProvider : IExternalAuthProvider
{
    /// <summary>微信小程序 code 换取会话信息的接口地址</summary>
    private const string Code2SessionUrl = "https://api.weixin.qq.com/sns/jscode2session";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ExternalAuthOptions _options;
    private readonly ILogger<WeChatMiniProgramProvider> _logger;

    /// <summary>注入 HTTP 客户端工厂、外部登录配置与日志</summary>
    public WeChatMiniProgramProvider(
        IHttpClientFactory httpClientFactory,
        IOptions<ExternalAuthOptions> options,
        ILogger<WeChatMiniProgramProvider> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _logger = logger;
    }

    /// <summary>平台键</summary>
    public string Key => "wechat-mini";

    /// <summary>登录提供者枚举</summary>
    public LoginProviders ProviderType => LoginProviders.WeChatMiniProgram;

    /// <summary>凭证是否齐备</summary>
    public bool IsConfigured => _options.WeChat.IsConfigured;

    /// <summary>
    /// 用 code 换 openid 与 unionid。
    /// 微信返回体字段为 snake_case（openid/unionid/errcode/errmsg），用 JsonDocument 按原名读取。
    /// </summary>
    public async Task<ExternalIdentity> ExchangeCodeAsync(string code, CancellationToken cancellationToken)
    {
        var config = _options.WeChat;
        if (!config.IsConfigured)
            throw new ExternalAuthException(ExternalAuthError.NotConfigured, "微信小程序登录未配置");

        var url = $"{Code2SessionUrl}?appid={Uri.EscapeDataString(config.AppId)}" +
                  $"&secret={Uri.EscapeDataString(config.AppSecret)}" +
                  $"&js_code={Uri.EscapeDataString(code)}&grant_type=authorization_code";

        var client = _httpClientFactory.CreateClient(ExternalAuthDefaults.HttpClientName);
        using var response = await client.GetAsync(url, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("微信 jscode2session 请求失败: Status={Status}", (int)response.StatusCode);
            throw new ExternalAuthException(ExternalAuthError.UpstreamError, "微信登录服务暂时不可用");
        }

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var root = document.RootElement;
        var errorCode = root.TryGetProperty("errcode", out var ec) && ec.ValueKind == JsonValueKind.Number
            ? ec.GetInt32()
            : 0;
        var openId = root.TryGetProperty("openid", out var oi) ? oi.GetString() : null;

        if (errorCode != 0 || string.IsNullOrEmpty(openId))
        {
            var errorMessage = root.TryGetProperty("errmsg", out var em) ? em.GetString() : null;
            _logger.LogWarning("微信 jscode2session 返回错误: ErrCode={ErrCode}, ErrMsg={ErrMsg}", errorCode, errorMessage);
            throw new ExternalAuthException(ExternalAuthError.InvalidCode, "微信登录凭证无效或已过期");
        }

        var unionId = root.TryGetProperty("unionid", out var ui) ? ui.GetString() : null;
        return new ExternalIdentity(openId, unionId);
    }

    /// <summary>
    /// 手机号快速验证：仅企业主体且已微信认证的小程序可用，当前小程序为个人主体，不实现。
    /// 接入时需企业主体、后台开通该组件与预充值，并在此处调 wxa/business/getuserphonenumber。
    /// </summary>
    public Task<string?> ExchangePhoneCodeAsync(string phoneCode, CancellationToken cancellationToken)
    {
        throw new ExternalAuthException(ExternalAuthError.PhoneNotSupported, "当前小程序不支持手机号快速验证");
    }
}
