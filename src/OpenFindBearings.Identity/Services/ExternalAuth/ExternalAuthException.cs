namespace OpenFindBearings.Identity.Services.ExternalAuth;

/// <summary>
/// 外部登录失败原因分类，供授权控制器映射为 OAuth 错误描述。
/// </summary>
public enum ExternalAuthError
{
    /// <summary>该平台凭证未配置或开关关闭</summary>
    NotConfigured,

    /// <summary>请求的 provider 键没有对应实现</summary>
    UnsupportedProvider,

    /// <summary>code 无效或已过期</summary>
    InvalidCode,

    /// <summary>外部平台接口异常或网络失败</summary>
    UpstreamError,

    /// <summary>平台不支持手机号快速验证，或当前小程序主体不满足条件</summary>
    PhoneNotSupported
}

/// <summary>
/// 外部登录异常：携带可判别的失败原因，由调用方决定如何对外表述。
/// </summary>
public sealed class ExternalAuthException : Exception
{
    /// <summary>失败原因</summary>
    public ExternalAuthError Error { get; }

    /// <summary>构造异常并记录原因</summary>
    public ExternalAuthException(ExternalAuthError error, string message) : base(message)
    {
        Error = error;
    }
}
