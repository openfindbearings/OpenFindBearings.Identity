namespace OpenFindBearings.Identity.Services.Interfaces
{
    /// <summary>
    /// 短信验证码服务接口 - 发送和验证短信验证码
    /// </summary>
    public interface ISmsCodeService
    {
        /// <summary>
        /// 发送验证码
        /// </summary>
        /// <param name="phoneNumber">手机号</param>
        /// <param name="type">类型（login, register, bind, reset_password）</param>
        /// <returns>是否发送成功</returns>
        Task<bool> SendAsync(string phoneNumber, string type, CancellationToken ct = default);

        /// <summary>
        /// 验证验证码
        /// </summary>
        /// <param name="phoneNumber">手机号</param>
        /// <param name="code">验证码</param>
        /// <param name="type">类型</param>
        /// <returns>是否有效</returns>
        Task<bool> ValidateAsync(string phoneNumber, string code, string type, CancellationToken ct = default);

        /// <summary>
        /// 校验验证码但不消费（2026-12-14 账号合并）。
        /// 绑定手机号时号码被占用、需客户端确认切号合并的场景下，
        /// 同一条验证码还要用于登录占用账号，故此处只校验不作废。
        /// </summary>
        /// <param name="phoneNumber">手机号（E.164）</param>
        /// <param name="code">验证码</param>
        /// <param name="type">类型</param>
        /// <returns>是否正确</returns>
        Task<bool> PeekValidateAsync(string phoneNumber, string code, string type, CancellationToken ct = default);

        /// <summary>
        /// 克隆验证码为另一类型（2026-12-14 账号合并）。
        /// 号码占用需切号合并时，同一串验证码既作绑定凭据也作登录凭据。
        /// </summary>
        Task<bool> CloneAsTypeAsync(string phoneNumber, string code, string fromType, string toType, CancellationToken ct = default);

        /// <summary>
        /// 检查发送频率限制
        /// </summary>
        Task<bool> CanSendAsync(string phoneNumber, string type, CancellationToken ct = default);
    }
}
