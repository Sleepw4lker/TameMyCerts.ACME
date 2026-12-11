using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Server.Retention;

/// <summary>
/// Refuses a dormancy period short enough that a typo would delete Accounts that are in use:
/// a client that renews every sixty days must never be one. Also holds the chain cache lifetime
/// to the range it makes sense in.
/// </summary>
public sealed class RetentionOptionsValidator : IValidateOptions<RetentionOptions>
{
    /// <summary>The shortest dormancy period accepted: longer than any renewal interval a certificate lifetime gives rise to.</summary>
    public static readonly TimeSpan MinimumAccountDormancy = TimeSpan.FromDays(90);

    /// <summary>The shortest chain cache lifetime accepted: the Order's lifetime, so that a client cannot lose its certificate within it.</summary>
    public static readonly TimeSpan MinimumCertificateChainCache = Order.Lifetime;

    /// <summary>The longest chain cache lifetime accepted: beyond it the chains' share of the database grows toward its cap.</summary>
    public static readonly TimeSpan MaximumCertificateChainCache = TimeSpan.FromDays(30);

    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, RetentionOptions options)
    {
        List<string> failures = [];

        if (options.AccountDormancy < MinimumAccountDormancy)
        {
            failures.Add(
                $"{RetentionOptions.SectionName}:{nameof(RetentionOptions.AccountDormancy)} ({options.AccountDormancy}) must be at least " +
                $"{MinimumAccountDormancy} so that a typo cannot delete Accounts that are in use: how long an Account that holds " +
                "nothing may go without signing a request before it is deleted.");
        }

        if (options.CertificateChainCache < MinimumCertificateChainCache || options.CertificateChainCache > MaximumCertificateChainCache)
        {
            failures.Add(
                $"{RetentionOptions.SectionName}:{nameof(RetentionOptions.CertificateChainCache)} ({options.CertificateChainCache}) must be between " +
                $"{MinimumCertificateChainCache} and {MaximumCertificateChainCache}: below the lower bound a client could lose its certificate " +
                "within its own Order's lifetime, and above the upper bound the cached chains' share of the database grows toward its cap.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
