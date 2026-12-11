using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>
/// Refuses a list setting written as a plain string, which the configuration binder would otherwise
/// skip without a word, leaving the setting at its built-in default (ADR 0118).
/// </summary>
/// <remarks>
/// A list setting is every <c>string[]</c> property of <typeparamref name="TOptions"/>, so a list
/// added later is covered by being declared. The check reads the section rather than the bound
/// options, because once bound the string is gone. An empty string is accepted: the configuration
/// cannot tell it from an empty array.
/// </remarks>
/// <typeparam name="TOptions">The options type bound from the section.</typeparam>
/// <param name="section">The configuration section the options are bound from.</param>
public sealed class ListSettingFormValidator<TOptions>(IConfigurationSection section) : IValidateOptions<TOptions>
    where TOptions : class
{
    private static readonly string[] s_listSettings =
    [
        .. typeof(TOptions).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(property => property.PropertyType == typeof(string[]))
            .Select(property => property.Name),
    ];

    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, TOptions options)
    {
        string[] failures =
        [
            .. from setting in s_listSettings
               let value = section[setting]
               where !string.IsNullOrEmpty(value)
               select $"{section.Path}:{setting} is a plain string, '{value}'; write it as a JSON array, as in \"{setting}\": "
                   + $"{JsonSerializer.Serialize(value.Split(',', StringSplitOptions.TrimEntries))}.",
        ];

        return failures.Length is 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
