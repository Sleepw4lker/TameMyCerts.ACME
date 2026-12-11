using Microsoft.Extensions.Options;

namespace TameMyCerts.Acme.Server.Composition;

/// <summary>Refuses at startup an interval the hosted service's timer cannot run.</summary>
public sealed class BackgroundCycleOptionsValidator : IValidateOptions<BackgroundCycleOptions>
{
    /// <summary>The shortest interval <see cref="PeriodicTimer"/> accepts: one millisecond.</summary>
    public static readonly TimeSpan MinimumInterval = TimeSpan.FromMilliseconds(1);

    /// <summary>The longest interval <see cref="PeriodicTimer"/> accepts: 2^32 - 2 milliseconds, a little under fifty days.</summary>
    public static readonly TimeSpan MaximumInterval = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

    /// <inheritdoc/>
    public ValidateOptionsResult Validate(string? name, BackgroundCycleOptions options)
    {
        if (options.Interval >= MinimumInterval && options.Interval <= MaximumInterval)
        {
            return ValidateOptionsResult.Success;
        }

        return ValidateOptionsResult.Fail(
            $"{BackgroundCycleOptions.SectionName}:{nameof(BackgroundCycleOptions.Interval)} ({options.Interval}) " +
            $"must be between {MinimumInterval} and {MaximumInterval}: how often the hosted service runs one cycle, " +
            "which is the longest and the shortest the timer behind it can wait.");
    }
}
