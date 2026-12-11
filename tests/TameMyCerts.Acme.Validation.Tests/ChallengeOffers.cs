namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>The deployment's Challenge Offer a Validation test runs under.</summary>
internal static class ChallengeOffers
{
    /// <summary>
    /// A deployment offering every one of the given types, under the shipped default: nothing
    /// configured. That is what a test about something other than the offer wants.
    /// </summary>
    internal static OfferedChallengeTypes Every(params string[] implemented) =>
        Of(new ValidationOptions(), implemented);

    /// <summary>A deployment implementing the given types, offering what the settings say, discarding what it logs.</summary>
    internal static OfferedChallengeTypes Of(ValidationOptions options, params string[] implemented) =>
        new(
            implemented.Select(type => new ImplementedChallengeType(type)),
            new StaticOptionsMonitor(options),
            new RecordingLogger<OfferedChallengeTypes>());
}
