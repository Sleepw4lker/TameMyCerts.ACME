namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>The address policy a Validation test runs under, built from the ranges it cares about.</summary>
internal static class ValidationTargets
{
    /// <summary>
    /// A policy with the shipped defaults: no ranges configured, so only the fixed classes apply.
    /// That is what a test about something other than the address policy wants.
    /// </summary>
    internal static ValidationTargetPolicy Policy() => Policy(new ValidationOptions());

    /// <summary>A policy over the given settings, discarding what it logs, on a host with no addresses of note.</summary>
    internal static ValidationTargetPolicy Policy(ValidationOptions options) => Policy(options, ownAddresses: []);

    /// <summary>A policy on a host whose interfaces carry the given addresses.</summary>
    internal static ValidationTargetPolicy Policy(ValidationOptions options, params string[] ownAddresses) =>
        new(new StaticOptionsMonitor(options), new RecordingLogger<ValidationTargetPolicy>(), Host(ownAddresses));

    /// <summary>The host's own addresses, as a test states them.</summary>
    internal static OwnHostAddresses Host(params string[] ownAddresses) => new(new StubHostAddressSource(ownAddresses));
}
