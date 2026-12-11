using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Which addresses the ACME Server will reach out to in order to perform a Challenge, and which it
/// refuses before a packet is sent.
/// </summary>
/// <remarks>
/// <para>
/// Two tiers. Addresses that cannot be a server owner's host at all — loopback, unspecified,
/// link-local, multicast, the broadcast address, and the IPv6 forms that stand in for an IPv4
/// address — are refused always, and no setting re-admits them (ADR 0044). Underneath them sit a
/// deployment's own CIDR ranges, one deny list and one allow list per
/// <see cref="ValidationTargetKind"/>, neither set by default (ADR 0045). In particular
/// <strong>private addresses are permitted</strong> until a deployment says otherwise: certifying
/// hosts on a private corporate network is what this ACME Server is for.
/// </para>
/// <para>
/// A deny list beats an allow list flatly, however specific the allow entry: a deployment that
/// wants only part of a range writes that part as the allow list and leaves the deny list empty.
/// An allow list, once set, refuses every address it does not cover, including every
/// address of a family it does not name, which is why a dual-stack network has to list both.
/// </para>
/// <para>
/// A policy rather than a static class like <see cref="OutboundHttpPolicy"/>, because one tier is
/// configured. The decision lives above the adapter layer, where it is tested: the addresses an
/// adapter dials have already passed through here.
/// </para>
/// </remarks>
public sealed partial class ValidationTargetPolicy
{
    /// <summary>
    /// What an address refused by a deployment's own ranges is called in a problem detail. One
    /// phrase for both lists and both kinds: which list matched is the deployment's configuration,
    /// which the Account has no use for and the Diagnostic Log states exactly.
    /// </summary>
    private const string Excluded = "an excluded address";

    /// <summary>What an address of the ACME Server's own host is called in a problem detail.</summary>
    private const string OwnHost = "an address of the ACME Server's own host";

    /// <summary>RFC 6052 §2.1: the prefix a NAT64 translator puts an IPv4 address behind.</summary>
    private static readonly byte[] s_nat64Prefix = [0x00, 0x64, 0xFF, 0x9B];

    private static readonly string s_deniedConnectionSetting =
        $"{ValidationOptions.SectionName}:{nameof(ValidationOptions.DeniedConnectionTargets)}";

    private static readonly string s_permittedConnectionSetting =
        $"{ValidationOptions.SectionName}:{nameof(ValidationOptions.PermittedConnectionTargets)}";

    private static readonly string s_deniedQuerySetting =
        $"{ValidationOptions.SectionName}:{nameof(ValidationOptions.DeniedQueryTargets)}";

    private static readonly string s_permittedQuerySetting =
        $"{ValidationOptions.SectionName}:{nameof(ValidationOptions.PermittedQueryTargets)}";

    private readonly IOptionsMonitor<ValidationOptions> _options;
    private readonly ILogger<ValidationTargetPolicy> _logger;
    private readonly OwnHostAddresses _ownHost;
    private readonly Lock _gate = new();

    private EffectiveRanges _ranges;

    /// <summary>Reads the configured ranges, and states them in the Diagnostic Log as it does.</summary>
    /// <param name="options">The Validation settings, re-read when they change.</param>
    /// <param name="logger">Where the ranges in effect, and every address they exclude, are stated.</param>
    /// <param name="ownHost">The addresses of the ACME Server's own host, which are never a Connection Target.</param>
    public ValidationTargetPolicy(
        IOptionsMonitor<ValidationOptions> options,
        ILogger<ValidationTargetPolicy> logger,
        OwnHostAddresses ownHost)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(ownHost);

        _options = options;
        _logger = logger;
        _ownHost = ownHost;
        _ranges = Parse(options.CurrentValue, logger);
    }

    /// <summary>
    /// Why this address is not one Validation will reach out to, as a noun phrase for a problem
    /// detail ("a loopback address"), or <see langword="null"/> when it may be.
    /// </summary>
    /// <param name="address">The address a Challenge attempt would reach out to.</param>
    /// <param name="kind">What the attempt would do to it.</param>
    public string? Refuses(IPAddress address, ValidationTargetKind kind)
    {
        ArgumentNullException.ThrowIfNull(address);

        // An IPv4 address written as an IPv6 one is the same host, so it is judged as what it is —
        // against the fixed classes and against a deployment's IPv4 ranges alike.
        IPAddress candidate = ClientAddress.Canonical(address);

        string? fixedClass = candidate.AddressFamily is AddressFamily.InterNetworkV6
            ? RefusesSix(candidate)
            : RefusesFour(candidate);

        // Every address of the ACME Server's own host leads back to the server's own services. Only
        // a connection is refused: a name server is asked one DNS question on port 53, and a zone
        // served from the same machine is a legitimate deployment.
        if (fixedClass is null && kind is ValidationTargetKind.Connection && _ownHost.Includes(candidate))
        {
            return OwnHost;
        }

        return fixedClass ?? ConfiguredRefusal(candidate, kind);
    }

    /// <summary>
    /// Why Validation will not reach out to this address of an Identifier, worded as a problem
    /// detail, or <see langword="null"/> when it will. An Identifier that names an address says so
    /// of itself; a name says what it resolved to, which is the Account's own DNS record and so
    /// tells it nothing it did not publish.
    /// </summary>
    /// <param name="identifier">The Identifier being validated.</param>
    /// <param name="address">One of the addresses the attempt would reach out to.</param>
    /// <param name="kind">What the attempt would do to it.</param>
    public string? RefusalFor(Identifier identifier, IPAddress address, ValidationTargetKind kind)
    {
        ArgumentNullException.ThrowIfNull(identifier);

        if (Refuses(address, kind) is not string reason)
        {
            return null;
        }

        return identifier.Type is IdentifierType.Ip
            ? $"'{identifier.Value}' is {reason}, which this ACME Server does not validate against."
            : $"{identifier.Value} resolves to {address}, which is {reason}; this ACME Server does "
                + "not validate against it.";
    }

    /// <summary>
    /// Why Validation will not reach out to this Identifier, as far as the Identifier alone says,
    /// or <see langword="null"/> when nothing rules it out yet. Only an Identifier that names an
    /// address can be judged this way: what a DNS name resolves to is known when the Challenge is
    /// attempted and not before, so a name is always <see langword="null"/> here.
    /// </summary>
    /// <param name="identifier">The Identifier an Order asks for.</param>
    /// <remarks>
    /// Judged as a Connection Target, because that is the only thing an address can be: no
    /// Challenge type that queries a name server proves control of an <c>ip</c> Identifier.
    /// </remarks>
    public string? RefusalFor(Identifier identifier)
    {
        ArgumentNullException.ThrowIfNull(identifier);

        return identifier.Type is IdentifierType.Ip
            ? RefusalFor(identifier, IPAddress.Parse(identifier.Value), ValidationTargetKind.Connection)
            : null;
    }

    /// <summary>
    /// Those of <paramref name="addresses"/> that may be reached out to, in the order given, so
    /// that a multi-homed host is still tried address by address.
    /// </summary>
    /// <param name="addresses">The addresses a name resolved to, or the one an Identifier named.</param>
    /// <param name="kind">What the attempt would do to them.</param>
    public IReadOnlyList<IPAddress> Permitted(IEnumerable<IPAddress> addresses, ValidationTargetKind kind)
    {
        ArgumentNullException.ThrowIfNull(addresses);

        return [.. addresses.Where(address => Refuses(address, kind) is null)];
    }

    private static string? RefusesFour(IPAddress address)
    {
        byte[] octets = address.GetAddressBytes();

        if (address.Equals(IPAddress.Any))
        {
            return "an unspecified address";
        }

        if (IPAddress.IsLoopback(address))
        {
            return "a loopback address";
        }

        if (address.Equals(IPAddress.Broadcast))
        {
            return "the broadcast address";
        }

        if (octets[0] is 169 && octets[1] is 254)
        {
            return "a link-local address";
        }

        if (octets[0] is >= 224 and <= 239)
        {
            return "a multicast address";
        }

        return null;
    }

    private static string? RefusesSix(IPAddress address)
    {
        if (address.Equals(IPAddress.IPv6Any))
        {
            return "an unspecified address";
        }

        if (IPAddress.IsLoopback(address))
        {
            return "a loopback address";
        }

        if (address.IsIPv6LinkLocal)
        {
            return "a link-local address";
        }

        if (address.IsIPv6Multicast)
        {
            return "a multicast address";
        }

        ReadOnlySpan<byte> octets = address.GetAddressBytes();

        // 64:ff9b::/32 carries an IPv4 address across a NAT64 translator (RFC 6052, and RFC 8215
        // for the local-use part of it), and ::/96 is the deprecated IPv4-compatible form. Either
        // reaches an IPv4 host that this policy would have been asked about in its own right.
        if (octets[..4].SequenceEqual(s_nat64Prefix) || octets[..12].IndexOfAnyExcept((byte)0) < 0)
        {
            return "an address that stands in for an IPv4 one";
        }

        return null;
    }

    /// <summary>
    /// Reads the four lists and states them, so that the ranges the ACME Server believes it is
    /// bound by are in the Diagnostic Log rather than inferred from behaviour — including the ones
    /// normalized away from what was typed.
    /// </summary>
    private static EffectiveRanges Parse(ValidationOptions options, ILogger logger) =>
        new(
            options,
            Parse(options.DeniedConnectionTargets, s_deniedConnectionSetting, logger),
            Parse(options.PermittedConnectionTargets, s_permittedConnectionSetting, logger),
            Parse(options.DeniedQueryTargets, s_deniedQuerySetting, logger),
            Parse(options.PermittedQueryTargets, s_permittedQuerySetting, logger));

    /// <summary>
    /// One list, stated in the Diagnostic Log as it is read. A value that cannot be read never
    /// arrives here: <see cref="ValidationOptionsValidator"/> refuses to start on one, and a reload
    /// that fails it keeps the previous ranges in force (ADR 0059).
    /// </summary>
    private static IReadOnlyList<IPNetwork> Parse(string[]? ranges, string setting, ILogger logger)
    {
        IReadOnlyList<IPNetwork> networks = NetworkRangeList.Parse(ranges ?? [], setting);

        if (logger.IsEnabled(LogLevel.Information))
        {
            LogRangesInEffect(logger, setting, networks.Count is 0 ? "(none)" : string.Join(", ", networks));
        }

        return networks;
    }

    [LoggerMessage(EventId = 1, Level = LogLevel.Information, Message = "{Setting} is in effect: {Ranges}.")]
    private static partial void LogRangesInEffect(ILogger logger, string setting, string ranges);

    [LoggerMessage(EventId = 3, Level = LogLevel.Debug, Message = "{Address} is excluded by {Setting}, which covers {Range}.")]
    private static partial void LogDenied(ILogger logger, IPAddress address, string setting, IPNetwork range);

    [LoggerMessage(EventId = 4, Level = LogLevel.Debug, Message = "{Address} is excluded because {Setting} does not cover it.")]
    private static partial void LogNotPermitted(ILogger logger, IPAddress address, string setting);

    private string? ConfiguredRefusal(IPAddress candidate, ValidationTargetKind kind)
    {
        (IReadOnlyList<IPNetwork> denied, IReadOnlyList<IPNetwork> permitted, string deniedSetting, string permittedSetting) =
            Current().For(kind);

        foreach (IPNetwork network in denied)
        {
            if (network.Contains(candidate))
            {
                LogDenied(_logger, candidate, deniedSetting, network);

                return Excluded;
            }
        }

        // A missing permit list is no rule of the deployment's own (an empty one is refused); a list must cover the address.
        if (permitted.Count is 0 || permitted.Any(network => network.Contains(candidate)))
        {
            return null;
        }

        LogNotPermitted(_logger, candidate, permittedSetting);

        return Excluded;
    }

    /// <summary>The ranges for the settings as they stand, re-read only when they have changed.</summary>
    private EffectiveRanges Current()
    {
        ValidationOptions options = _options.CurrentValue;

        lock (_gate)
        {
            if (!_ranges.WasReadFrom(options))
            {
                _ranges = Parse(options, _logger);
            }

            return _ranges;
        }
    }

    /// <summary>
    /// The four lists as they were last read, with copies of the configured lists they were read
    /// from. Copies rather than the <see cref="ValidationOptions"/> they came from, because that
    /// object is the one the binder reuses: a snapshot of a mutable thing is no snapshot. A missing
    /// list reads as an empty one, as it does for the policy.
    /// </summary>
    private sealed class EffectiveRanges(
        ValidationOptions source,
        IReadOnlyList<IPNetwork> deniedConnection,
        IReadOnlyList<IPNetwork> permittedConnection,
        IReadOnlyList<IPNetwork> deniedQuery,
        IReadOnlyList<IPNetwork> permittedQuery)
    {
        private readonly string[][] _source = ListsOf(source);

        public bool WasReadFrom(ValidationOptions options) =>
            ListsOf(options).Zip(_source).All(lists => lists.First.SequenceEqual(lists.Second, StringComparer.Ordinal));

        public (IReadOnlyList<IPNetwork> Denied, IReadOnlyList<IPNetwork> Permitted, string DeniedSetting, string PermittedSetting) For(
            ValidationTargetKind kind) =>
            kind is ValidationTargetKind.Query
                ? (deniedQuery, permittedQuery, s_deniedQuerySetting, s_permittedQuerySetting)
                : (deniedConnection, permittedConnection, s_deniedConnectionSetting, s_permittedConnectionSetting);

        /// <summary>The four lists, copied out of <paramref name="options"/>.</summary>
        private static string[][] ListsOf(ValidationOptions options) =>
        [
            [.. options.DeniedConnectionTargets ?? []],
            [.. options.PermittedConnectionTargets ?? []],
            [.. options.DeniedQueryTargets ?? []],
            [.. options.PermittedQueryTargets ?? []],
        ];
    }
}
