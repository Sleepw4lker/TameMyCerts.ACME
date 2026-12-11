using System.Globalization;
using Authorization = TameMyCerts.Acme.Domain.Orders.Authorization;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// How the Validation engine retries and paces itself, and which addresses it may reach.
/// </summary>
/// <remarks>
/// Every list here is a JSON array that is <see langword="null"/> until a deployment writes it, and
/// the built-in default is applied by the code that reads it: the configuration binder appends a
/// configured array to one a property starts with, so a default held here would be extended rather
/// than replaced (ADR 0118). A plain string at one of these keys is refused before it gets here.
/// </remarks>
public sealed class ValidationOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:Validation";

    /// <summary>
    /// The delays a missing <see cref="RetryDelays"/> stands for: attempts at 0, 5 and 20 seconds
    /// (RFC 8555 section 8.2, ADR 0038). Two retries ride out a transient failure, reach another
    /// address of an http-01 host or another set of a zone's name servers, and leave room for one
    /// attempt that runs into its timeout, while the last still falls within the shortest wait of the
    /// tested clients, so that every client sees the server's final answer.
    /// </summary>
    public static IReadOnlyList<string> DefaultRetryDelays { get; } = ["00:00:05", "00:00:15"];

    /// <summary>
    /// The delays between successive attempts, as <c>hh:mm:ss</c>: <see cref="DefaultRetryDelays"/>
    /// when missing, no retries when empty. None may be longer than
    /// <see cref="Authorization.PendingLifetime"/>.
    /// </summary>
    public string[]? RetryDelays { get; set; }

    /// <summary>
    /// How many attempts run at once: the size of the Validation engine's pool of workers, and so
    /// also how many Validation Targets can be probed at the same moment. Ten by default, so that a
    /// Validation Target that does not answer holds up its own Challenge and one worker, not the
    /// others; 1 attempts the Challenges one after another.
    /// </summary>
    public int MaximumConcurrentAttempts { get; set; } = 10;

    /// <summary>
    /// How many of those attempts one Account may hold at once. Two by default, so that an Account
    /// whose Validation Targets do not answer cannot take every worker, and a Challenge of another
    /// Account finds one free within one attempt's transport deadline; 1 attempts each Account's
    /// Challenges one after another.
    /// </summary>
    public int MaximumConcurrentAttemptsPerAccount { get; set; } = 2;

    /// <summary>
    /// The longest <c>Retry-After</c> a Challenge being retried, or its Authorization, tells a
    /// client to wait. Ten minutes by default, because acme.sh treats anything longer as a refusal
    /// and stops; a client told to look again before the next attempt only sees processing again.
    /// </summary>
    public TimeSpan MaximumRetryAfter { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// CIDR ranges a Connection Target's address must not be in. Missing or empty, there is no
    /// such range: the fixed classes are the only rule until a deployment writes one.
    /// </summary>
    public string[]? DeniedConnectionTargets { get; set; }

    /// <summary>
    /// CIDR ranges a Connection Target's address must be in. Missing, there is no restriction; a
    /// list refuses every address it does not cover, including every address of a family it does
    /// not name, and an empty one is refused, since it would permit no address at all.
    /// </summary>
    public string[]? PermittedConnectionTargets { get; set; }

    /// <summary>
    /// CIDR ranges a Query Target's address must not be in. Missing or empty, there is none.
    /// Separate from <see cref="DeniedConnectionTargets"/> because with Active Directory-integrated
    /// DNS the authoritative name servers are the domain controllers, so a deployment that keeps
    /// Validation away from them still has to be able to ask them for a TXT record (ADR 0045).
    /// </summary>
    public string[]? DeniedQueryTargets { get; set; }

    /// <summary>
    /// CIDR ranges a Query Target's address must be in, with the same rules as
    /// <see cref="PermittedConnectionTargets"/>.
    /// </summary>
    public string[]? PermittedQueryTargets { get; set; }

    /// <summary>
    /// The challenge types an Authorization may offer, for example <c>["dns-01", "http-01"]</c>.
    /// Missing, every type this build implements except those that create a standing
    /// authorization (<see cref="StandingAuthorizationChallengeTypes"/>); a list is the whole
    /// offer, so a type that ships later is not offered until it is added here, and an empty one
    /// is refused (ADR 0053).
    /// </summary>
    public string[]? OfferedChallengeTypes { get; set; }

    /// <summary>
    /// The challenge types that create a standing authorization: a proof that keeps working until
    /// someone removes it, rather than one made for a single Order. A missing
    /// <see cref="OfferedChallengeTypes"/> does not offer them; a deployment offers one by naming
    /// it (ADR 0053).
    /// </summary>
    public static IReadOnlyCollection<string> StandingAuthorizationChallengeTypes { get; } = [DnsPersist01ChallengeValidator.ChallengeType];

    /// <summary>
    /// The issuer domain names advertised for <c>dns-persist-01</c>: 1 to 10 lowercase A-labels
    /// without a trailing dot. Missing, the host of <c>Acme:BaseUrl</c>; required when that host is
    /// an IP address and the challenge is offered. A published record names one of these, so
    /// renaming one means republishing the records that carry it.
    /// </summary>
    public string[]? DnsPersistIssuerDomainNames { get; set; }

    /// <summary>
    /// Reads <paramref name="offered"/> against the types this build implements, or says why it
    /// cannot be the offer. Missing is every implemented type except those that create a standing
    /// authorization; empty offers nothing and is refused. Entries are matched without regard to
    /// case and spelled as the build spells them on the way out; a duplicate is the same type once.
    /// </summary>
    /// <param name="offered">The configured list, or <see langword="null"/> when the key is missing.</param>
    /// <param name="implemented">The challenge types this build implements, as they appear on the wire.</param>
    /// <param name="types">The types offered, spelled as <paramref name="implemented"/> spells them.</param>
    /// <param name="failure">Why the list was refused, or <see langword="null"/> on success.</param>
    public static bool TryParseChallengeTypes(
        IReadOnlyList<string>? offered,
        IReadOnlyCollection<string> implemented,
        out IReadOnlySet<string> types,
        out string? failure)
    {
        ArgumentNullException.ThrowIfNull(implemented);

        types = new HashSet<string>(StringComparer.Ordinal);
        failure = null;

        if (offered is [])
        {
            failure = "offers no challenge type; remove the setting to offer the default.";

            return false;
        }

        HashSet<string> parsed = new(StringComparer.Ordinal);

        foreach (string entry in offered ?? [.. implemented.Except(StandingAuthorizationChallengeTypes, StringComparer.Ordinal)])
        {
            string? match = implemented.FirstOrDefault(type => string.Equals(type, entry, StringComparison.OrdinalIgnoreCase));

            if (match is null)
            {
                failure = $"'{entry}' is not a challenge type this ACME Server implements; it implements " +
                          $"{string.Join(", ", implemented.Order(StringComparer.Ordinal))}.";

                return false;
            }

            parsed.Add(match);
        }

        types = parsed;

        return true;
    }

    /// <summary>
    /// Reads <paramref name="offered"/> for a consumer, which never sees a value the validator
    /// refused: the start refuses it, and a reload that fails validation keeps the previous values
    /// (ADR 0059). If one arrived anyway, throwing beats offering a guess.
    /// </summary>
    /// <exception cref="InvalidOperationException">The list names a type the build does not implement.</exception>
    public static IReadOnlySet<string> ParseChallengeTypes(IReadOnlyList<string>? offered, IReadOnlyCollection<string> implemented) =>
        TryParseChallengeTypes(offered, implemented, out IReadOnlySet<string> types, out string? failure)
            ? types
            : throw new InvalidOperationException($"{SectionName}:{nameof(OfferedChallengeTypes)}: {failure}");

    /// <summary>Reads <paramref name="retryDelays"/>, or says which entry cannot be a delay.</summary>
    /// <param name="retryDelays">The configured list, or <see langword="null"/> when the key is missing, which stands for <see cref="DefaultRetryDelays"/>.</param>
    /// <param name="delays">The delays, in order; an entry repeated is a delay repeated.</param>
    /// <param name="failure">Why an entry was refused, or <see langword="null"/> on success.</param>
    public static bool TryParseRetryDelays(IReadOnlyList<string>? retryDelays, out IReadOnlyList<TimeSpan> delays, out string? failure)
    {
        delays = [];
        failure = null;

        List<TimeSpan> parsed = [];

        foreach (string entry in retryDelays ?? DefaultRetryDelays)
        {
            if (!TimeSpan.TryParse(entry, CultureInfo.InvariantCulture, out TimeSpan delay) || delay < TimeSpan.Zero)
            {
                failure = $"'{entry}' is not a non-negative hh:mm:ss delay.";

                return false;
            }

            // A pending Authorization has expired before a longer delay is over, so no attempt
            // after it can ever count; and a delay reaching past the calendar would throw in
            // Challenge.RecordFailedAttempt, leaving the Challenge due on every cycle.
            if (delay > Authorization.PendingLifetime)
            {
                failure = $"'{entry}' is longer than {Authorization.PendingLifetime:c}, the lifetime of a pending Authorization: " +
                          "no attempt after it could ever count.";

                return false;
            }

            parsed.Add(delay);
        }

        delays = parsed;

        return true;
    }

    /// <summary>
    /// Reads <paramref name="retryDelays"/> for a consumer, which never sees a value the validator
    /// refused: the start refuses it, and a reload that fails validation keeps the previous values
    /// (ADR 0059). If one arrived anyway, a loud failure beats quietly retrying nothing.
    /// </summary>
    /// <param name="retryDelays">The configured list, or <see langword="null"/> when the key is missing, which stands for <see cref="DefaultRetryDelays"/>.</param>
    /// <exception cref="InvalidOperationException">An entry is not a delay.</exception>
    public static IReadOnlyList<TimeSpan> ParseRetryDelays(IReadOnlyList<string>? retryDelays) =>
        TryParseRetryDelays(retryDelays, out IReadOnlyList<TimeSpan> delays, out string? failure)
            ? delays
            : throw new InvalidOperationException($"{SectionName}:{nameof(RetryDelays)}: {failure}");
}
