using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>The payload of a newOrder request (RFC 8555 §7.4), as it arrives.</summary>
public sealed class NewOrderRequest
{
    /// <summary>A Profile is a Certificate Template's <c>cn</c>, which Active Directory bounds at 64 characters.</summary>
    public const int MaximumProfileLength = 64;

    /// <summary>
    /// The identifier objects the Order is to cover. An entry is null when the client sent
    /// <c>null</c> in its place, which is refused.
    /// </summary>
    [JsonPropertyName("identifiers")]
    public List<IdentifierRequest?>? Identifiers { get; set; }

    /// <summary>
    /// A requested start of validity, which is refused: validity comes from the Certificate Template.
    /// </summary>
    [JsonPropertyName("notBefore")]
    public string? NotBefore { get; set; }

    /// <summary>A requested end of validity, which is refused: validity comes from the Certificate Template.</summary>
    [JsonPropertyName("notAfter")]
    public string? NotAfter { get; set; }

    /// <summary>
    /// The certificate identifier of the Predecessor Certificate this Order replaces (RFC 9773 §5).
    /// Null when the client named none, which is every Order that is not a renewal.
    /// </summary>
    [JsonPropertyName("replaces")]
    public string? Replaces { get; set; }

    /// <summary>
    /// The Profile the certificate is to be issued under (draft-ietf-acme-profiles): the <c>cn</c>
    /// of a Certificate Template the directory offers. Null when the client named none, in which
    /// case the template is chosen at finalization from the CSR.
    /// </summary>
    [JsonPropertyName("profile")]
    public string? Profile { get; set; }

    /// <summary>
    /// Reads the Identifiers the Order is for, canonical and without duplicates, or the problem
    /// document that refuses the request. The maximum of <see cref="Order.MaximumIdentifiers"/>
    /// counts the Identifiers left after duplicates are removed, not the entries sent.
    /// </summary>
    /// <remarks>
    /// A requested validity period is refused rather than ignored. Validity comes from the
    /// Certificate Template, and a client that asked for something else would otherwise be
    /// handed a certificate that silently does not match what it asked for.
    /// </remarks>
    public bool TryReadIdentifiers(
        [NotNullWhen(true)] out IReadOnlyList<Identifier>? identifiers,
        [NotNullWhen(false)] out AcmeProblem? problem)
    {
        identifiers = null;

        if (NotBefore is not null || NotAfter is not null)
        {
            problem = AcmeProblem.Malformed(
                "notBefore and notAfter are not supported; the certificate's validity is set by the profile.");

            return false;
        }

        if (Identifiers is null || Identifiers.Count is 0)
        {
            problem = AcmeProblem.Malformed("The order must name at least one identifier.");

            return false;
        }

        List<Identifier> parsed = [];
        HashSet<Identifier> seen = [];

        foreach (IdentifierRequest? identifier in Identifiers)
        {
            // RFC 8555 §7.1.3: every entry is an identifier object. A null entry is none, and the
            // Order is refused whole rather than placed for the entries beside it.
            if (identifier is null)
            {
                problem = AcmeProblem.Malformed("Every entry of 'identifiers' must be an identifier object, not null.");

                return false;
            }

            IdentifierParseResult result = Identifier.Parse(identifier.Type, identifier.Value);

            if (!result.IsValid)
            {
                problem = new AcmeProblem
                {
                    Type = result.ProblemType,
                    Status = StatusCodes.Status400BadRequest,
                    Detail = result.Detail,
                };

                return false;
            }

            if (!seen.Add(result.Identifier))
            {
                continue;
            }

            parsed.Add(result.Identifier);

            // Counted after canonicalisation and de-duplication, as Boulder counts: entries that
            // collapse into the same Identifier make one Authorization, not several. The body limit
            // bounds how many entries arrive; this stops reading at the first Identifier too many.
            if (parsed.Count > Order.MaximumIdentifiers)
            {
                problem = AcmeProblem.Malformed($"An order may name at most {Order.MaximumIdentifiers} identifiers.");

                return false;
            }
        }

        identifiers = parsed;
        problem = null;

        return true;
    }

    /// <summary>
    /// Reads the Replacement Claim the Order carries, or the problem document that refuses the
    /// request. A claim of null with no problem is an Order that named no Predecessor Certificate,
    /// which is the ordinary case.
    /// </summary>
    /// <remarks>
    /// Only the shape of the identifier is judged here. Whether it names a certificate this ACME
    /// Server issued, to this Account, covering any of the same names, is a question for the
    /// database and is asked when the Order is placed.
    /// </remarks>
    public bool TryReadReplaces(out ReplacementClaim? claim, [NotNullWhen(false)] out AcmeProblem? problem)
    {
        claim = null;

        if (Replaces is null)
        {
            problem = null;

            return true;
        }

        if (!RenewalInformationCertificateId.TryParse(Replaces, out RenewalInformationCertificateId? predecessor))
        {
            problem = AcmeProblem.Malformed(
                "The replaces field is not a certificate identifier: RFC 9773 §4.1 asks for the base64url of the " +
                "certificate's authority key identifier, a dot, and the base64url of its serial number, neither padded.");

            return false;
        }

        claim = new ReplacementClaim(Replaces, predecessor);
        problem = null;

        return true;
    }

    /// <summary>
    /// Reads the Profile the Order names, or the problem document that refuses the request. A null
    /// name with no problem is an Order that named none, which is the ordinary case. Only the shape
    /// is judged here; whether the directory offers the name is a question for the catalog.
    /// </summary>
    public bool TryReadProfile(out string? profileName, [NotNullWhen(false)] out AcmeProblem? problem)
    {
        profileName = null;

        if (Profile is null)
        {
            problem = null;

            return true;
        }

        if (Profile.Length is 0 || Profile.Length > MaximumProfileLength)
        {
            problem = AcmeProblem.Malformed(
                "The profile field must name one of the profiles the directory lists under meta.profiles, which is at " +
                $"most {MaximumProfileLength} characters.");

            return false;
        }

        profileName = Profile;
        problem = null;

        return true;
    }
}

/// <summary>
/// An Order's claim on a Predecessor Certificate: the certificate identifier exactly as the client
/// sent it, which is what is stored and reflected back, and the coordinates it names, which is what
/// finds the Issuance Record.
/// </summary>
/// <param name="CertificateId">The <c>replaces</c> value as sent, which RFC 9773 §5 requires be reflected unchanged.</param>
/// <param name="Predecessor">The issuer key identifier and serial number the value decodes to.</param>
public sealed record ReplacementClaim(string CertificateId, RenewalInformationCertificateId Predecessor);

/// <summary>One identifier object as a client sent it. Members are nullable so that a missing one is refused, not thrown.</summary>
public sealed class IdentifierRequest
{
    /// <summary>The identifier type, such as <c>dns</c>.</summary>
    [JsonPropertyName("type")]
    public string? Type { get; set; }

    /// <summary>The name or address itself.</summary>
    [JsonPropertyName("value")]
    public string? Value { get; set; }
}
