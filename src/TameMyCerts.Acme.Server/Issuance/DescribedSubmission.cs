using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>What an Order's submission is described with (<see cref="SubmissionDescription"/>).</summary>
/// <param name="Attributes">The <c>TmcAcme*</c> request attributes the submission carries.</param>
/// <param name="Validation">The Validation description of Audit Event 2000, per name.</param>
public sealed record DescribedSubmission(IReadOnlyList<RequestAttributeEntry> Attributes, string Validation);
