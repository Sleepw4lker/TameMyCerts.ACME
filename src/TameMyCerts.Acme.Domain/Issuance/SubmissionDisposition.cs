namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// What a Certification Authority did with a submission. The adapter maps ADCS's disposition codes
/// onto these; everything that is not one of the three named outcomes is a failure.
/// </summary>
public enum SubmissionDisposition
{
    /// <summary>A certificate was issued and is in the result.</summary>
    Issued,

    /// <summary>The CA holds the request for manager approval: a Pending Request, which the ACME Server never expects (ADR 0011).</summary>
    Pending,

    /// <summary>The CA refused the request. Its disposition message says why.</summary>
    Denied,

    /// <summary>The CA reported an error, or a disposition the ACME Server has no use for.</summary>
    Failed,
}
