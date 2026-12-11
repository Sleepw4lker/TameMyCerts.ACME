namespace TameMyCerts.Acme.Domain;

/// <summary>
/// Carries the application-managed concurrency token.
/// </summary>
/// <remarks>
/// ADR 0006: the model stays provider-neutral, so the token is a value the application replaces on
/// every update rather than a SQL Server <c>rowversion</c>. Two writers loading the same row both
/// see the same token, and the second to save finds the row no longer matches it.
/// </remarks>
public interface IVersioned
{
    /// <summary>The concurrency token: a fresh value on every update, compared on save to catch a concurrent writer.</summary>
    Guid Version { get; set; }
}
