namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The addresses this ACME Server hands to clients that a Validation needs to know too: where it
/// lives, and the URL of an Account. A record published for <c>dns-persist-01</c> binds a name to
/// both, so they must be the ones clients were given.
/// </summary>
public interface IServerUrls
{
    /// <summary>The configured base URL, with the trailing slash every URL is built on.</summary>
    string Base { get; }

    /// <summary>The prefix under which the hashed Account URIs of <c>dns-persist-01</c> records are placed (draft-ietf-acme-dns-persist-03 §4.1).</summary>
    string AccountHashPrefix { get; }

    /// <summary>The Account's URL, which is part of the hash a record carries.</summary>
    /// <param name="accountId">The Account's opaque identifier.</param>
    string Account(string accountId);
}
