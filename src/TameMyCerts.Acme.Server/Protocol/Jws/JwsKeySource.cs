namespace TameMyCerts.Acme.Server.Protocol.Jws;

/// <summary>Where RFC 8555 §6.2 says the key that signed a request comes from, per resource.</summary>
public enum JwsKeySource
{
    /// <summary>The key is carried in the <c>jwk</c> header: account registration and revocation by certificate key.</summary>
    EmbeddedKey,

    /// <summary>The key is a registered Account's, named by its URL in the <c>kid</c> header: everything else.</summary>
    ExistingAccount,

    /// <summary>
    /// Either: revocation, which an Account signs by <c>kid</c> and whoever holds the
    /// certificate's private key signs with that key in <c>jwk</c> (RFC 8555 §7.6).
    /// </summary>
    ExistingAccountOrEmbeddedKey,

    /// <summary>
    /// The key an Account is about to become, carried in <c>jwk</c>: the inner JWS of a key
    /// rollover (RFC 8555 §7.3.5). It names its Account in its payload rather than in <c>kid</c>,
    /// and carries no nonce, because the request it is the payload of already did.
    /// </summary>
    NewAccountKey,
}
