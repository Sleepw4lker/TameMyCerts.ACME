using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Tests.Orders;

/// <summary>
/// The Predecessor Certificate an Order's Replacement Claim names, read from what the client sent
/// in <c>replaces</c> by the rule of a renewal information path (RFC 9773 §4.1).
/// </summary>
public sealed class OrderPredecessorCertificateTests
{
    private static readonly DateTime s_now = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private static Order Replacing(string? replaces) => new()
    {
        Id = "order",
        AccountId = "account",
        IdentifierSetHash = "hash",
        Replaces = replaces,
        CreatedAtUtc = s_now,
        ExpiresAtUtc = s_now + Order.Lifetime,
    };

    [Fact]
    public void The_claim_is_read_as_the_issuer_key_identifier_and_the_serial_number()
    {
        // The example of RFC 9773 §4.1.
        Assert.Equal(
            new PredecessorCertificateId("69885B6B87464041E1B37B847BA0AE2CDE01C8D4", "0087654321"),
            Replacing("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE").PredecessorCertificate);
    }

    [Fact]
    public void An_Order_that_names_no_Predecessor_Certificate_has_none()
    {
        Assert.Null(Replacing(null).PredecessorCertificate);
    }

    [Theory]
    [InlineData("")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE.AA")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ=.AIdlQyE")]
    public void A_claim_that_is_not_a_certificate_identifier_names_none(string replaces)
    {
        Assert.Null(Replacing(replaces).PredecessorCertificate);
    }
}
