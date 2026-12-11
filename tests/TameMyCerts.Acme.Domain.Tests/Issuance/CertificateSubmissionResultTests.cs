using TameMyCerts.Acme.Domain.Issuance;

namespace TameMyCerts.Acme.Domain.Tests.Issuance;

/// <summary>What a submission to the Certification Authority hands back, for each disposition.</summary>
public sealed class CertificateSubmissionResultTests
{
    [Fact]
    public void An_issued_certificate_carries_no_message_and_no_status_of_the_Certification_Authority()
    {
        byte[] certificate = [0x30, 0x00];
        byte[][] chain = [[0x30, 0x01]];

        var result = CertificateSubmissionResult.Issued(42, certificate, chain);

        Assert.Equal(SubmissionDisposition.Issued, result.Disposition);
        Assert.Equal(42, result.RequestId);
        Assert.Equal(string.Empty, result.DispositionMessage);
        Assert.Equal(0, result.LastStatus);
        Assert.Same(certificate, result.Certificate);
        Assert.Same(chain, result.Chain);
    }
}
