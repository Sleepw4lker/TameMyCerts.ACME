using TameMyCerts.Acme.CertificationAuthority.Interop;

namespace TameMyCerts.Acme.CertificationAuthority.Tests;

/// <summary>
/// The hand-written COM declarations, called for real where Windows allows it without a
/// Certification Authority.
/// </summary>
/// <remarks>
/// ADR 0018 records the declarations. The enrollment classes ship with every Windows, so they are
/// activated here and asked for something that needs no Certification Authority, which exercises
/// activation, the runtime callable wrapper, a vtable slot and the marshalling of the answer. The
/// administration class does not ship with every Windows, and its absence is what the ACME Server
/// verifies at startup. What a slot does against a real Certification Authority is proven in the
/// lab, not here.
/// </remarks>
public sealed class ComInteropSmokeTests
{
    [Fact]
    public void Activates_the_enrollment_class_and_calls_a_slot_that_needs_no_Certification_Authority()
    {
        // GetErrorMessageText is answered by certcli.dll itself and sits behind the first eight
        // slots of ICertRequest2, so a declaration out of order would not return this text. The
        // text is in this machine's locale, so only its presence is asserted.
        using ICertificateRequestInterop request = new ComCertificationAuthorityInterop().OpenRequest("lab.example.test\\Lab CA");

        string? text = request.GetErrorMessageText(unchecked((int)0x80094800));

        Assert.False(string.IsNullOrWhiteSpace(text));
    }

    [Fact]
    public void Activates_the_config_class_and_walks_the_Certification_Authorities_this_machine_knows()
    {
        // ICertConfig.Reset, GetField and Next are answered from the machine's own enrollment
        // configuration. Measured for #1833 on 2026-12-11: the development machine and the CI
        // windows runner both answer with an empty list and no exception, so no COMException is
        // accepted here; a wrong slot, a failed activation or a refused call fails the test.
        IReadOnlyList<CertificationAuthorityConfiguration> configurations =
            new ComCertificationAuthorityInterop().ReadConfigurations();

        Assert.All(configurations, entry => Assert.False(string.IsNullOrWhiteSpace(entry.ConfigurationString)));
    }
}
