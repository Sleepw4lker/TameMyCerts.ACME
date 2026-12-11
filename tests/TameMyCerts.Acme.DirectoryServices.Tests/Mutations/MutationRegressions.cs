using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.DirectoryServices.Tests.Discovery;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Mutations;

/// <summary>
/// The regression entries of this project's mutation suites: every input a seeded run reported as
/// a finding, kept after its fix so that the defect cannot come back unseen. Each entry holds the
/// mutated bytes as the failure message gave them, in base64, with the suite, seed, iteration and
/// kind that produced them and the issue that fixed the defect, and asserts what the fix
/// established; where the suite has a judge, the entry asks it, as the seeded run did.
/// <c>docs/contributing.md</c> ("The test tiers") says how a finding becomes an entry here.
/// </summary>
public sealed class MutationRegressions
{
    [Theory]
    // SecurityDescriptorMutationTests, seed 0, iteration 64: the granting template's DACL revision
    // set to 2, with object ACEs in it, below the directory service revision. Reported in #1159,
    // fixed by #1168.
    [InlineData("template", 0, 64, "DACL revision set to 2", "AQAElBQAAAAwAAAAAAAAAEwAAAABBQAAAAAABRUAAADoAwAA0AcAALgLAAAAAgAAAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAAAIAAAIAEAEGAAAABQo4AAABAAADAAAAaMkQDvt40hGQ1ADAT3ncVaKcIOW6O9IRkMwAwE/ZGrEBAQAAAAAAAQAAAAAGADgAAAEAAAEAAABoyRAO+3jSEZDUAMBPedxVAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAArggAAAUAKAAAAQAAAQAAAMKMW6C8FwJIpxDnwVq4ZqIBAQAAAAAABQsAAAAFADgAAAEAAAEAAABoyRAO+3jSEZDUAMBPedxVAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAUQQAAAAAFACUAAIAAQEAAAAAAAULAAAAAAAkAP8BDwABBQAAAAAABRUAAADoAwAA0AcAALgLAAAAAgAA")]
    // The same suite, seed 0, iteration 62: the granting Certification Authority's DACL revision set
    // to 0. Reported in #1159, fixed by #1168.
    [InlineData("certification authority", 0, 62, "DACL revision set to 0", "AQAElBQAAAAwAAAAAAAAAEwAAAABBQAAAAAABRUAAADoAwAA0AcAALgLAAAAAgAAAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAAAIAAAAAoAAEAAAABQA4AAABAAABAAAAwoxboLwXAkinEOfBWrhmogEFAAAAAAAFFQAAAOgDAADQBwAAuAsAAAMCAAAFACgAAAEAAAEAAABoyRAO+3jSEZDUAMBPedxVAQEAAAAAAAULAAAAAAAUAJQAAgABAQAAAAAABQsAAAAAACQA/wEPAAEFAAAAAAAFFQAAAOgDAADQBwAAuAsAAAACAAA=")]
    // The same suite, seed 0, iteration 99: the granting template's first ACE made a mandatory label
    // ACE (type 17), whose body holds no SID. Reported in #1159, fixed by #1168.
    [InlineData("template", 0, 99, "ACE 0 type 5 set to 17", "AQAElBQAAAAwAAAAAAAAAEwAAAABBQAAAAAABRUAAADoAwAA0AcAALgLAAAAAgAAAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAAAIAAAQAEAEGAAAAEQo4AAABAAADAAAAaMkQDvt40hGQ1ADAT3ncVaKcIOW6O9IRkMwAwE/ZGrEBAQAAAAAAAQAAAAAGADgAAAEAAAEAAABoyRAO+3jSEZDUAMBPedxVAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAArggAAAUAKAAAAQAAAQAAAMKMW6C8FwJIpxDnwVq4ZqIBAQAAAAAABQsAAAAFADgAAAEAAAEAAABoyRAO+3jSEZDUAMBPedxVAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAUQQAAAAAFACUAAIAAQEAAAAAAAULAAAAAAAkAP8BDwABBQAAAAAABRUAAADoAwAA0AcAALgLAAAAAgAA")]
    // The same suite, seed 0, iteration 152: the denying template's deny before the grant made an
    // undefined type (21). Reported in #1159, fixed by #1168.
    [InlineData("template", 0, 152, "ACE 1 type 6 set to 21", "AQAElBQAAAAwAAAAAAAAAEwAAAABBQAAAAAABRUAAADoAwAA0AcAALgLAAAAAgAAAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAAAIAAAQAEAEGAAAABQo4AAABAAADAAAAaMkQDvt40hGQ1ADAT3ncVaKcIOW6O9IRkMwAwE/ZGrEBAQAAAAAAAQAAAAAVADgAAAEAAAEAAABoyRAO+3jSEZDUAMBPedxVAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAUQQAAAUAKAAAAQAAAQAAAMKMW6C8FwJIpxDnwVq4ZqIBAQAAAAAABQsAAAAFADgAAAEAAAEAAABoyRAO+3jSEZDUAMBPedxVAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAUQQAAAAAFACUAAIAAQEAAAAAAAULAAAAAAAkAP8BDwABBQAAAAAABRUAAADoAwAA0AcAALgLAAAAAgAA")]
    // The same suite, seed 0, iteration 103: the same on the Certification Authority in maintenance
    // mode, its first ACE, the deny, made type 21. Reported in #1159, fixed by #1168.
    [InlineData("certification authority", 0, 103, "ACE 0 type 6 set to 21", "AQAElBQAAAAwAAAAAAAAAEwAAAABBQAAAAAABRUAAADoAwAA0AcAALgLAAAAAgAAAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAAAIAAAQA2AAFAAAAFQA4AAABAAABAAAAaMkQDvt40hGQ1ADAT3ncVQEFAAAAAAAFFQAAAOgDAADQBwAAuAsAAFEEAAAFADgAAAEAAAEAAADCjFugvBcCSKcQ58FauGaiAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAAwIAAAUAKAAAAQAAAQAAAGjJEA77eNIRkNQAwE953FUBAQAAAAAABQsAAAAAABQAlAACAAEBAAAAAAAFCwAAAAAAJAD/AQ8AAQUAAAAAAAUVAAAA6AMAANAHAAC4CwAAAAIAAA==")]
    public async Task A_descriptor_Windows_rejects_is_never_held_to_grant_Enroll(string target, int seed, int iteration, string kind, string base64)
    {
        var mutation = Mutation.Recorded(seed, iteration, kind, base64);
        byte[] descriptor = mutation.Apply([]);
        Assert.Equal(ReferenceVerdict.Malformed, ReferenceEnrollCheck.Evaluate(descriptor, SecurityDescriptorMutationTests.Token));

        MutationFindings findings = new();
        await findings.CheckAsync(mutation, descriptor, async () => (await SecurityDescriptorMutationTests.JudgeAsync(target, descriptor)).Violation);
        findings.AssertNone(minimum: 1);

        if (target is "template")
        {
            (DiscoveredCertificationAuthorityCatalog catalog, _) = await SecurityDescriptorMutationTests.RefreshAsync(Sddl.GrantingEnrollToAuthenticatedUsers(), descriptor);

            Assert.DoesNotContain(catalog.CertificationAuthorities[0].CertificateTemplates, template => template.Name == SecurityDescriptorMutationTests.TemplateName && template.EnrollPermitted);
        }
        else
        {
            (DiscoveredCertificationAuthorityCatalog catalog, _) = await SecurityDescriptorMutationTests.RefreshAsync(descriptor, Sddl.GrantingEnrollTo(SecurityDescriptorMutationTests.Identity));

            Assert.False(catalog.CertificationAuthorities[0].EnrollPermitted);
        }
    }

    // The named entries below are hand-written edits around the SecurityDescriptorMutationTests
    // findings above (#1159, fixed by #1168): one byte of a sample's DACL overwritten, at an offset
    // counted from the DACL's start, for every DACL revision and entry type the Enroll check does
    // not read, on a template and on a Certification Authority each. A deny whose type byte is
    // damaged must not let the allow after it grant.

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    public async Task A_template_whose_DACL_revision_the_Enroll_check_does_not_read_is_skipped_with_the_defect_logged(byte revision)
    {
        await SecurityDescriptorMutationTests.AssertTemplateSkippedAsync(
            SecurityDescriptorMutationTests.WithDaclByte(SecurityDescriptorMutationTests.TemplateGranting, 0, revision),
            $"a DACL of revision {revision}");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    public async Task A_Certification_Authority_whose_DACL_revision_the_Enroll_check_does_not_read_is_judged_not_to_grant_with_the_defect_logged(byte revision)
    {
        await SecurityDescriptorMutationTests.AssertCertificationAuthorityNotGrantingAsync(
            SecurityDescriptorMutationTests.WithDaclByte(SecurityDescriptorMutationTests.CaGranting, 0, revision),
            $"a DACL of revision {revision}");
    }

    [Fact]
    public async Task A_template_holding_object_entries_in_a_DACL_of_revision_2_is_skipped_with_the_defect_logged()
    {
        await SecurityDescriptorMutationTests.AssertTemplateSkippedAsync(
            SecurityDescriptorMutationTests.WithDaclByte(SecurityDescriptorMutationTests.TemplateGranting, 0, 2),
            "an object entry in a DACL of revision 2");
    }

    [Fact]
    public async Task A_Certification_Authority_holding_object_entries_in_a_DACL_of_revision_2_is_judged_not_to_grant_with_the_defect_logged()
    {
        await SecurityDescriptorMutationTests.AssertCertificationAuthorityNotGrantingAsync(
            SecurityDescriptorMutationTests.WithDaclByte(SecurityDescriptorMutationTests.CaGranting, 0, 2),
            "an object entry in a DACL of revision 2");
    }

    [Fact]
    public async Task A_template_holding_an_entry_of_an_undefined_type_is_skipped_with_the_defect_logged()
    {
        // The first entry, an inherit-only grant that does not decide, becomes type 0x15.
        await SecurityDescriptorMutationTests.AssertTemplateSkippedAsync(
            SecurityDescriptorMutationTests.WithDaclByte(SecurityDescriptorMutationTests.TemplateGranting, 8, 0x15),
            "an entry of type 0x15");
    }

    [Fact]
    public async Task A_Certification_Authority_holding_an_entry_of_an_undefined_type_is_judged_not_to_grant_with_the_defect_logged()
    {
        // The first entry, a grant of Autoenroll that does not decide, becomes type 0x15.
        await SecurityDescriptorMutationTests.AssertCertificationAuthorityNotGrantingAsync(
            SecurityDescriptorMutationTests.WithDaclByte(SecurityDescriptorMutationTests.CaGranting, 8, 0x15),
            "an entry of type 0x15");
    }

    [Fact]
    public async Task A_template_whose_deny_to_the_Enrollment_Identity_has_a_damaged_type_is_skipped_not_granted_by_the_allow_after_it()
    {
        // The second entry denies Enroll to the Enrollment Identity; the fourth allows it. Passing
        // over the unreadable deny is what would let the allow grant.
        await SecurityDescriptorMutationTests.AssertTemplateSkippedAsync(
            SecurityDescriptorMutationTests.WithDaclByte(SecurityDescriptorMutationTests.TemplateDenying, 8 + 56, 0x2A),
            "an entry of type 0x2A");
    }

    [Fact]
    public async Task A_Certification_Authority_whose_deny_to_the_Enrollment_Identity_has_a_damaged_type_is_not_granted_by_the_allow_after_it()
    {
        await SecurityDescriptorMutationTests.AssertCertificationAuthorityNotGrantingAsync(
            SecurityDescriptorMutationTests.WithDaclByte(SecurityDescriptorMutationTests.CaDenying, 8, 0x2A),
            "an entry of type 0x2A");
    }

    [Theory]
    // TemplateAttributeMutationTests, seed 11237, iteration 3: the pKIExtendedKeyUsage list
    // (serverAuth;clientAuth) with a letter in an arc. Reported in #1160, fixed by #1169.
    [InlineData(11237, 3, "character 27 replaced by 'a'", "MS4zLjYuMS41LjUuNy4zLjE7MS4zLjYuMS41YTUuNy4zLjI=")]
    // The same, iteration 104: the list cut short after the last arc's dot.
    [InlineData(11237, 104, "cut short at 34", "MS4zLjYuMS41LjUuNy4zLjE7MS4zLjYuMS41LjUuNy4zLg==")]
    // The same, iteration 13: the second value cut short to one arc and a dot.
    [InlineData(11237, 13, "cut short at 20", "MS4zLjYuMS41LjUuNy4zLjE7MS4=")]
    // The same, iteration 29: an empty arc in the first value.
    [InlineData(11237, 29, "3 characters deleted at 8", "MS4zLjYuMS4uNy4zLjE7MS4zLjYuMS41LjUuNy4zLjI=")]
    // The same, iteration 43: a line break inside the first value.
    [InlineData(11237, 43, "'\\u000d\\u000a' inserted at 8", "MS4zLjYuMS4NCjUuNS43LjMuMTsxLjMuNi4xLjUuNS43LjMuMg==")]
    // The same suite's list replacements (seed 0), iteration 35: a value in full-width digits added.
    [InlineData(0, 35, "'\\uff11.\\uff12.\\uff13' added", "MS4zLjYuMS41LjUuNy4zLjE7MS4zLjYuMS41LjUuNy4zLjI777yRLu+8ki7vvJM=")]
    public async Task A_template_whose_extended_key_usages_hold_a_value_that_is_not_an_object_identifier_is_not_served(int seed, int iteration, string kind, string base64)
    {
        var mutation = Mutation.Recorded(seed, iteration, kind, base64);
        byte[] mutated = mutation.Apply([]);
        CertificateTemplateEntry entry = TemplateAttributeMutationTests.Sample() with { ExtendedKeyUsages = TemplateAttributeMutationTests.ReadList(mutated) };
        MutationFindings findings = new();
        bool? served = null;

        await findings.CheckAsync(mutation, mutated, async () =>
        {
            (string? violation, served) = await TemplateAttributeMutationTests.CheckAsync(entry);

            return violation;
        });

        findings.AssertNone(minimum: 1);
        Assert.False(served);
    }
}
