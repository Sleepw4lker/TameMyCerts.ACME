using System.ComponentModel;
using System.DirectoryServices.Protocols;
using System.Security.Principal;
using TameMyCerts.Acme.DirectoryServices.Discovery;
using TameMyCerts.Acme.DirectoryServices.Ports;
using TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// The Enrollment Identity is the principal the bind authenticated as, identified by its SID and
/// never by a name search: a <c>sAMAccountName</c> is unique within one domain only, and a same-named
/// account of another domain must never be what Enroll is checked as (#808).
/// </summary>
public sealed class EnrollmentIdentityResolverTests
{
    // Two domains of one forest, each holding an account named svc-acme.
    private static readonly SecurityIdentifier s_rootAccount = new("S-1-5-21-100-200-300-1105");
    private static readonly SecurityIdentifier s_rootGroup = new("S-1-5-21-100-200-300-2001");
    private static readonly SecurityIdentifier s_childAccount = new("S-1-5-21-400-500-600-1105");
    private static readonly SecurityIdentifier s_childGroup = new("S-1-5-21-400-500-600-2001");

    private readonly FakeEnrollmentIdentityDirectory _directory = new();

    public EnrollmentIdentityResolverTests()
    {
        _directory.Accounts[@"ROOT\svc-acme"] = s_rootAccount;
        _directory.Accounts[@"CHILD\svc-acme"] = s_childAccount;
    }

    [Fact]
    public void A_domain_and_name_answer_is_read_by_the_SID_it_translates_to_with_a_base_search()
    {
        _directory.Answer = @"u:ROOT\svc-acme";
        _directory.Objects[s_rootAccount] = new PrincipalObject(s_rootAccount, [s_rootGroup]);
        _directory.Objects[s_childAccount] = new PrincipalObject(s_childAccount, [s_childGroup]);

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(unresolved);
        Assert.NotNull(principal);
        Assert.Equal(@"ROOT\svc-acme", principal.AccountName);
        Assert.Equal(s_rootAccount, principal.ObjectSid);
        Assert.Equal([s_rootGroup], principal.TokenGroups);
        Assert.Equal([("<SID=S-1-5-21-100-200-300-1105>", SearchScope.Base)], _directory.Searches);
    }

    [Fact]
    public void A_same_named_account_of_the_bound_domain_controllers_domain_is_never_picked()
    {
        // The host is bound to a domain controller of CHILD, which does not hold ROOT's account, and
        // the directory names ROOT\svc-acme. CHILD\svc-acme is the one a search by sAMAccountName
        // would have found.
        _directory.Answer = @"u:ROOT\svc-acme";
        _directory.Objects[s_childAccount] = new PrincipalObject(s_childAccount, [s_childGroup]);

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(principal);
        Assert.Contains("NO_OBJECT", unresolved, StringComparison.Ordinal);
        Assert.All(_directory.Searches, search => Assert.Equal(SearchScope.Base, search.Scope));
        Assert.DoesNotContain(_directory.Searches, search => search.BaseDistinguishedName.Contains(s_childAccount.Value, StringComparison.Ordinal));
    }

    [Fact]
    public void A_SID_answer_is_read_by_that_SID_without_a_translation()
    {
        _directory.Answer = $"u:{s_rootAccount.Value}";
        _directory.TranslateFailure = new InvalidOperationException("Translate must not be called.");
        _directory.Objects[s_rootAccount] = new PrincipalObject(s_rootAccount, []);

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(unresolved);
        Assert.Equal(s_rootAccount, principal?.ObjectSid);
        Assert.Equal(s_rootAccount.Value, principal?.AccountName);
    }

    [Fact]
    public void An_answer_naming_no_principal_by_domain_and_name_is_unresolved_without_a_search()
    {
        _directory.Answer = "u:svc-acme";

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(principal);
        Assert.Equal(
            "The directory answered the Who am I operation with 'u:svc-acme', which names no Windows security principal " +
            "by its domain and name or by its SID.",
            unresolved);
        Assert.Empty(_directory.Searches);
    }

    [Fact]
    public void A_name_that_translates_to_no_account_is_unresolved_without_a_search()
    {
        _directory.Answer = @"u:OTHER\svc-acme";

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(principal);
        Assert.Equal("Some or all identity references could not be translated.", unresolved);
        Assert.Empty(_directory.Searches);
    }

    [Fact]
    public void A_failed_translation_is_unresolved_with_its_reason()
    {
        _directory.Answer = @"u:ROOT\svc-acme";
        _directory.TranslateFailure = new Win32Exception(1722, "The RPC server is unavailable.");

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(principal);
        Assert.Equal("The RPC server is unavailable.", unresolved);
    }

    [Fact]
    public void A_directory_failure_is_unresolved_with_the_directorys_reason()
    {
        _directory.WhoAmIFailure = new DirectoryOperationException("The server does not support the Who am I operation.");

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(principal);
        Assert.Equal("The server does not support the Who am I operation.", unresolved);
    }

    [Fact]
    public void Any_other_failure_is_not_taken_for_an_unresolved_identity()
    {
        _directory.WhoAmIFailure = new InvalidOperationException("Not a directory failure.");

        Assert.Throws<InvalidOperationException>(() => EnrollmentIdentityResolver.Resolve(_directory));
    }

    [Fact]
    public void No_object_for_the_SID_is_unresolved()
    {
        _directory.Answer = @"u:ROOT\svc-acme";
        _directory.SearchAnswer = [];

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(principal);
        Assert.Equal(@"The directory returned 0 objects for <SID=S-1-5-21-100-200-300-1105>, the account ROOT\svc-acme; one was expected.", unresolved);
    }

    [Fact]
    public void More_than_one_object_for_the_SID_is_unresolved_rather_than_the_first_taken()
    {
        _directory.Answer = @"u:ROOT\svc-acme";
        _directory.SearchAnswer = [new PrincipalObject(s_rootAccount, []), new PrincipalObject(s_childAccount, [])];

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(principal);
        Assert.Equal(@"The directory returned 2 objects for <SID=S-1-5-21-100-200-300-1105>, the account ROOT\svc-acme; one was expected.", unresolved);
    }

    [Fact]
    public void An_object_with_another_SID_is_never_taken()
    {
        _directory.Answer = @"u:ROOT\svc-acme";
        _directory.SearchAnswer = [new PrincipalObject(s_childAccount, [s_childGroup])];

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(principal);
        Assert.Equal(
            @"The directory returned an object with the SID S-1-5-21-400-500-600-1105 for <SID=S-1-5-21-100-200-300-1105>, the account ROOT\svc-acme.",
            unresolved);
    }

    [Fact]
    public void An_object_without_a_SID_is_never_taken()
    {
        _directory.Answer = @"u:ROOT\svc-acme";
        _directory.SearchAnswer = [new PrincipalObject(null, [])];

        (DirectoryPrincipal? principal, string? unresolved) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.Null(principal);
        Assert.Equal(
            @"The directory returned an object with the SID (none) for <SID=S-1-5-21-100-200-300-1105>, the account ROOT\svc-acme.",
            unresolved);
    }

    [Fact]
    public void The_machine_account_an_Application_Pool_Identity_authenticates_as_is_resolved()
    {
        // Under the Application Pool Identity the bind is the machine account, which is also what
        // the Certification Authority sees.
        SecurityIdentifier machine = new("S-1-5-21-100-200-300-1234");
        SecurityIdentifier domainComputers = new("S-1-5-21-100-200-300-515");
        _directory.Accounts[@"ROOT\ACME01$"] = machine;
        _directory.Objects[machine] = new PrincipalObject(machine, [domainComputers]);
        _directory.Answer = @"u:ROOT\ACME01$";

        (DirectoryPrincipal? principal, _) = EnrollmentIdentityResolver.Resolve(_directory);

        Assert.NotNull(principal);
        Assert.Equal(@"ROOT\ACME01$", principal.AccountName);
        Assert.Equal(machine, principal.ObjectSid);
        Assert.Equal([domainComputers], principal.TokenGroups);
    }
}
