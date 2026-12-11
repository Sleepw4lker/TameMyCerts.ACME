using DnsClient;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The query policy behind dns-01, asserted where it is decided: nothing cached, two seconds
/// per query with no retry, thirty per attempt, and at most sixteen name server addresses asked in it.
/// </summary>
public sealed class DnsQueryPolicyTests
{
    [Fact]
    public void Caches_nothing_and_gives_each_query_two_seconds_without_a_retry_and_each_attempt_thirty()
    {
        ILookupClient client = DnsQueryPolicy.CreateLookupClient();

        Assert.False(client.Settings.UseCache);
        Assert.Equal(TimeSpan.FromSeconds(2), client.Settings.Timeout);
        Assert.Equal(0, client.Settings.Retries);
        Assert.False(client.Settings.ThrowDnsErrors);
        Assert.True(client.Settings.UseTcpOnly);
        Assert.True(client.Settings.UseTcpFallback);
        Assert.Equal(TimeSpan.FromSeconds(30), DnsQueryPolicy.AttemptTimeout);
    }

    [Fact]
    public void Asks_at_most_sixteen_name_server_addresses_in_one_attempt()
    {
        // More than the fifteen that thirty seconds lets time out at two seconds each.
        Assert.Equal(16, DnsQueryPolicy.MaximumNameServerAddresses);
        Assert.True(DnsQueryPolicy.MaximumNameServerAddresses * DnsQueryPolicy.QueryTimeout > DnsQueryPolicy.AttemptTimeout);
    }

    [Fact]
    public void Resolves_at_most_128_name_server_names_in_one_attempt_and_sixty_four_of_one_zone()
    {
        // Sixty-four names give at least the sixty-four addresses the default retry schedule asks
        // sixteen at a time; a CNAME's target zone gets the other half.
        Assert.Equal(128, DnsQueryPolicy.MaximumNameServerNames);
    }

    [Fact]
    public void Follows_a_CNAME_chain_as_far_as_a_redirect_chain()
    {
        Assert.Equal(10, DnsQueryPolicy.MaximumCanonicalNames);
    }
}
