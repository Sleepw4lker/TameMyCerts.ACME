using System.Net.Sockets;

namespace TameMyCerts.Acme.Validation.Tests;

public sealed class SocketFailureTests
{
    /// <summary>Platform text, naming an address of no Identifier: none of it may reach a Challenge's error.</summary>
    private const string Marker = "Exception from 198.51.100.99";

    [Theory]
    [InlineData(SocketError.ConnectionRefused, "the connection was refused")]
    [InlineData(SocketError.TimedOut, "the connection timed out")]
    [InlineData(SocketError.HostUnreachable, "the host was unreachable")]
    [InlineData(SocketError.NetworkUnreachable, "the host was unreachable")]
    [InlineData(SocketError.HostNotFound, "the host name does not resolve")]
    [InlineData(SocketError.NoData, "the host name does not resolve")]
    [InlineData(SocketError.AccessDenied, "the connection failed (AccessDenied)")]
    public void Describes_a_socket_failure_in_fixed_words_and_not_in_the_platform_s(SocketError error, string words)
    {
        // ADR 0086: the platform's message is localized, platform-dependent and may name more than
        // the client's own target, so only the error code is read.
        Assert.Equal(words, SocketFailure.Describe(new SocketException((int)error, Marker)));
    }

    [Fact]
    public void Passes_on_what_the_address_fallback_wrote_which_names_only_the_target_s_addresses()
    {
        AddressConnectException none = new(SocketError.TimedOut, "No address could be connected to: 192.0.2.10 refused the connection");

        Assert.Equal("No address could be connected to: 192.0.2.10 refused the connection", SocketFailure.Describe(none));
    }
}
