using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Issuance;

/// <summary>
/// The Request Agent Signature at its own interface: a signature that fails raises Admin Event
/// 6527, is logged under the finalization's category and brings the next discovery refresh
/// forward; one that succeeds clears 6527.
/// </summary>
public sealed class RequestAgentSignatureTests : IDisposable
{
    private const string Thumbprint = "AGENTTHUMB";

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeRequestAgentCertificateStore _store = new();
    private readonly FakeAdminEventSink _adminEvents = new();
    private readonly DiscoveryRefreshRequest _discoveryRefresh = new();
    private readonly LogCapture _log = new();
    private readonly LoggerFactory _loggers;
    private readonly RequestAgentSignature _signature;
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public RequestAgentSignatureTests()
    {
        _loggers = new LoggerFactory([_log]);
        _signature = new RequestAgentSignature(
            _store,
            new RequestAgentSigningConditions(
                new AdminConditionTrackers(new AdminEventFloodControl(_adminEvents, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock),
                _clock),
            _discoveryRefresh,
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            _loggers.CreateLogger<OrderFinalization>());
    }

    public void Dispose()
    {
        _loggers.Dispose();
        _key.Dispose();
    }

    private static Order Order() => new()
    {
        Id = "order-1",
        AccountId = "account-1",
        IdentifierSetHash = TestHashes.LowercaseHex("hash"),
        CreatedAtUtc = new DateTime(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc),
        ExpiresAtUtc = new DateTime(2026, 3, 8, 12, 0, 0, DateTimeKind.Utc),
    };

    private CertificateSigningRequest Request() =>
        CertificateSigningRequest.Parse(CertificateSigningRequests.WithoutSubject(_key, "www.example.test"), new FakeKeyAlgorithmSupport()).Request!;

    [Fact]
    public void A_signature_returns_what_the_certificate_signed_and_raises_nothing()
    {
        CertificateSigningRequest request = Request();

        bool signed = _signature.TrySign(Order(), Thumbprint, request, out byte[]? signedRequest);

        Assert.True(signed);
        Assert.Equal(_store.Signature, signedRequest);
        FakeRequestAgentCertificateStore.SignedRequest asked = Assert.Single(_store.SignedRequests);
        Assert.Equal(Thumbprint, asked.Thumbprint);
        Assert.Equal(request.Bytes, asked.CertificateSigningRequestDer);
        Assert.Empty(_adminEvents.Written);
        Assert.False(_discoveryRefresh.TryTake());
    }

    [Fact]
    public void A_signature_that_fails_raises_6527_logs_under_the_finalization_and_brings_the_refresh_forward()
    {
        _store.SignFailure = new InvalidOperationException("The certificate is no longer in the store.");

        bool signed = _signature.TrySign(Order(), Thumbprint, Request(), out byte[]? signedRequest);

        Assert.False(signed);
        Assert.Null(signedRequest);
        AdminEvent failing = Assert.Single(_adminEvents.Written);
        Assert.Equal(AdminEvents.RequestAgentSigningFailing.Id, failing.Id);
        Assert.Equal(RequestAgentSigningConditions.Condition + Thumbprint, failing.Condition);
        Assert.Equal("The certificate is no longer in the store.", failing.Field(AdminFieldNames.Reason));
        LogCaptureEntry logged = Assert.Single(_log.Entries, entry => entry.Level is LogLevel.Error);
        Assert.Equal(typeof(OrderFinalization).FullName, logged.Category);
        Assert.Contains("The certificate is no longer in the store.", logged.Exception, StringComparison.Ordinal);
        Assert.True(_discoveryRefresh.TryTake());
    }

    [Fact]
    public void A_signature_after_one_that_failed_clears_6527()
    {
        _store.SignFailure = new InvalidOperationException("The key is not accessible.");
        _ = _signature.TrySign(Order(), Thumbprint, Request(), out _);
        _store.SignFailure = null;

        bool signed = _signature.TrySign(Order(), Thumbprint, Request(), out _);

        Assert.True(signed);
        Assert.Equal(
            [AdminEvents.RequestAgentSigningFailing.Id, AdminEvents.RequestAgentSigningSucceeded.Id],
            _adminEvents.Written.Select(adminEvent => adminEvent.Id));
        Assert.Equal(RequestAgentSigningConditions.Condition + Thumbprint, _adminEvents.Written[^1].Condition);
    }
}
