using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Domain.Tests.Orders;

/// <summary>
/// The state an Order, Authorization or Challenge reports, derived from what is stored and the
/// clock. The lifecycle a client sees is proven over HTTP; these are the transitions that
/// lifecycle does not reach yet — the states finalization will store — and the schedule
/// arithmetic on its own.
/// </summary>
public sealed class OrderStateTests
{
    private static readonly DateTime s_now = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private static Authorization AuthorizationIn(AuthorizationStatus status, DateTime? expiresAt = null) => new()
    {
        CreatedAtUtc = s_now,
        Id = "authorization",
        AccountId = "account",
        IdentifierType = IdentifierType.Dns,
        IdentifierValue = "www.example.test",
        Status = status,
        ExpiresAtUtc = expiresAt ?? s_now.AddHours(2),
    };

    private static Order OrderWith(OrderStatus stored, params Authorization[] authorizations) => new()
    {
        Id = "order",
        AccountId = "account",
        IdentifierSetHash = "hash",
        CertificationAuthorityName = "CONTOSO-ISSUING-CA",
        CertificateTemplateName = "AcmeWebServer",
        CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
        Status = stored,
        Authorizations = [.. authorizations],
        CreatedAtUtc = s_now,
        ExpiresAtUtc = s_now + Order.Lifetime,
    };

    [Theory]
    [InlineData(OrderStatus.Processing)]
    [InlineData(OrderStatus.Valid)]
    [InlineData(OrderStatus.Invalid)]
    public void A_finalized_Order_reports_the_state_finalization_stored(OrderStatus stored)
    {
        // Once finalization has taken over, the Authorizations no longer decide anything — a
        // valid Order stays valid after its Authorizations expire.
        Order order = OrderWith(stored, AuthorizationIn(AuthorizationStatus.Valid, s_now.AddDays(-1)));

        Assert.Equal(stored, order.StatusAt(s_now));
    }

    [Fact]
    public void A_submission_that_reached_no_Certification_Authority_is_taken_back_and_the_Order_is_ready_again()
    {
        Order order = OrderWith(OrderStatus.Pending, AuthorizationIn(AuthorizationStatus.Valid));
        order.BeginSubmission("abc123", "CONTOSO-ISSUING-CA", s_now);

        order.AbandonSubmission();

        Assert.Equal(OrderStatus.Ready, order.StatusAt(s_now));
        Assert.Null(order.CsrHash);
        Assert.Null(order.CertificationAuthorityName);
        Assert.Null(order.SubmittedAtUtc);
        Assert.Null(order.Error);
    }

    [Fact]
    public void A_submission_taken_back_from_an_Order_that_named_no_Profile_drops_the_template_finalization_chose()
    {
        // The next finalize chooses again, and the order object reports no profile until then.
        Order order = OrderWith(OrderStatus.Pending, AuthorizationIn(AuthorizationStatus.Valid));
        order.BeginSubmission("abc123", "CONTOSO-ISSUING-CA", s_now);

        order.AbandonSubmission();

        Assert.False(order.ProfileNamed);
        Assert.Null(order.CertificateTemplateName);
        Assert.Null(order.CertificateTemplateOid);
    }

    [Fact]
    public void A_submission_taken_back_from_an_Order_that_named_a_Profile_keeps_it()
    {
        Order order = new()
        {
            Id = "order",
            AccountId = "account",
            IdentifierSetHash = "hash",
            CertificateTemplateName = "AcmeWebServer",
            CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
            ProfileNamed = true,
            Authorizations = [AuthorizationIn(AuthorizationStatus.Valid)],
            CreatedAtUtc = s_now,
            ExpiresAtUtc = s_now + Order.Lifetime,
        };
        order.BeginSubmission("abc123", "CONTOSO-ISSUING-CA", s_now);

        order.AbandonSubmission();

        Assert.Equal(OrderStatus.Ready, order.StatusAt(s_now));
        Assert.Equal("AcmeWebServer", order.CertificateTemplateName);
        Assert.Equal("1.3.6.1.4.1.311.21.8.1000.1", order.CertificateTemplateOid);
    }

    [Fact]
    public void Finalization_stores_the_intent_then_the_certificate_or_the_failure()
    {
        Order issued = OrderWith(OrderStatus.Pending, AuthorizationIn(AuthorizationStatus.Valid));
        Order failed = OrderWith(OrderStatus.Pending, AuthorizationIn(AuthorizationStatus.Valid));
        Order denied = OrderWith(OrderStatus.Pending, AuthorizationIn(AuthorizationStatus.Valid));

        issued.BeginSubmission("abc123", "CONTOSO-ISSUING-CA", s_now);
        OrderStatus whileSubmitting = issued.StatusAt(s_now);
        issued.Issue("certificate-1");
        failed.BeginSubmission("abc123", "CONTOSO-ISSUING-CA", s_now);
        failed.Fail(new OrderError("urn:ietf:params:acme:error:serverInternal", new string('x', 2000)), s_now);
        denied.Fail(new OrderError("https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied", "Denied by policy module."), s_now);

        Assert.Equal(OrderStatus.Processing, whileSubmitting);
        Assert.Equal("abc123", issued.CsrHash);
        Assert.Equal(s_now, issued.SubmittedAtUtc);
        Assert.Equal(OrderStatus.Valid, issued.StatusAt(s_now.AddDays(30)));
        Assert.Equal("certificate-1", issued.CertificateId);
        Assert.Null(issued.Error);
        Assert.Equal(OrderStatus.Invalid, failed.StatusAt(s_now));
        Assert.Equal(s_now, failed.FailedAtUtc);
        Assert.Equal("urn:ietf:params:acme:error:serverInternal", failed.Error!.Type);
        Assert.Equal(Order.MaximumErrorDetailLength, failed.Error.Detail.Length);
        Assert.Equal(
            new OrderError("https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied", "Denied by policy module."),
            denied.Error);
    }

    [Theory]
    [InlineData(OrderStatus.Pending)]
    [InlineData(OrderStatus.Ready)]
    [InlineData(OrderStatus.Valid)]
    [InlineData(OrderStatus.Invalid)]
    public void Only_a_processing_Order_can_be_issued(OrderStatus stored)
    {
        // An Order the orphan sweep failed while its submission was in flight must not turn valid
        // when the certificate arrives after all: RFC 8555 has no way back from invalid (ADR 0061).
        Order order = OrderWith(stored, AuthorizationIn(AuthorizationStatus.Valid));

        InvalidOperationException refused = Assert.Throws<InvalidOperationException>(() => order.Issue("certificate-1"));

        Assert.Equal($"Order {order.Id} is {stored}, and only a processing Order can be issued.", refused.Message);
        Assert.Equal(stored, order.Status);
        Assert.Null(order.CertificateId);
    }

    [Fact]
    public void The_Identifiers_are_those_of_the_Authorizations()
    {
        Order order = OrderWith(
            OrderStatus.Pending,
            AuthorizationIn(AuthorizationStatus.Valid),
            new Authorization
            {
                CreatedAtUtc = s_now,
                Id = "authorization-2",
                AccountId = "account",
                IdentifierType = IdentifierType.Ip,
                IdentifierValue = "192.0.2.10",
                ExpiresAtUtc = s_now,
            });

        Assert.Equal(
            new HashSet<Identifier> { new(IdentifierType.Dns, "www.example.test"), new(IdentifierType.Ip, "192.0.2.10") },
            order.Identifiers);
    }

    [Fact]
    public void A_pending_Order_with_a_deactivated_Authorization_is_invalid()
    {
        Order order = OrderWith(
            OrderStatus.Pending,
            AuthorizationIn(AuthorizationStatus.Valid),
            AuthorizationIn(AuthorizationStatus.Deactivated));

        Assert.Equal(OrderStatus.Invalid, order.StatusAt(s_now));
    }

    [Fact]
    public void A_pending_Order_is_ready_only_once_every_Authorization_is_valid()
    {
        Order order = OrderWith(
            OrderStatus.Pending,
            AuthorizationIn(AuthorizationStatus.Valid),
            AuthorizationIn(AuthorizationStatus.Pending));

        Assert.Equal(OrderStatus.Pending, order.StatusAt(s_now));
    }

    [Fact]
    public void A_pending_Order_expires_when_its_pending_Authorization_does()
    {
        Order order = OrderWith(
            OrderStatus.Pending,
            AuthorizationIn(AuthorizationStatus.Pending, s_now.AddHours(2)),
            AuthorizationIn(AuthorizationStatus.Pending, s_now.AddHours(1)));

        Assert.Equal(s_now.AddHours(1), order.ExpiresAt());
    }

    [Fact]
    public void A_pending_Order_expires_when_a_reused_valid_Authorization_does_if_that_comes_first()
    {
        Order order = OrderWith(OrderStatus.Pending, AuthorizationIn(AuthorizationStatus.Valid, s_now.AddDays(3)));

        Assert.Equal(s_now.AddDays(3), order.ExpiresAt());
    }

    [Fact]
    public void A_pending_Order_whose_Authorizations_outlast_it_expires_on_its_own()
    {
        Order order = OrderWith(OrderStatus.Pending, AuthorizationIn(AuthorizationStatus.Valid, s_now.AddDays(8)));

        Assert.Equal(s_now + Order.Lifetime, order.ExpiresAt());
    }

    [Fact]
    public void An_Authorization_that_no_longer_expires_does_not_set_the_Orders_expiry()
    {
        // The Order is invalid already; the deactivated Authorization's old expiry means nothing.
        Order order = OrderWith(OrderStatus.Pending, AuthorizationIn(AuthorizationStatus.Deactivated, s_now.AddHours(2)));

        Assert.Equal(s_now + Order.Lifetime, order.ExpiresAt());
    }

    [Theory]
    [InlineData(OrderStatus.Processing)]
    [InlineData(OrderStatus.Valid)]
    [InlineData(OrderStatus.Invalid)]
    public void A_finalized_Order_expires_on_its_own(OrderStatus stored)
    {
        Order order = OrderWith(stored, AuthorizationIn(AuthorizationStatus.Valid, s_now.AddDays(-1)));

        Assert.Equal(s_now + Order.Lifetime, order.ExpiresAt());
    }

    [Theory]
    [InlineData(AuthorizationStatus.Invalid)]
    [InlineData(AuthorizationStatus.Deactivated)]
    [InlineData(AuthorizationStatus.Revoked)]
    public void Only_pending_and_valid_Authorizations_expire(AuthorizationStatus terminal)
    {
        Authorization authorization = AuthorizationIn(terminal, s_now.AddDays(-1));

        Assert.Equal(terminal, authorization.StatusAt(s_now));
    }

    [Fact]
    public void A_failed_attempt_schedules_the_next_by_the_delay_for_that_attempt_and_the_last_one_fails()
    {
        Challenge challenge = new() { CreatedAtUtc = s_now, Id = "challenge", AuthorizationId = "authorization", Type = "http-01", Token = "token" };
        challenge.Begin(s_now);
        ChallengeError error = new("urn:ietf:params:acme:error:connection", "unreachable");
        TimeSpan[] schedule = [TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(1)];

        bool failedFirst = challenge.RecordFailedAttempt(s_now, error, schedule);
        DateTime? firstRetry = challenge.NextAttemptAtUtc;
        bool failedSecond = challenge.RecordFailedAttempt(s_now.AddSeconds(10), error, schedule);
        DateTime? secondRetry = challenge.NextAttemptAtUtc;
        bool failedThird = challenge.RecordFailedAttempt(s_now.AddSeconds(70), error, schedule);

        Assert.False(failedFirst);
        Assert.Equal(s_now.AddSeconds(10), firstRetry);
        Assert.False(failedSecond);
        Assert.Equal(s_now.AddSeconds(70), secondRetry);
        Assert.True(failedThird);
        Assert.Equal(ChallengeStatus.Invalid, challenge.Status);
        Assert.Null(challenge.NextAttemptAtUtc);
        Assert.Equal(error, challenge.Error);
    }

    [Fact]
    public void Only_a_Challenge_queued_for_another_attempt_has_a_time_to_look_again()
    {
        Challenge queued = new() { CreatedAtUtc = s_now, Id = "queued", AuthorizationId = "authorization", Type = "http-01", Token = "token" };
        Challenge offered = new() { CreatedAtUtc = s_now, Id = "offered", AuthorizationId = "authorization", Type = "dns-01", Token = "token" };
        Challenge unscheduled = new() { CreatedAtUtc = s_now, Id = "unscheduled", AuthorizationId = "authorization", Type = "http-01", Token = "token", Status = ChallengeStatus.Processing };
        queued.Begin(s_now);
        queued.RecordFailedAttempt(s_now, new ChallengeError("urn:ietf:params:acme:error:connection", "unreachable"), [TimeSpan.FromSeconds(30)]);

        Assert.Equal(TimeSpan.FromSeconds(25), queued.RetryAfterAt(s_now.AddSeconds(5)));
        Assert.Equal(TimeSpan.FromSeconds(-5), queued.RetryAfterAt(s_now.AddSeconds(35)));
        Assert.Null(offered.RetryAfterAt(s_now));
        Assert.Null(unscheduled.RetryAfterAt(s_now));
    }

    [Fact]
    public void A_pending_Authorization_looks_again_at_its_earliest_queued_Challenge_and_any_other_does_not()
    {
        Authorization pending = AuthorizationIn(AuthorizationStatus.Pending);
        Authorization deactivated = AuthorizationIn(AuthorizationStatus.Deactivated);
        Authorization untouched = AuthorizationIn(AuthorizationStatus.Pending);
        Challenge later = new() { CreatedAtUtc = s_now, Id = "later", AuthorizationId = "authorization", Type = "http-01", Token = "token" };
        Challenge sooner = new() { CreatedAtUtc = s_now, Id = "sooner", AuthorizationId = "authorization", Type = "dns-01", Token = "token" };
        later.Begin(s_now.AddSeconds(60));
        sooner.Begin(s_now.AddSeconds(20));
        pending.Challenges = [later, sooner];
        deactivated.Challenges = [sooner];
        untouched.Challenges = [new() { CreatedAtUtc = s_now, Id = "offered", AuthorizationId = "authorization", Type = "http-01", Token = "token" }];

        Assert.Equal(TimeSpan.FromSeconds(20), pending.RetryAfterAt(s_now));
        Assert.Null(deactivated.RetryAfterAt(s_now));
        Assert.Null(untouched.RetryAfterAt(s_now));
    }

    [Fact]
    public void An_error_detail_is_cut_to_what_the_row_holds()
    {
        Challenge challenge = new() { CreatedAtUtc = s_now, Id = "challenge", AuthorizationId = "authorization", Type = "http-01", Token = "token" };

        challenge.Fail(new ChallengeError("urn:ietf:params:acme:error:connection", new string('x', 2000)));

        Assert.Equal(Challenge.MaximumErrorDetailLength, challenge.ErrorDetail!.Length);
    }

    [Fact]
    public void A_Challenge_s_error_detail_is_never_cut_through_a_character_outside_the_basic_plane()
    {
        Challenge challenge = new() { CreatedAtUtc = s_now, Id = "challenge", AuthorizationId = "authorization", Type = "http-01", Token = "token" };
        string detail = new string('x', Challenge.MaximumErrorDetailLength - 1) + "\U0001F512" + "tail";

        challenge.Fail(new ChallengeError("urn:ietf:params:acme:error:connection", detail));

        Assert.Equal(new string('x', Challenge.MaximumErrorDetailLength - 1), challenge.ErrorDetail);
    }

    [Fact]
    public void An_Order_s_error_detail_is_never_cut_through_a_character_outside_the_basic_plane()
    {
        Order order = OrderWith(OrderStatus.Pending, AuthorizationIn(AuthorizationStatus.Valid));
        string detail = new string('x', Order.MaximumErrorDetailLength - 1) + "\U0001F512" + "tail";

        order.Fail(new OrderError("urn:ietf:params:acme:error:serverInternal", detail), s_now);

        Assert.Equal(new string('x', Order.MaximumErrorDetailLength - 1), order.ErrorDetail);
    }

    [Fact]
    public void A_token_is_43_characters_of_base64url_and_never_repeats()
    {
        HashSet<string> tokens = [];

        for (int count = 0; count < 100; count++)
        {
            string token = Challenge.NewToken();

            Assert.Matches("^[A-Za-z0-9_-]{43}$", token);
            Assert.True(tokens.Add(token));
        }
    }
}
