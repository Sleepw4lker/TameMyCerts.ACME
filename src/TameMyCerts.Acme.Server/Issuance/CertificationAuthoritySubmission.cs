using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Submits a finalized Order to the Certification Authorities publishing its Certificate Template, in
/// the order <see cref="CertificationAuthorityChoice"/> gave them, until one answers or may have
/// received it (ADR 0061).
/// </summary>
/// <remarks>
/// Called only once the intent to submit is written: from then on the work runs to completion, so
/// nothing here is cancelled with the request. Before each Certification Authority after the first,
/// the intent is rewritten to name it. Part of <see cref="OrderFinalization"/>, and it logs under its
/// category.
/// </remarks>
internal sealed class CertificationAuthoritySubmission(
    OrderStore orders,
    CertificationAuthorityReachabilityMonitor reachability,
    ICertificationAuthorityClient certificationAuthority,
    CertificationAuthorityCallLimit callLimit,
    TimeProvider clock,
    ILogger<OrderFinalization> logger)
{
    /// <summary>
    /// Submits the CSR to each Certification Authority in <paramref name="publishers"/> in turn,
    /// until one answers or may have received it, and says how it ended.
    /// </summary>
    public async Task<CertificationAuthoritySubmissionOutcome> SubmitAsync(
        Order order,
        CertificateSigningRequest request,
        byte[]? signed,
        CertificateTemplate template,
        IReadOnlyList<string> publishers,
        IReadOnlyList<RequestAttributeEntry> attributes)
    {
        // Stryker disable once String: the value is never read; a result is only set after it is assigned
        string configurationString = string.Empty;
        CertificateSubmissionResult? result = null;
        List<string> failures = [];
        List<string> refusals = [];
        List<string> busy = [];
        int refusalCode = 0;
        int neverArrived = 0;

        foreach (string name in publishers)
        {
            if (!string.Equals(order.CertificationAuthorityName, name, StringComparison.Ordinal))
            {
                // The intent now names this Certification Authority: a request that ends up at it
                // with nobody to collect it is found here and not at the first one tried.
                order.CertificationAuthorityName = name;

                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                bool saved = await orders.TrySaveAsync(CancellationToken.None).ConfigureAwait(false);

                if (!saved)
                {
                    // Another writer changed the Order since the intent was written, and it is
                    // reloaded as that writer left it. The one that writes a processing Order is the
                    // orphan sweep, failing it because the Certification Authorities tried so far
                    // took longer than a submission ever should. The intent no longer names this
                    // one, so nothing is sent to it: the client sees the Order as the sweep left it
                    // (ADR 0061), and nothing turns it valid or ready again.
                    OrderFinalization.Log.SubmissionStoppedAfterLostIntent(logger, order.Id, name, order.Status.ToWireName());

                    return new CertificationAuthoritySubmissionOutcome.StoppedAfterLostIntent();
                }
            }

            // Whether the request was handed to this Certification Authority: from then on, a failure
            // that is not provably undelivered may have left it there.
            bool sent = false;

            try
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                configurationString = await certificationAuthority
                    .GetConfigurationStringAsync(name, CancellationToken.None)
                    .ConfigureAwait(false);

                // A place among the calls allowed in flight to this Certification Authority, held
                // until the submission has answered. The wait is not cancelled with the request:
                // the intent is written, and the work runs to completion (ADR 0061).
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                using IDisposable place = await callLimit.EnterAsync(configurationString, CancellationToken.None).ConfigureAwait(false);
                sent = true;

                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                result = await certificationAuthority
                    .SubmitAsync(
                        new CertificateSubmission(
                            configurationString,
                            template.Name,
                            request.Bytes,
                            signed,
                            attributes),
                        CancellationToken.None)
                    .ConfigureAwait(false);

                break;
            }
            catch (CertificationAuthorityBusyException)
            {
                // Nothing was sent: it is skipped like an unreachable one for this finalize, and
                // not marked unreachable, because it answered everything it was asked and writes no
                // Audit Event. The next Certification Authority publishing the template is tried
                // (ADR 0061).
                busy.Add(name);
            }
            catch (EnrollmentRefusedException exception)
            {
                // An answer from a reachable Certification Authority, about its own permission and
                // nothing another publisher shares: the next one is tried, and this one is not
                // marked unreachable, because it is not (ADR 0061). Discovery and the probe
                // normally keep a submission from getting here; this is the backstop for both
                // being behind the CA itself. It is marked Refused, which takes its Published
                // Templates out of Servability at once, until a probe it answers says otherwise
                // (ADR 0061).
                OrderFinalization.Log.SubmissionRefused(logger, order.Id, name, request.Hash, exception.Message);
                reachability.MarkRefused(name, clock.GetUtcNow(), exception.Message);
                refusals.Add($"{name}: {exception.Message}");
                refusalCode = exception.HResult;
            }
            catch (Exception exception) when (sent && exception is not CertificationAuthorityUnreachableException)
            {
                // Not an answer, and not provably undelivered either: a timeout, a call that broke
                // midway or an error the Certification Authority threw may have left the request
                // there. Sending it to the next one could issue a second certificate for the Order,
                // so no other Certification Authority is tried, the intent keeps naming this one,
                // and the Order fails as a submission whose outcome was never recorded (ADR 0061).
                // This one is not marked unreachable: it most likely answered, with an error, and
                // the next probe says how it stands.
                OrderFinalization.Log.SubmissionOutcomeUnknown(logger, exception, order.Id, name, request.Hash);

                return new CertificationAuthoritySubmissionOutcome.OutcomeUnknown();
            }
            catch (Exception exception)
            {
                // Nothing arrived: the transport provably never delivered it, or it was never sent
                // because the Certification Authority's address could not be looked up. The next
                // Certification Authority publishing the template is tried, and this one is passed
                // over until a probe reaches it again (ADR 0061). Only a submission the transport
                // provably never delivered is counted as never arrived, because only that can leave
                // the Order ready.
                OrderFinalization.Log.SubmissionFailed(logger, exception, order.Id, name, request.Hash);
                reachability.MarkUnreachable(name, clock.GetUtcNow(), exception.Message);
                // Stryker disable once String: the failures are only counted; their text is never read.
                failures.Add($"{name}: {exception.Message}");

                if (exception is CertificationAuthorityUnreachableException)
                {
                    neverArrived++;
                }
            }
        }

        if (result is null)
        {
            // Nothing arrived anywhere that was asked, and a Certification Authority that was too
            // busy to be asked might have taken it: the Order stays ready, whatever the others
            // refused, since their refusal was recorded and the next finalize goes elsewhere.
            if (neverArrived == failures.Count && (refusals.Count is 0 || busy.Count > 0))
            {
                return new CertificationAuthoritySubmissionOutcome.AllUnreached(busy);
            }

            return new CertificationAuthoritySubmissionOutcome.Refused(failures, refusals, refusalCode);
        }

        return new CertificationAuthoritySubmissionOutcome.Submitted(result, configurationString);
    }
}
