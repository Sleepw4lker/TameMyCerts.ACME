using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Server.Endpoints;
using TameMyCerts.Acme.Server.Protocol;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>
/// Resolves the Profile a newOrder names (draft-ietf-acme-profiles) to the Certificate Template
/// the Order is placed for, before anything else about the Order is judged, so that a client
/// pointed at a Certificate Template that cannot be served is refused before it orders. A
/// Certificate Template that exists but is not Servable is answered in the words for a name
/// nothing carries (ADR 0086); what stops it is for the administrator, in the Readiness Report
/// and in the Diagnostic Log line written here.
/// </summary>
public sealed partial class NamedProfile(ProfileCatalog profiles, ILoggerFactory loggerFactory)
{
    /// <summary>
    /// The Certificate Template the named Profile is, or the problem document that refuses the
    /// name. Neither when the Order names none, whose template is chosen at finalization, when
    /// the key is known (ADR 0050).
    /// </summary>
    /// <param name="profileName">The Profile the Order names, as the newOrder request read it, or null.</param>
    /// <param name="account">The Account placing the Order, which the log line of a refused name names.</param>
    public (AcmeProblem? Refusal, CertificateTemplate? Template) Resolve(string? profileName, Account account)
    {
        if (profileName is null)
        {
            return (null, null);
        }

        ProfileResolution profile = profiles.Resolve(profileName);

        if (!profile.IsKnown)
        {
            return (ProfileProblems.Unknown(profileName), null);
        }

        if (!profile.IsServable)
        {
            // Answered as a name nothing carries (ADR 0086); what stops the template is for the
            // administrator, in the Readiness Report and in this line.
            string defect = ProfileProblems.Describe(profile.Defect!.Value, profile.Template.Name, profile.Template.Key.StatedAlgorithm);
            string named = ProblemDetail.Echo(profileName);
            string accountId = account.Id;

            // The category is the one this line has always been written under, before Profile
            // resolution had a class of its own, so that a log filter set for it keeps matching.
            ILogger logger = loggerFactory.CreateLogger(typeof(AcmeEndpoints));
            Log.ProfileRefused(
                logger,
                named,
                profile.Template.Name,
                defect,
                accountId);

            return (ProfileProblems.Unknown(profileName), null);
        }

        return (null, profile.Template);
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "newOrder named profile {Profile}, which is Certificate Template {CertificateTemplate} and is not Servable; " +
                "the client was answered as for a name nothing carries (Account {AccountId}, Order none). {Defect}")]
        public static partial void ProfileRefused(
            ILogger logger,
            string profile,
            string certificateTemplate,
            string defect,
            string accountId);
    }
}
