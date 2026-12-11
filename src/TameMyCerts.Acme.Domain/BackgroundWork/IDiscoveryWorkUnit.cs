namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// A piece of background work that waits on a directory or on a Certification Authority — the
/// discovery refresh, the Connect-Only Probe and the Administration Probe — and so runs in the
/// discovery cycle, not the background cycle. Registered as this type only: a unit registered as
/// <see cref="IBackgroundWorkUnit"/> is run by the background cycle, which never waits on DCOM or LDAP.
/// </summary>
public interface IDiscoveryWorkUnit : IBackgroundWorkUnit
{
}
