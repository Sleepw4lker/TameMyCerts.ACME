using TameMyCerts.Acme.DirectoryServices.Ports;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Fakes;

internal sealed class FakeActiveDirectoryReader : IActiveDirectoryReader
{
    public List<EnrollmentServiceEntry> EnrollmentServices { get; } = [];

    public List<CertificateTemplateEntry> CertificateTemplates { get; } = [];

    /// <summary>Set to make the next read fail, the way an unreachable domain controller would.</summary>
    public Exception? Failure { get; set; }

    /// <summary>Who the directory says the bind is; null when it could not say, as the default read leaves it.</summary>
    public DirectoryPrincipal? EnrollmentIdentity { get; set; }

    /// <summary>Why the directory could not say, when it could not.</summary>
    public string? EnrollmentIdentityUnresolved { get; set; }

    /// <summary>The objects of the OID container the read returns.</summary>
    public List<EnterpriseOidEntry> EnterpriseOids { get; } = [];

    /// <summary>Set to return a snapshot with no OID container at all (null), as a snapshot built before the container was read has.</summary>
    public bool OmitEnterpriseOids { get; set; }

    /// <summary>
    /// Runs while a read is in flight, before the directory answers: a task that does not complete
    /// is a domain controller that accepted the connection and never answers the bind.
    /// </summary>
    public Func<Task>? WhileReading { get; set; }

    private int _reads;

    /// <summary>How many reads were made.</summary>
    public int Reads => Volatile.Read(ref _reads);

    public Task<ActiveDirectorySnapshot> ReadAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _reads);

        return WhileReading is null ? Answer() : AfterAsync(WhileReading());
    }

    private async Task<ActiveDirectorySnapshot> AfterAsync(Task first)
    {
        await first;

        return await Answer();
    }

    private Task<ActiveDirectorySnapshot> Answer()
    {
        if (Failure is not null)
        {
            return Task.FromException<ActiveDirectorySnapshot>(Failure);
        }

        return Task.FromResult(new ActiveDirectorySnapshot(
            [.. EnrollmentServices],
            [.. CertificateTemplates],
            EnrollmentIdentity,
            EnrollmentIdentityUnresolved,
            OmitEnterpriseOids ? null : [.. EnterpriseOids]));
    }
}
