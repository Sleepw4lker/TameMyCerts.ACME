namespace TameMyCerts.Acme.Persistence.Capacity;

/// <summary>
/// How much of the database's data files is in use, and how much they have been allowed to grow
/// to, in bytes. The transaction log is not in either: the Express edition's size limit does not
/// count it, and it is bounded separately (ADR 0021).
/// </summary>
/// <param name="UsedBytes">
/// The space rows and indexes occupy. What the limit is measured against: a file that has grown
/// and been emptied by the retention sweep has room in it, and a percentage of the file's size
/// would say otherwise for good.
/// </param>
/// <param name="AllocatedBytes">The size of the data files on disk, which only ever grows.</param>
public sealed record DatabaseSize(long UsedBytes, long AllocatedBytes);
