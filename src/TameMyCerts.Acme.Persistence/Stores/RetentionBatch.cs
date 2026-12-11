using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// One batch of the oldest rows that are due, written as a range of the index they are due by:
/// what the retention sweep deletes (ADR 0021) and what the daily evaluation of certificates not
/// renewed settles (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// The obvious statement, ordered, limited and written, is not a range write on SQL Server: its
/// <c>DELETE TOP</c> and <c>UPDATE TOP</c> take no <c>ORDER BY</c>, so EF Core selects the batch's
/// keys in a subquery and writes the rows whose key is among them. The engine then joins that set
/// back to the table over the whole key index, a scan that on a large table took a table lock and
/// held every request writing to the table until the batch committed. Limited without an order,
/// the statement would take whichever of the due rows the plan reaches first.
/// </para>
/// <para>
/// So the batch is two statements. The first reads the age of the batch's last row, a seek of
/// that many keys along the index. The second writes every due row no older than that, with no
/// limit, a seek of the same range. The batch is the oldest due rows, whatever the plan: the
/// limit's rows, and every other row as old as the last of them. A batch is therefore larger than
/// its limit by the rows tied with its last one, which is accepted (ADR 0021). A row written by
/// another node in between leaves the batch short.
/// </para>
/// </remarks>
internal static class RetentionBatch
{
    /// <summary>
    /// The rows <paramref name="due"/> selects that are no older by <paramref name="age"/> than the
    /// <paramref name="limit"/>th oldest of them, ready for one statement to write: all of them
    /// when fewer are due.
    /// </summary>
    public static async Task<IQueryable<TRow>> OldestAsync<TRow, TAge>(
        this IQueryable<TRow> due,
        Expression<Func<TRow, TAge>> age,
        int limit,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        List<TAge> last = await due
            .OrderBy(age)
            .Skip(limit - 1)
            .Select(age)
            .Take(1)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        // Fewer due than the batch takes: all of them.
        return last.Count is 0 ? due : due.Where(NoOlderThan(age, last[0]));
    }

    /// <summary>
    /// Deletes the oldest of the rows <paramref name="due"/> selects by <paramref name="age"/>, as
    /// <see cref="OldestAsync"/> finds them, and returns how many went.
    /// </summary>
    public static async Task<int> DeleteOldestAsync<TRow, TAge>(
        this IQueryable<TRow> due,
        Expression<Func<TRow, TAge>> age,
        int limit,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IQueryable<TRow> batch = await due.OldestAsync(age, limit, cancellationToken).ConfigureAwait(false);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await batch.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// <c>row => age(row) &lt;= oldest</c>, with the age read from an object rather than written
    /// in as a constant, so that EF Core sends it as a parameter and the statement's plan is reused.
    /// </summary>
    private static Expression<Func<TRow, bool>> NoOlderThan<TRow, TAge>(Expression<Func<TRow, TAge>> age, TAge oldest) =>
        Expression.Lambda<Func<TRow, bool>>(
            Expression.LessThanOrEqual(
                age.Body,
                Expression.Property(Expression.Constant(new Boundary<TAge>(oldest)), nameof(Boundary<TAge>.Value))),
            age.Parameters);

    private sealed class Boundary<TAge>(TAge value)
    {
        public TAge Value { get; } = value;
    }
}
