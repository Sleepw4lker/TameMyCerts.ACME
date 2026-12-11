using System.Globalization;
using System.Resources;
using Microsoft.Data.SqlClient;

namespace TameMyCerts.Acme.Persistence.SqlServer;

/// <summary>
/// Tells a database that could not be reached, and one that is busy, from one that answered with an
/// error of its own.
/// </summary>
/// <remarks>
/// <para>
/// Unreachable and busy are both conditions of the environment, not defects: a request that fails on
/// either is answered 503 with <c>Retry-After</c>, and neither is reported as a defect. They differ in
/// what an administrator does about them: an unreachable database is a server, a network path or a
/// login to repair; a busy one is blocking, or more load than the connection pool or the instance
/// takes (ADR 0119).
/// </para>
/// <para>
/// Busy is a deadlock victim (1205), a lock request that timed out (1222), a command that ran past its
/// timeout (-2) and a connection pool with no connection free within the connect timeout. Under load
/// a command timeout is blocking far more often than an absent server, which is why -2 is busy and
/// not unreachable; a server that has gone away fails the next connection with one of the unreachable
/// numbers, and the background cycle's measurement reports it as Admin Event 6201 whatever the
/// requests saw.
/// </para>
/// </remarks>
public static class DatabaseFailure
{
    /// <summary>The SQL Server error number of a deadlock victim.</summary>
    public const int DeadlockVictim = 1205;

    /// <summary>The SQL Server error number of a lock request that exceeded the session's lock timeout.</summary>
    public const int LockRequestTimeout = 1222;

    /// <summary>The number SqlClient gives a command that ran past its command timeout.</summary>
    public const int CommandTimeout = -2;

    /// <summary>
    /// SQL Server error numbers that mean the server could not be reached or went away mid-call, as
    /// against one that answered with an error of its own: the client-side "could not open a
    /// connection" numbers (-1, 2, 40, 53, 64, 121, 233, 258, 10053, 10054, 10060, 10061), a database
    /// that is offline or being recovered (4060, 926), and the Azure SQL "try again" numbers (40197,
    /// 40501, 40613).
    /// </summary>
    private static readonly HashSet<int> s_unreachableNumbers =
    [
        -1, 2, 40, 53, 64, 121, 233, 258, 926, 4060, 10053, 10054, 10060, 10061, 40197, 40501, 40613,
    ];

    /// <summary>
    /// SqlClient's own messages, in every language it ships. The pool timeout is an
    /// <see cref="InvalidOperationException"/> with no number, told only by its message, which is
    /// written in the UI culture of the thread that opened the connection.
    /// </summary>
    private static readonly ResourceManager s_sqlClientMessages =
        new("Microsoft.Data.SqlClient.Resources.Strings", typeof(SqlConnection).Assembly);

    /// <summary>Whether the exception, or anything it wraps, is a database that could not be reached.</summary>
    public static bool IsUnreachable(Exception exception) =>
        Find(exception, current => current is SqlException sql && s_unreachableNumbers.Contains(sql.Number) ? sql.Message : null) is not null;

    /// <summary>Whether the exception, or anything it wraps, is a busy database.</summary>
    public static bool IsBusy(Exception exception) => BusyReason(exception) is not null;

    /// <summary>
    /// What made the database busy, in words for the Diagnostic Log and Admin Event 6206, when the
    /// exception or anything it wraps is a busy database; null otherwise.
    /// </summary>
    public static string? BusyReason(Exception exception) => Find(exception, ReasonOf);

    /// <summary>Whether the exception, or anything it wraps, is a statement chosen as a deadlock victim.</summary>
    public static bool IsDeadlockVictim(Exception exception) =>
        Find(exception, current => current is SqlException { Number: DeadlockVictim } ? current.Message : null) is not null;

    private static string? ReasonOf(Exception exception) => exception switch
    {
        SqlException { Number: DeadlockVictim } => "chosen as a deadlock victim (SQL Server error 1205)",
        SqlException { Number: LockRequestTimeout } => "a lock request timed out (SQL Server error 1222)",
        SqlException { Number: CommandTimeout } => "a command ran past its command timeout",
        InvalidOperationException when IsPoolTimeout(exception.Message) => "no connection of the pool came free within the connect timeout",
        _ => null,
    };

    /// <summary>Whether the message is SqlClient's pool timeout, in the current UI language or in English.</summary>
    private static bool IsPoolTimeout(string message) =>
        string.Equals(message, PoolTimeoutMessage(CultureInfo.CurrentUICulture), StringComparison.Ordinal)
        || string.Equals(message, PoolTimeoutMessage(CultureInfo.InvariantCulture), StringComparison.Ordinal);

    private static string? PoolTimeoutMessage(CultureInfo culture) => s_sqlClientMessages.GetString("ADP_PooledOpenTimeout", culture);

    /// <summary>
    /// What the test finds in the exception, in what it wraps, or in any exception an aggregate along
    /// the way holds; null when it finds nothing.
    /// </summary>
    private static string? Find(Exception exception, Func<Exception, string?> test) =>
        test(exception)
        ?? (exception is AggregateException aggregate
            ? aggregate.InnerExceptions.Select(inner => Find(inner, test)).FirstOrDefault(found => found is not null)
            : exception.InnerException is Exception inner ? Find(inner, test) : null);
}
