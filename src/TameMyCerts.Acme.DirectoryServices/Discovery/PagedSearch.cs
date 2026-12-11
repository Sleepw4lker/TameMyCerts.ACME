namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// Follows the cookie of the LDAP paged results control (RFC 2696) from the first page to the last,
/// so a container search returns every entry however many there are.
/// </summary>
/// <remarks>
/// <para>
/// Active Directory refuses an unpaged search that would return more entries than its
/// <c>MaxPageSize</c> LDAP policy (1000 by default) with sizeLimitExceeded. A forest with more
/// Certificate Templates than that, or with the policy lowered below the count, would otherwise fail
/// every discovery read. ADSI pages by default, so this is how a Microsoft LDAP consumer behaves.
/// </para>
/// <para>
/// The adapter sends the requests; the loop lives here so that it is tested (ADR 0010). The first
/// request carries an empty cookie, and every later one the cookie the previous page returned. An
/// empty cookie, or no paged results control in the response at all, ends the search.
/// </para>
/// </remarks>
public static class PagedSearch
{
    /// <summary>
    /// The page size asked for: below any sane <c>MaxPageSize</c>, so the directory never shortens
    /// a page on its own.
    /// </summary>
    public const int PageSize = 500;

    /// <summary>Reads every page and returns their entries in the order the pages arrived.</summary>
    /// <typeparam name="TEntry">One entry of a page.</typeparam>
    /// <param name="readPage">
    /// Sends the search with the given cookie and returns that page's entries and the cookie of the
    /// response's paged results control, or null when the response carries none.
    /// </param>
    public static IReadOnlyList<TEntry> ReadAll<TEntry>(Func<byte[], (IEnumerable<TEntry> Entries, byte[]? Cookie)> readPage)
    {
        List<TEntry> entries = [];
        byte[] cookie = [];

        do
        {
            (IEnumerable<TEntry> page, byte[]? next) = readPage(cookie);
            entries.AddRange(page);
            cookie = next ?? [];
        }
        while (cookie.Length > 0);

        return entries;
    }
}
