using TameMyCerts.Acme.DirectoryServices.Discovery;

namespace TameMyCerts.Acme.DirectoryServices.Tests.Discovery;

/// <summary>
/// A container search follows the paged results cookie to the last page, so a forest with more
/// Certificate Templates than the domain controller's <c>MaxPageSize</c> is read whole instead of
/// failing the discovery read with sizeLimitExceeded.
/// </summary>
public sealed class PagedSearchTests
{
    [Fact]
    public void Every_page_is_read_in_turn_with_the_cookie_of_the_page_before_and_all_entries_are_returned_in_order()
    {
        Queue<(IEnumerable<string>, byte[]?)> pages = new(
        [
            (["Template1", "Template2"], [1]),
            (["Template3", "Template4"], [2, 2]),
            (["Template5"], []),
        ]);
        List<byte[]> cookiesSent = [];

        IReadOnlyList<string> entries = PagedSearch.ReadAll(cookie =>
        {
            cookiesSent.Add(cookie);
            return pages.Dequeue();
        });

        Assert.Equal(["Template1", "Template2", "Template3", "Template4", "Template5"], entries);
        Assert.Equal([[], [1], [2, 2]], cookiesSent);
    }

    [Fact]
    public void A_first_page_with_an_empty_cookie_is_the_only_page()
    {
        int requests = 0;

        IReadOnlyList<string> entries = PagedSearch.ReadAll<string>(cookie =>
        {
            requests++;
            Assert.Empty(cookie);
            return (["Template1"], []);
        });

        Assert.Equal(["Template1"], entries);
        Assert.Equal(1, requests);
    }

    [Fact]
    public void A_response_without_a_paged_results_control_ends_the_search()
    {
        int requests = 0;

        IReadOnlyList<string> entries = PagedSearch.ReadAll<string>(_ =>
        {
            requests++;
            return (["Template1"], null);
        });

        Assert.Equal(["Template1"], entries);
        Assert.Equal(1, requests);
    }

    [Fact]
    public void An_empty_page_that_carries_a_cookie_does_not_end_the_search()
    {
        Queue<(IEnumerable<string>, byte[]?)> pages = new(
        [
            ([], [7]),
            (["Template1"], []),
        ]);

        IReadOnlyList<string> entries = PagedSearch.ReadAll(_ => pages.Dequeue());

        Assert.Equal(["Template1"], entries);
        Assert.Empty(pages);
    }

    [Fact]
    public void The_page_size_asked_for_is_below_the_default_MaxPageSize_of_Active_Directory()
    {
        Assert.Equal(500, PagedSearch.PageSize);
    }
}
