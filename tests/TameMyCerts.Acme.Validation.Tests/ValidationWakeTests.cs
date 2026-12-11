namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>A wake is a flag, not a count: a burst of answers costs the Validation engine one look at its queue.</summary>
public sealed class ValidationWakeTests
{
    [Fact]
    public async Task A_wake_while_one_is_waiting_is_absorbed()
    {
        using ValidationWake wake = new();
        wake.Wake();
        wake.Wake();

        await wake.WaitAsync(TestContext.Current.CancellationToken);

        Assert.False(wake.WaitAsync(TestContext.Current.CancellationToken).IsCompleted);
    }
}
