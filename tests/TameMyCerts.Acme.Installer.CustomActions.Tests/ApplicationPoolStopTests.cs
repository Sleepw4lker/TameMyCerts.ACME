namespace TameMyCerts.Acme.Installer.CustomActions.Tests;

/// <summary>
/// The package stops the ACME Server's application pool, and waits for its worker to exit, before
/// the Windows Installer looks for files in use, so that neither a files-in-use prompt nor Restart
/// Manager ever meets the worker (issue 1350).
/// </summary>
public sealed class ApplicationPoolStopTests
{
    private const string Pool = "TameMyCerts ACME Server";

    [Fact]
    public void A_running_pool_is_stopped_and_its_worker_waited_for_until_it_has_exited()
    {
        var host = new FakeHost { Listed = "WP \"3577\" (applicationPool:TameMyCerts ACME Server)\r\n" };
        host.RunningFor[3577] = 3;

        ApplicationPoolStopOutcome outcome = ApplicationPoolStop.Run(Pool, host, ApplicationPoolStop.WaitLimit);

        Assert.True(outcome.Stopped);
        Assert.Equal(
            [
                "list wp /apppool.name:\"TameMyCerts ACME Server\"",
                "stop apppool /apppool.name:\"TameMyCerts ACME Server\"",
            ],
            host.Commands);
        Assert.Equal(3, host.Pauses);
        Assert.Equal(
            [
                "The application pool \"TameMyCerts ACME Server\" was stopped.",
                "Its worker processes have exited (3577), after 0.75 s.",
            ],
            outcome.Log);
    }

    [Fact]
    public void The_workers_are_listed_before_the_stop_and_every_one_of_them_is_waited_for()
    {
        // An overlapped recycle leaves two workers for a moment.
        var host = new FakeHost { Listed = "WP \"10\" (applicationPool:A)\nWP \"11\" (applicationPool:A)\n" };
        host.RunningFor[10] = 1;
        host.RunningFor[11] = 2;

        ApplicationPoolStopOutcome outcome = ApplicationPoolStop.Run(Pool, host, ApplicationPoolStop.WaitLimit);

        Assert.True(outcome.Stopped);
        Assert.Equal(2, host.Pauses);
        Assert.Equal("Its worker processes have exited (10, 11), after 0.5 s.", outcome.Log[1]);
    }

    [Fact]
    public void A_worker_that_has_already_exited_when_the_stop_returns_is_not_waited_for()
    {
        var host = new FakeHost { Listed = "WP \"3577\" (applicationPool:TameMyCerts ACME Server)" };

        ApplicationPoolStopOutcome outcome = ApplicationPoolStop.Run(Pool, host, ApplicationPoolStop.WaitLimit);

        Assert.Equal(0, host.Pauses);
        Assert.Equal("Its worker processes have exited (3577), after 0 s.", outcome.Log[1]);
    }

    [Fact]
    public void A_worker_still_running_at_the_limit_is_logged_and_the_installation_goes_on()
    {
        var host = new FakeHost { Listed = "WP \"3577\" (applicationPool:TameMyCerts ACME Server)" };
        host.RunningFor[3577] = int.MaxValue;

        ApplicationPoolStopOutcome outcome = ApplicationPoolStop.Run(Pool, host, TimeSpan.FromSeconds(1));

        Assert.True(outcome.Stopped);
        Assert.Equal(4, host.Pauses);
        Assert.Equal(
            "Its worker processes were still running after 1 s (3577); " +
            "the Windows Installer will find them holding files in use.",
            outcome.Log[1]);
    }

    [Fact]
    public void A_stopped_pool_with_no_worker_listed_is_stopped_and_nothing_is_waited_for()
    {
        var host = new FakeHost { Listed = "" };

        ApplicationPoolStopOutcome outcome = ApplicationPoolStop.Run(Pool, host, ApplicationPoolStop.WaitLimit);

        Assert.True(outcome.Stopped);
        Assert.Equal(0, host.Pauses);
        Assert.Equal("IIS listed no worker process of it.", outcome.Log[1]);
    }

    [Fact]
    public void A_pool_appcmd_does_not_stop_is_not_counted_as_stopped_by_this_run_and_nothing_is_waited_for()
    {
        // Already stopped, not there (a first installation), or the tool refused an unelevated caller.
        var host = new FakeHost
        {
            Listed = "WP \"3577\" (applicationPool:TameMyCerts ACME Server)",
            Stop = new AppcmdOutput(1183, "ERROR ( message:Application pool is already stopped. )\r\n"),
        };
        host.RunningFor[3577] = int.MaxValue;

        ApplicationPoolStopOutcome outcome = ApplicationPoolStop.Run(Pool, host, ApplicationPoolStop.WaitLimit);

        Assert.False(outcome.Stopped);
        Assert.Equal(0, host.Pauses);
        Assert.Equal(
            [
                "The application pool \"TameMyCerts ACME Server\" was not stopped by this run: appcmd ended with " +
                "1183 (ERROR ( message:Application pool is already stopped. ))."
            ],
            outcome.Log);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void No_pool_named_stops_nothing(string? pool)
    {
        var host = new FakeHost { Listed = "WP \"1\" (applicationPool:Other)" };

        ApplicationPoolStopOutcome outcome = ApplicationPoolStop.Run(pool!, host, ApplicationPoolStop.WaitLimit);

        Assert.False(outcome.Stopped);
        Assert.Empty(host.Commands);
        Assert.Equal(["No application pool is named, so none was stopped."], outcome.Log);
    }

    [Fact]
    public void The_worker_processes_are_read_from_what_appcmd_lists_and_nothing_else()
    {
        const string output = """
            WP "3577" (applicationPool:TameMyCerts ACME Server)
              WP "42" (applicationPool:TameMyCerts ACME Server)
            ERROR ( message:Cannot find WP object. )
            WP "" (applicationPool:Empty)
            WP "x1" (applicationPool:NotANumber)
            WP "-5" (applicationPool:Signed)
            WP "7 (applicationPool:Unterminated)
            SITE "3578" (id:1)
            WP
            """;

        Assert.Equal([3577, 42], ApplicationPoolStop.ParseWorkerProcesses(output));
    }

    [Fact]
    public void Nothing_listed_is_no_worker()
    {
        Assert.Empty(ApplicationPoolStop.ParseWorkerProcesses(""));
    }

    [Fact]
    public void The_wait_covers_the_time_IIS_gives_a_worker_before_it_ends_it()
    {
        // processModel.shutdownTimeLimit defaults to 90 s; the package does not change it.
        Assert.True(ApplicationPoolStop.WaitLimit > TimeSpan.FromSeconds(90));
    }

    private sealed class FakeHost : IApplicationPoolHost
    {
        public string Listed { get; init; } = "";

        public AppcmdOutput Stop { get; init; } = new(0, "\"TameMyCerts ACME Server\" successfully stopped\r\n");

        // How many more looks each worker survives; a worker not named here has exited.
        public Dictionary<int, int> RunningFor { get; } = [];

        public List<string> Commands { get; } = [];

        public int Pauses { get; private set; }

        public AppcmdOutput RunAppcmd(string arguments)
        {
            Commands.Add(arguments);
            return arguments.StartsWith("list wp ", StringComparison.Ordinal) ? new AppcmdOutput(0, Listed) : Stop;
        }

        public bool IsWorkerProcessRunning(int processId)
        {
            if (!RunningFor.TryGetValue(processId, out int looks) || looks == 0)
            {
                return false;
            }

            RunningFor[processId] = looks == int.MaxValue ? looks : looks - 1;
            return true;
        }

        public void Pause(TimeSpan interval) => Pauses++;
    }
}
