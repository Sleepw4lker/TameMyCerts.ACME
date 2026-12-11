namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Fails the start when the request pipeline cannot be built, instead of letting the hosting layer
/// answer every request with its startup error page, which in the <c>Development</c> environment,
/// or with detailed errors on, carries the exception's text and stack frames.
/// </summary>
/// <remarks>
/// <para>
/// Hosting under IIS has the hosting layer capture a failed pipeline build, and it sets that after
/// the command line and the environment have been read, so nothing the entry point sets can turn
/// it off. The capture only sees what escapes the startup filters and the build, so this filter,
/// first in the chain, builds the rest of the pipeline itself and lets nothing escape: the failure
/// goes to the Diagnostic Log as Critical, and the pipeline left behind answers a bare 500 until
/// the host has stopped.
/// </para>
/// <para>
/// The start then fails once every hosted service has started, which ends the process; under IIS
/// the ASP.NET Core Module answers with its bare 500.30, with its own startup page turned off in
/// <c>web.config</c>. A host left up that could do nothing would hide the failure from monitoring.
/// </para>
/// </remarks>
public sealed partial class PipelineBuildGuard(StartupRefusal startupRefusal, ILogger<PipelineBuildGuard> logger) : IStartupFilter, IHostedLifecycleService
{
    private Exception? _failure;

    /// <summary>
    /// Builds the rest of the pipeline on a builder of its own, so that a failure while it is
    /// configured or while its middleware is constructed is caught here, and runs what was built.
    /// </summary>
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        RequestDelegate pipeline;

        try
        {
            IApplicationBuilder rest = app.New();
            next(rest);
            pipeline = rest.Build();
        }
        catch (Exception exception)
        {
            Log.PipelineFailedToBuild(logger, exception);
            startupRefusal.Report(StartupRefusalCause.PipelineNotBuilt, exception.Message);
            _failure = exception;
            pipeline = AnswerBare500;
        }

        app.Run(pipeline);
    };

    /// <summary>Fails the start if the pipeline could not be built.</summary>
    public Task StartedAsync(CancellationToken cancellationToken) =>
        _failure is null
            ? Task.CompletedTask
            : throw new InvalidOperationException(
                "The request pipeline could not be built, so the ACME Server does not start. The Diagnostic Log has the details.",
                _failure);

    /// <inheritdoc/>
    public Task StartingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public Task StoppingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>What a request gets between a failed build and the host's stop: the status alone.</summary>
    private static Task AnswerBare500(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status500InternalServerError;

        return Task.CompletedTask;
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Critical,
            Message = "The request pipeline could not be built, so the ACME Server does not start.")]
        public static partial void PipelineFailedToBuild(ILogger logger, Exception exception);
    }
}
