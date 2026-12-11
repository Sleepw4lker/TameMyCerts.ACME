using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Tests.Auditing;

/// <summary>
/// One correlation identifier per request or background work item, following the asynchronous
/// flow and stamped on the Diagnostic Log through the standard logging scope.
/// </summary>
public sealed class CorrelationContextTests
{
    private readonly ScopeRecordingLogger _logger = new();

    private CorrelationContext Context => new(_logger);

    [Fact]
    public void Outside_any_scope_the_identifier_is_a_placeholder_so_that_the_column_is_never_empty()
    {
        Assert.Equal("-", Context.Current);
    }

    [Fact]
    public void A_scope_makes_its_identifier_current_and_restores_the_previous_one_on_disposal()
    {
        CorrelationContext context = Context;

        using (context.Begin("outer"))
        {
            Assert.Equal("outer", context.Current);

            using (context.Begin("inner"))
            {
                Assert.Equal("inner", context.Current);
            }

            Assert.Equal("outer", context.Current);
        }

        Assert.Equal("-", context.Current);
    }

    [Fact]
    public async Task The_identifier_follows_the_asynchronous_flow()
    {
        CorrelationContext context = Context;

        using (context.Begin("request-1"))
        {
            await Task.Yield();
            string seen = await Task.Run(() => context.Current);

            Assert.Equal("request-1", seen);
        }
    }

    [Fact]
    public void The_scope_stamps_the_Diagnostic_Log_with_the_identifier_under_a_fixed_property_name()
    {
        using (Context.Begin("request-1"))
        {
            Assert.Equal("request-1", Assert.Single(_logger.OpenScopes)["CorrelationId"]);
        }

        Assert.Empty(_logger.OpenScopes);
    }

    [Fact]
    public void A_logger_that_supports_no_scopes_is_tolerated()
    {
        CorrelationContext context = new(NullLogger<CorrelationContext>.Instance);

        using (context.Begin("request-1"))
        {
            Assert.Equal("request-1", context.Current);
        }
    }

    [Fact]
    public void A_logger_whose_scopes_are_nothing_is_tolerated_too()
    {
        CorrelationContext context = new(new ScopelessLogger());

        using (context.Begin("request-1"))
        {
            Assert.Equal("request-1", context.Current);
        }

        Assert.Equal("-", context.Current);
    }

    [Fact]
    public void Background_identifiers_are_short_hex_and_fresh_each_time()
    {
        string first = CorrelationContext.NewIdentifier();
        string second = CorrelationContext.NewIdentifier();

        Assert.Matches("^[0-9a-f]{16}$", first);
        Assert.NotEqual(first, second);
    }

    private sealed class ScopelessLogger : ILogger<CorrelationContext>
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => false;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
        }
    }

    private sealed class ScopeRecordingLogger : ILogger<CorrelationContext>
    {
        public List<Dictionary<string, object>> OpenScopes { get; } = [];

        public IDisposable BeginScope<TState>(TState state)
            where TState : notnull
        {
            var scope = ((IEnumerable<KeyValuePair<string, object>>)state).ToDictionary();
            OpenScopes.Add(scope);

            return new Closer(this, scope);
        }

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
        }

        private sealed class Closer(ScopeRecordingLogger logger, Dictionary<string, object> scope) : IDisposable
        {
            public void Dispose() => logger.OpenScopes.Remove(scope);
        }
    }
}
