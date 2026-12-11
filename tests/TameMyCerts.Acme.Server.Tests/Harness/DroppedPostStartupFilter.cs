using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

namespace TameMyCerts.Acme.Server.Tests.Harness;

/// <summary>
/// Makes every in-memory POST one whose client dropped it, as
/// <see cref="AcmeServerHarness.PostBodyFailure"/> and <see cref="AcmeServerHarness.PostsAborted"/>
/// say: a body that fails after its first bytes with what the server's body throws then, and a
/// <c>RequestAborted</c> that has fired. The test server's own body and token cannot be made to do
/// either on cue. Only POSTs, so that the nonce a client fetches first is still served.
/// </summary>
public sealed class DroppedPostStartupFilter(AcmeServerHarness harness) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (context, pipeline) =>
        {
            if (HttpMethods.IsPost(context.Request.Method))
            {
                if (harness.PostBodyFailure is { } failure)
                {
                    context.Request.Body = new CutOffBody(failure);
                }

                if (harness.PostsAborted)
                {
                    context.RequestAborted = new CancellationToken(canceled: true);
                }
            }

            await pipeline(context);
        });

        next(app);
    };

    /// <summary>A body that gives its first bytes, then throws what it was given on every later read.</summary>
    private sealed class CutOffBody(Exception failure) : Stream
    {
        private bool _started;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (_started)
            {
                throw failure;
            }

            _started = true;
            buffer[0] = (byte)'{';

            return 1;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Read(buffer.Span));

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
