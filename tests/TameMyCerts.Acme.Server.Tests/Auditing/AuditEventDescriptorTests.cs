using System.Diagnostics.Tracing;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// What each Audit Event is written with (ADR 0027): the descriptor the sink hands Event Tracing for
/// Windows. Its keyword is the channel's bit and the family's and nothing else, which is what a
/// collector sees in <c>System/Keywords</c>; it is built from the same attributes the manifest is
/// generated from, and held here to what the runtime itself would have written for them.
/// </summary>
public sealed partial class AuditEventDescriptorTests
{
    private const ulong ChannelBit = 0x8000000000000000UL;

    private const ulong AdminChannelBit = 0x4000000000000000UL;

    // Session0 to Session3, the bits EventSource sets on every event it writes.
    private const ulong SessionBits = 0xF00000000000UL;

    [GeneratedRegex(@"<channel chid=""(\w+)"" name=""[^""]+"" value=""(\d+)""")]
    private static partial Regex ChannelValue();

    [Fact]
    public void The_descriptor_is_the_sixteen_bytes_of_an_EVENT_DESCRIPTOR()
    {
        AuditEventDescriptor[] issued = [new(2000, 1, 17, 4, 0, 2, 0x8000000000000002UL)];

        Assert.Equal(16, Marshal.SizeOf<AuditEventDescriptor>());
        Assert.Equal(
            [
                0xD0, 0x07, // Id
                0x01,       // Version
                0x11,       // Channel
                0x04,       // Level
                0x00,       // Opcode
                0x02, 0x00, // Task
                0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, // Keyword
            ],
            MemoryMarshal.AsBytes<AuditEventDescriptor>(issued).ToArray());
    }

    [Fact]
    public void Every_events_keyword_is_exactly_the_channel_bit_and_its_family()
    {
        foreach (AuditChannelEvent declared in AuditChannelSchema.Events)
        {
            // 1xxx is bit 0, 2xxx bit 1, and so on to 5xxx; the Admin Events' areas 60xx to 66xx follow, bit 5 to bit 11.
            bool admin = declared.Channel == EventChannel.Admin;
            ulong family = 1UL << (admin ? 5 + ((declared.Id / 100) - 60) : (declared.Id / 1000) - 1);

            Assert.Equal((admin ? AdminChannelBit : ChannelBit) | family, declared.Descriptor.Keyword);
            Assert.Equal(0UL, declared.Descriptor.Keyword & SessionBits);
        }
    }

    [Fact]
    public void Every_event_is_described_by_its_identifier_version_level_task_and_the_manifests_channel()
    {
        string manifest = File.ReadAllText(Path.Combine(WorkingTree.Root, "src", "TameMyCerts.Acme.Server", "AuditChannel", AuditChannel.ManifestFileName));
        var channels = ChannelValue().Matches(manifest).ToDictionary(
            match => match.Groups[1].Value,
            match => byte.Parse(match.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture));

        foreach (AuditChannelEvent declared in AuditChannelSchema.Events)
        {
            Assert.Equal((ushort)declared.Id, declared.Descriptor.Id);
            Assert.Equal(declared.Version, declared.Descriptor.Version);
            Assert.Equal(channels[declared.Channel.ToString()], declared.Descriptor.Channel);
            Assert.Equal((byte)declared.Level, declared.Descriptor.Level);
            Assert.Equal((byte)0, declared.Descriptor.Opcode);
            Assert.Equal((ushort)(declared.Id >= AdminEvents.FirstId ? declared.Id / 100 : declared.Id / 1000), declared.Descriptor.Task);
        }
    }

    [Fact]
    public void The_channel_keyword_bits_are_the_ones_the_runtime_gives_the_provider_s_two_channels()
    {
        string marker = Guid.NewGuid().ToString("N");
        using Capture capture = new(SharedAuditEventSource.Instance);

        Invoke(AuditChannelSchema.In(EventChannel.Operational)[0].Name, marker);
        Invoke(AuditChannelSchema.In(EventChannel.Admin)[0].Name, marker);

        IReadOnlyList<EventWrittenEventArgs> written = capture.Mine(marker);
        Assert.Equal(2, written.Count);
        Assert.Equal(ChannelBit, (ulong)written[0].Keywords & (ChannelBit | AdminChannelBit));
        Assert.Equal(AdminChannelBit, (ulong)written[1].Keywords & (ChannelBit | AdminChannelBit));
        Assert.Equal(ChannelBit, AuditChannelSchema.OperationalChannelKeyword);
        Assert.Equal(AdminChannelBit, AuditChannelSchema.AdminChannelKeyword);
    }

    [Fact]
    public void Every_event_is_described_as_the_runtime_would_write_it_less_the_session_bits()
    {
        // The runtime is the reference for what the manifest means: it writes each event from the
        // same attributes. What it adds on top, the four session bits, is what we leave off.
        string marker = Guid.NewGuid().ToString("N");
        using Capture capture = new(SharedAuditEventSource.Instance);

        foreach (AuditChannelEvent declared in AuditChannelSchema.Events)
        {
            Invoke(declared.Name, marker);
        }

        IReadOnlyList<EventWrittenEventArgs> written = capture.Mine(marker);
        Assert.Equal(AuditChannelSchema.Events.Select(declared => declared.Id), written.Select(received => received.EventId));

        for (int index = 0; index < written.Count; index++)
        {
            AuditChannelEvent declared = AuditChannelSchema.Events[index];
            EventWrittenEventArgs received = written[index];

            Assert.Equal(SessionBits, (ulong)received.Keywords & SessionBits);
            Assert.Equal(declared.Descriptor.Keyword, (ulong)received.Keywords & ~SessionBits);
            Assert.Equal(declared.Descriptor.Version, received.Version);
            Assert.Equal(declared.Descriptor.Level, (byte)received.Level);
            Assert.Equal(declared.Descriptor.Task, (ushort)received.Task);
            Assert.Equal(declared.Descriptor.Opcode, (byte)received.Opcode);
            Assert.Equal(declared.Channel, received.Channel);
            Assert.Equal(declared.FieldNames, received.PayloadNames);
            Assert.Equal(declared.FieldTypes, received.Payload!.Select(value => value!.GetType()));
        }
    }

    private static void Invoke(string name, string marker)
    {
        MethodInfo method = typeof(AuditEventSource).GetMethod(name)!;
        object[] arguments = [.. method.GetParameters().Select((parameter, index) =>
            index == 0 ? marker
            : parameter.ParameterType == typeof(int) ? 7
            : parameter.ParameterType == typeof(long) ? 8L
            : parameter.ParameterType == typeof(double) ? 9.5
            : (object)"x")];

        method.Invoke(SharedAuditEventSource.Instance, arguments);
    }

    private sealed class Capture : EventListener
    {
        private readonly List<EventWrittenEventArgs> _received = [];
        private readonly EventSource _source;

        public Capture(EventSource source)
        {
            _source = source;
            EnableEvents(source, EventLevel.Verbose);
        }

        public IReadOnlyList<EventWrittenEventArgs> Mine(string marker)
        {
            lock (_received)
            {
                return [.. _received.Where(received => Equals(received.Payload?[0], marker))];
            }
        }

        public override void Dispose()
        {
            DisableEvents(_source);
            base.Dispose();
        }

        protected override void OnEventWritten(EventWrittenEventArgs eventData)
        {
            lock (_received)
            {
                _received.Add(eventData);
            }
        }
    }
}
