using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Text.RegularExpressions;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// The committed resource library is what the Event Log service renders the provider's names from, so
/// it has to say what the committed manifest says. Its compiled event table and message table are read
/// here as the service reads them: each event's task, the task definition it points to, and the name
/// that task's message resolves to. A library compiled from another manifest than the committed one
/// shows here, not as a wrong Task Category in Event Viewer.
/// </summary>
public sealed partial class AuditChannelResourceLibraryTests
{
    private static readonly string s_directory = Path.Combine(WorkingTree.Root, "src", "TameMyCerts.Acme.Server", "AuditChannel");

    [GeneratedRegex(@"<task name=""(\w+)"" message=""\$\(string\.(\w+)\)"" value=""(\d+)""/>")]
    private static partial Regex ManifestTask();

    [Fact]
    public void Every_event_is_compiled_with_the_task_the_sink_writes_and_that_task_resolves_to_its_family_name()
    {
        string manifest = File.ReadAllText(Path.Combine(s_directory, AuditChannel.ManifestFileName));
        var manifestTasks = ManifestTask().Matches(manifest)
            .ToDictionary(match => int.Parse(match.Groups[3].Value, System.Globalization.CultureInfo.InvariantCulture), match => match.Groups[1].Value);
        var library = ResourceLibrary.Read(Path.Combine(s_directory, AuditChannel.ResourceLibraryFileName));

        Assert.NotEmpty(AuditChannelSchema.Events);
        List<string> mismatches = [];
        foreach (AuditChannelEvent declared in AuditChannelSchema.Events)
        {
            AuditEventDescriptor written = declared.Descriptor;
            string expected = $"{declared.Id} task {written.Task} {manifestTasks[written.Task]}";

            if (!library.Events.TryGetValue(declared.Id, out CompiledEvent? compiled))
            {
                mismatches.Add($"{expected}: not compiled");
                continue;
            }

            CompiledTask pointedTo = library.Tasks[compiled.TaskOffset];
            string actual = $"{declared.Id} task {compiled.Task} {library.Message(pointedTo.MessageId)}";
            if (pointedTo.Value != compiled.Task)
            {
                actual += $" (its definition points to task {pointedTo.Value})";
            }

            if (actual != expected)
            {
                mismatches.Add($"expected {expected}, compiled {actual}");
            }
        }

        Assert.Empty(mismatches);
    }

    [Fact]
    public void The_compiled_task_table_is_the_manifest_s()
    {
        string manifest = File.ReadAllText(Path.Combine(s_directory, AuditChannel.ManifestFileName));
        var library = ResourceLibrary.Read(Path.Combine(s_directory, AuditChannel.ResourceLibraryFileName));

        Assert.Equal(
            ManifestTask().Matches(manifest).Select(match => $"{match.Groups[3].Value} {match.Groups[1].Value}"),
            library.Tasks.Values.OrderBy(task => task.Offset).Select(task => $"{task.Value} {library.Message(task.MessageId)}"));
    }

    private sealed record CompiledEvent(int Id, int Task, int TaskOffset);

    private sealed record CompiledTask(int Offset, int Value, uint MessageId);

    /// <summary>
    /// The two resources of an Event Log resource library: WEVT_TEMPLATE, the compiled manifest, and the
    /// message table. The layouts are those mc.exe writes; only what the tests compare is read.
    /// </summary>
    private sealed class ResourceLibrary
    {
        private const int MessageTableType = 11;

        private readonly Dictionary<uint, string> _messages;

        private ResourceLibrary(Dictionary<int, CompiledEvent> events, Dictionary<int, CompiledTask> tasks, Dictionary<uint, string> messages)
        {
            Events = events;
            Tasks = tasks;
            _messages = messages;
        }

        public Dictionary<int, CompiledEvent> Events { get; }

        /// <summary>The task definitions by their offset in the template, which is how an event points to one.</summary>
        public Dictionary<int, CompiledTask> Tasks { get; }

        public string Message(uint id) => _messages.TryGetValue(id, out string? text) ? text : $"<no message 0x{id:x8}>";

        public static ResourceLibrary Read(string path)
        {
            byte[] image = File.ReadAllBytes(path);
            using PEReader reader = new(new MemoryStream(image));
            DirectoryEntry table = reader.PEHeaders.PEHeader!.ResourceTableDirectory;
            Assert.True(reader.PEHeaders.TryGetDirectoryOffset(table, out int start));
            ReadOnlySpan<byte> resources = image.AsSpan(start, table.Size);

            ReadOnlySpan<byte> template = Resource(resources, table.RelativeVirtualAddress, type => type == "WEVT_TEMPLATE");
            ReadOnlySpan<byte> messages = Resource(resources, table.RelativeVirtualAddress, type => type == $"#{MessageTableType}");

            (Dictionary<int, CompiledEvent> events, Dictionary<int, CompiledTask> tasks) = Template(template);
            return new ResourceLibrary(events, tasks, MessageTable(messages));
        }

        private static (Dictionary<int, CompiledEvent>, Dictionary<int, CompiledTask>) Template(ReadOnlySpan<byte> template)
        {
            // CRIM header, then the first provider's offset; the provider's WEVT header, then its elements.
            int provider = U32(template, 32);
            int elements = U32(template, provider + 12);
            Dictionary<int, CompiledEvent> events = [];
            Dictionary<int, CompiledTask> tasks = [];

            for (int index = 0; index < elements; index++)
            {
                int element = U32(template, provider + 20 + (8 * index));
                string signature = Encoding.ASCII.GetString(template.Slice(element, 4));
                int count = U32(template, element + 8);

                if (signature == "EVNT")
                {
                    for (int entry = element + 16; entry < element + 16 + (48 * count); entry += 48)
                    {
                        int id = BinaryPrimitives.ReadUInt16LittleEndian(template[entry..]);
                        events[id] = new CompiledEvent(id, BinaryPrimitives.ReadUInt16LittleEndian(template[(entry + 6)..]), U32(template, entry + 32));
                    }
                }
                else if (signature == "TASK")
                {
                    for (int entry = element + 12; entry < element + 12 + (28 * count); entry += 28)
                    {
                        tasks[entry] = new CompiledTask(entry, U32(template, entry), (uint)U32(template, entry + 4));
                    }
                }
            }

            return (events, tasks);
        }

        private static Dictionary<uint, string> MessageTable(ReadOnlySpan<byte> table)
        {
            Dictionary<uint, string> messages = [];
            int blocks = U32(table, 0);

            for (int block = 0; block < blocks; block++)
            {
                uint low = (uint)U32(table, 4 + (12 * block));
                uint high = (uint)U32(table, 8 + (12 * block));
                int entry = U32(table, 12 + (12 * block));

                for (uint id = low; id <= high; id++)
                {
                    int length = BinaryPrimitives.ReadUInt16LittleEndian(table[entry..]);
                    bool unicode = BinaryPrimitives.ReadUInt16LittleEndian(table[(entry + 2)..]) == 1;
                    ReadOnlySpan<byte> text = table.Slice(entry + 4, length - 4);
                    messages[id] = (unicode ? Encoding.Unicode.GetString(text) : Encoding.ASCII.GetString(text)).TrimEnd('\0', '\r', '\n');
                    entry += length;
                }
            }

            return messages;
        }

        /// <summary>The data of the first name and language of the resource type <paramref name="isType"/> picks.</summary>
        private static ReadOnlySpan<byte> Resource(ReadOnlySpan<byte> resources, int sectionAddress, Func<string, bool> isType)
        {
            foreach ((string type, int typeDirectory) in Entries(resources, 0))
            {
                if (!isType(type))
                {
                    continue;
                }

                int languages = Entries(resources, typeDirectory).First().Offset;
                int data = Entries(resources, languages).First().Offset;
                int address = U32(resources, data);
                int size = U32(resources, data + 4);
                return resources.Slice(address - sectionAddress, size);
            }

            throw new InvalidOperationException("The resource library has no such resource.");
        }

        /// <summary>The entries of a resource directory: a name (#id for a numbered one) and the offset each points to.</summary>
        private static List<(string Name, int Offset)> Entries(ReadOnlySpan<byte> resources, int directory)
        {
            int count = BinaryPrimitives.ReadUInt16LittleEndian(resources[(directory + 12)..]) +
                BinaryPrimitives.ReadUInt16LittleEndian(resources[(directory + 14)..]);
            List<(string, int)> entries = [];

            for (int entry = directory + 16; entry < directory + 16 + (8 * count); entry += 8)
            {
                uint name = (uint)U32(resources, entry);
                string text = (name & 0x80000000) == 0
                    ? $"#{name}"
                    : Encoding.Unicode.GetString(resources.Slice((int)(name & 0x7fffffff) + 2, 2 * BinaryPrimitives.ReadUInt16LittleEndian(resources[(int)(name & 0x7fffffff)..])));
                entries.Add((text, U32(resources, entry + 4) & 0x7fffffff));
            }

            return entries;
        }

        private static int U32(ReadOnlySpan<byte> bytes, int offset) => (int)BinaryPrimitives.ReadUInt32LittleEndian(bytes[offset..]);
    }
}
