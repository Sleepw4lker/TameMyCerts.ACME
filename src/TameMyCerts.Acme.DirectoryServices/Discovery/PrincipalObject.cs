using System.Security.Principal;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>A security principal's object as the directory returns it.</summary>
/// <param name="ObjectSid">Its <c>objectSid</c>, or null when the entry carries none.</param>
/// <param name="TokenGroups">Its <c>tokenGroups</c>: every group it belongs to, transitively.</param>
public sealed record PrincipalObject(SecurityIdentifier? ObjectSid, IReadOnlyList<SecurityIdentifier> TokenGroups);
