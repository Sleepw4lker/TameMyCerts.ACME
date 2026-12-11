namespace TameMyCerts.Acme.Validation;

/// <summary>What <see cref="OutboundHttpPolicy.ReadBodyAsync"/> read of a response body.</summary>
/// <param name="Text">The body, up to <see cref="OutboundHttpPolicy.MaximumResponseBytes"/>.</param>
/// <param name="Oversized">The body went on past the cap, and the rest was not read.</param>
public sealed record OutboundHttpBody(string Text, bool Oversized);
