namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>Why the ACME Server refused to start: the <c>Cause</c> of Admin Event 6303.</summary>
public enum StartupRefusalCause
{
    /// <summary>The database carries a schema other than the one these binaries were built for (ADR 0029).</summary>
    DatabaseSchemaMismatch,

    /// <summary>A setting was refused by its validation.</summary>
    SettingRefused,

    /// <summary>The request pipeline could not be built.</summary>
    PipelineNotBuilt,
}
