namespace TameMyCerts.Acme.Persistence.Schema;

/// <summary>How a database's schema stands next to the binaries looking at it (ADR 0029).</summary>
public enum DatabaseSchemaStanding
{
    /// <summary>Every migration these binaries know is applied, and nothing else is.</summary>
    Current,

    /// <summary>No migration is applied: the database has never been provisioned.</summary>
    Absent,

    /// <summary>A migration these binaries know is not applied: the upgrade has not been run.</summary>
    Behind,

    /// <summary>A migration these binaries do not know is applied: the database was made by a later version.</summary>
    Ahead,
}

/// <summary>
/// The comparison between the migrations a build knows and the migrations a database carries, and
/// the sentence an administrator reads when they differ.
/// </summary>
/// <remarks>
/// <para>
/// ADR 0029: the schema changes at install time, under the installing administrator's credentials,
/// and never at runtime. That makes a mismatch a deployment error rather than something the ACME
/// Server can put right, so the only useful thing it can do is refuse to start and say which way
/// round the mismatch is — an upgrade that was not run and a downgrade that cannot be are
/// different problems with different answers.
/// </para>
/// <para>
/// Nothing here names the database or how to reach it: the message reaches the Diagnostic Log and
/// the entry the host writes for a failed start, and the connection string belongs in neither
/// (ADR 0009).
/// </para>
/// </remarks>
public sealed record DatabaseSchemaState(
    DatabaseSchemaStanding Standing,
    IReadOnlyList<string> Applied,
    IReadOnlyList<string> Missing,
    IReadOnlyList<string> Unrecognised)
{
    /// <summary>The verb the deployment tool is invoked with to put an absent or older schema right.</summary>
    public const string ProvisioningVerb = "provision-database";

    /// <summary>Compares what this build knows with what the database carries.</summary>
    /// <param name="known">The migrations these binaries were built with.</param>
    /// <param name="applied">The migrations the database records as applied, in any order.</param>
    public static DatabaseSchemaState Compare(IEnumerable<string> known, IEnumerable<string> applied)
    {
        HashSet<string> knownSet = [.. known];
        HashSet<string> appliedSet = [.. applied];

        string[] present = [.. appliedSet.Order(StringComparer.Ordinal)];
        string[] missing = [.. knownSet.Except(appliedSet).Order(StringComparer.Ordinal)];
        string[] unrecognised = [.. appliedSet.Except(knownSet).Order(StringComparer.Ordinal)];

        // A migration these binaries have never heard of settles it first, whatever else is
        // missing: they cannot know what it did, so they are not the build that puts it right.
        DatabaseSchemaStanding standing = unrecognised.Length > 0
            ? DatabaseSchemaStanding.Ahead
            : present.Length == 0
                ? DatabaseSchemaStanding.Absent
                : missing.Length > 0
                    ? DatabaseSchemaStanding.Behind
                    : DatabaseSchemaStanding.Current;

        return new DatabaseSchemaState(standing, present, missing, unrecognised);
    }

    /// <summary>Whether the database has exactly the migrations this build knows: the only state the ACME Server runs on.</summary>
    public bool IsCurrent => Standing is DatabaseSchemaStanding.Current;

    /// <summary>What an administrator is told, and what to do about it.</summary>
    public string Describe() => Standing switch
    {
        DatabaseSchemaStanding.Current =>
            $"The database's schema is current: all {Applied.Count} migrations this build knows are applied.",

        DatabaseSchemaStanding.Absent =>
            "The database has no ACME Server schema: no migration is applied to it. Run the installer, or apply the " +
            $"schema with the deployment tool's {ProvisioningVerb} verb as an administrator who may change the " +
            "database. The ACME Server never creates its own schema at runtime, because the identity it runs as " +
            "holds data access only.",

        DatabaseSchemaStanding.Behind =>
            $"The database's schema is older than these binaries: {Count(Missing, "is not applied to it", "are not applied to it")}. " +
            $"Stop the site and run the upgrade, or the deployment tool's {ProvisioningVerb} verb, as an administrator " +
            "who may change the database. The ACME Server never migrates at runtime: a schema change under a running " +
            "site, made by an identity that should not hold the rights for it, is not something to do quietly.",

        _ =>
            $"The database's schema is newer than these binaries: {Count(Unrecognised, "is applied to it", "are applied to it")}, " +
            "which this build knows nothing about. A downgrade is not supported, and is not a migration run backwards: " +
            "reinstall the version that made this schema, or restore the database from the backup taken before that " +
            "upgrade.",
    };

    private static string Count(IReadOnlyList<string> migrations, string singular, string plural) =>
        migrations.Count == 1
            ? $"migration {migrations[0]} {singular}"
            : $"{migrations.Count} migrations {plural}, the first being {migrations[0]}";
}
