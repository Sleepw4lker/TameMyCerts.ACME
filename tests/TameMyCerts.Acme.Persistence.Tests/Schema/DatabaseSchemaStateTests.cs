using TameMyCerts.Acme.Persistence.Schema;

namespace TameMyCerts.Acme.Persistence.Tests.Schema;

/// <summary>
/// What the database's schema is next to what the running binaries were built for (ADR 0029).
/// The comparison is the whole decision: the ACME Server refuses to start unless it is current,
/// and what it says is the only thing an administrator has to go on.
/// </summary>
public sealed class DatabaseSchemaStateTests
{
    private const string First = "20260101000000_FakeFirstMigration";
    private const string Second = "20270101000000_SomethingLater";
    private const string Third = "20270301000000_SomethingLaterStill";

    [Fact]
    public void A_database_carrying_every_migration_the_binaries_know_is_current()
    {
        var state = DatabaseSchemaState.Compare([First, Second], [First, Second]);

        Assert.Equal(DatabaseSchemaStanding.Current, state.Standing);
        Assert.True(state.IsCurrent);
        Assert.Empty(state.Missing);
        Assert.Empty(state.Unrecognised);
    }

    [Fact]
    public void The_order_they_come_back_in_does_not_decide_it()
    {
        // The applied set is read from a table; nothing promises an order, and the question is
        // which migrations are there rather than what sequence they were applied in.
        var state = DatabaseSchemaState.Compare([First, Second], [Second, First]);

        Assert.True(state.IsCurrent);
        Assert.Equal([First, Second], state.Applied);
    }

    [Fact]
    public void A_database_with_no_migration_applied_at_all_has_no_schema()
    {
        var state = DatabaseSchemaState.Compare([First], []);

        Assert.Equal(DatabaseSchemaStanding.Absent, state.Standing);
        Assert.False(state.IsCurrent);
        Assert.Equal([First], state.Missing);
        Assert.Equal(
            "The database has no ACME Server schema: no migration is applied to it. Run the installer, or apply the " +
            "schema with the deployment tool's provision-database verb as an administrator who may change the " +
            "database. The ACME Server never creates its own schema at runtime, because the identity it runs as " +
            "holds data access only.",
            state.Describe());
    }

    [Fact]
    public void A_database_missing_a_migration_the_binaries_know_is_older_than_they_are()
    {
        var state = DatabaseSchemaState.Compare([First, Second], [First]);

        Assert.Equal(DatabaseSchemaStanding.Behind, state.Standing);
        Assert.False(state.IsCurrent);
        Assert.Equal([Second], state.Missing);
        Assert.Empty(state.Unrecognised);

        // The message has to say what to do, because the ACME Server never migrates at runtime:
        // nothing will fix this unless somebody runs the upgrade.
        Assert.Equal(
            "The database's schema is older than these binaries: migration " + Second + " is not applied to it. " +
            "Stop the site and run the upgrade, or the deployment tool's provision-database verb, as an administrator " +
            "who may change the database. The ACME Server never migrates at runtime: a schema change under a running " +
            "site, made by an identity that should not hold the rights for it, is not something to do quietly.",
            state.Describe());
    }

    [Fact]
    public void A_database_carrying_a_migration_the_binaries_do_not_know_is_newer_than_they_are()
    {
        var state = DatabaseSchemaState.Compare([First], [First, Second]);

        Assert.Equal(DatabaseSchemaStanding.Ahead, state.Standing);
        Assert.False(state.IsCurrent);
        Assert.Equal([Second], state.Unrecognised);

        // A downgrade is not a migration run backwards; it is a restore. Saying so is the point.
        Assert.Equal(
            "The database's schema is newer than these binaries: migration " + Second + " is applied to it, " +
            "which this build knows nothing about. A downgrade is not supported, and is not a migration run backwards: " +
            "reinstall the version that made this schema, or restore the database from the backup taken before that " +
            "upgrade.",
            state.Describe());
    }

    [Fact]
    public void A_database_both_missing_one_and_carrying_an_unknown_one_is_newer_than_the_binaries()
    {
        // Two builds that diverged. The unknown migration is the fact that matters: these binaries
        // cannot know what it did, so they cannot be the ones to put it right.
        var state = DatabaseSchemaState.Compare([First, "20270202000000_OurOwn"], [First, Second]);

        Assert.Equal(DatabaseSchemaStanding.Ahead, state.Standing);
        Assert.Equal([Second], state.Unrecognised);
        Assert.Equal(["20270202000000_OurOwn"], state.Missing);
    }

    [Fact]
    public void Several_missing_migrations_are_counted_rather_than_listed()
    {
        // An administrator who has skipped two versions needs to know how far behind they are and
        // where the gap starts; the whole list belongs in the tool's output, not in a start-up
        // failure.
        var state = DatabaseSchemaState.Compare([First, Second, Third], [First]);

        Assert.Equal(DatabaseSchemaStanding.Behind, state.Standing);
        Assert.Contains("2 migrations are not applied to it, the first being " + Second, state.Describe());
    }

    [Fact]
    public void Several_unknown_migrations_are_counted_the_same_way()
    {
        var state = DatabaseSchemaState.Compare([First], [First, Second, Third]);

        Assert.Equal(DatabaseSchemaStanding.Ahead, state.Standing);
        Assert.Contains("2 migrations are applied to it, the first being " + Second, state.Describe());
    }

    [Fact]
    public void No_message_carries_the_connection_string_or_anything_else_a_secret_could_hide_in()
    {
        // ADR 0009 keeps the connection string out of both sinks, and this message goes to the
        // Diagnostic Log and to the Event Log the host writes a startup failure to. It speaks
        // about the database without naming how to reach it.
        foreach (DatabaseSchemaState state in (DatabaseSchemaState[])
        [
            DatabaseSchemaState.Compare([First], []),
            DatabaseSchemaState.Compare([First, Second], [First]),
            DatabaseSchemaState.Compare([First], [First, Second]),
            DatabaseSchemaState.Compare([First], [First]),
        ])
        {
            Assert.DoesNotContain("Server=", state.Describe(), StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Password", state.Describe(), StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void A_current_schema_describes_itself_as_one()
    {
        Assert.Equal(
            "The database's schema is current: all 2 migrations this build knows are applied.",
            DatabaseSchemaState.Compare([First, Second], [First, Second]).Describe());
    }
}
