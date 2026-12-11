using System.Reflection;
using Microsoft.Data.SqlClient;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>SQL Server failures as the client library raises them: the type has no public constructor.</summary>
internal static class SqlFailures
{
    /// <summary>A SqlException carrying the error number given.</summary>
    public static SqlException WithNumber(int number)
    {
        ConstructorInfo errorConstructor = typeof(SqlError)
            .GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic)
            .OrderByDescending(constructor => constructor.GetParameters().Length)
            .First();
        object?[] errorArguments = [.. errorConstructor.GetParameters().Select(parameter => ArgumentFor(parameter, number))];
        var error = (SqlError)errorConstructor.Invoke(errorArguments);

        ConstructorInfo collectionConstructor = typeof(SqlErrorCollection).GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic).Single();
        var collection = (SqlErrorCollection)collectionConstructor.Invoke(null);
        typeof(SqlErrorCollection).GetMethod("Add", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(collection, [error]);

        MethodInfo create = typeof(SqlException)
            .GetMethods(BindingFlags.Static | BindingFlags.NonPublic)
            .Where(method => method.Name == "CreateException" && method.GetParameters().Length == 2)
            .First(method => method.GetParameters()[0].ParameterType == typeof(SqlErrorCollection) && method.GetParameters()[1].ParameterType == typeof(string));

        return (SqlException)create.Invoke(null, [collection, "17.0.0"])!;
    }

    private static object? ArgumentFor(ParameterInfo parameter, int number)
    {
        if (parameter.ParameterType == typeof(int))
        {
            return parameter.Name is "infoNumber" ? number : 0;
        }

        if (parameter.ParameterType == typeof(string))
        {
            return "a failure";
        }

        if (parameter.ParameterType == typeof(byte))
        {
            return (byte)0;
        }

        return parameter.ParameterType.IsValueType ? Activator.CreateInstance(parameter.ParameterType) : null;
    }
}
