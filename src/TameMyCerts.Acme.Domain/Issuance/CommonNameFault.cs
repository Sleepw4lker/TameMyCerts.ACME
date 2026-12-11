namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>What is wrong with the common names of a subject, by <see cref="CommonNames.Check"/>'s rule.</summary>
internal enum CommonNameFault
{
    /// <summary>Nothing: every common name repeats one of the names, or there is none.</summary>
    None,

    /// <summary>A component or a value of the subject cannot be decoded.</summary>
    MalformedSubject,

    /// <summary>A component holds several attributes, which the platform reads none of.</summary>
    MultiValuedComponent,

    /// <summary>A common name's value is not a string.</summary>
    NotAString,

    /// <summary>A common name is none of the names; it is the one handed back.</summary>
    NotAmongNames,

    /// <summary>The subject has more than one common name, each of them among the names.</summary>
    Several,
}
