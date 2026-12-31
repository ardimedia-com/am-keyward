namespace Am.Keyward.Ui.Blazor.Software;

/// <summary>
/// Turns the text of a value editor into the value to store. A value with several lines (a certificate, JSON) is kept as
/// it is. A one-line value loses the line break that copying from a terminal or a table cell leaves at its end: it is
/// invisible in the editor and would make an API key or a connection string fail.
/// </summary>
internal static class SecretValueText
{
    public static string FromEditor(string text)
    {
        var trimmed = text.TrimEnd('\r', '\n');
        return trimmed.AsSpan().ContainsAny('\r', '\n') ? text : trimmed;
    }
}
