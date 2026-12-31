using Am.Keyward.Ui.Blazor.Software;

namespace Am.Keyward.Tests;

/// <summary>What a value editor stores: several lines stay untouched, a one-line value loses a copied line break at its end.</summary>
[TestClass]
public class SecretValueTextTests
{
    [TestMethod, TestCategory("Unit")]
    [DataRow("abc123", "abc123")]
    [DataRow("abc123\n", "abc123")]
    [DataRow("abc123\r\n", "abc123")]
    [DataRow(" abc 123 ", " abc 123 ")]                                                 // spaces may belong to the value
    [DataRow("-----BEGIN-----\nMIIB\n-----END-----\n", "-----BEGIN-----\nMIIB\n-----END-----\n")]
    [DataRow("\n", "")]
    [DataRow("", "")]
    public void Keeps_lines_and_drops_a_copied_line_break(string typed, string stored) =>
        Assert.AreEqual(stored, SecretValueText.FromEditor(typed));
}
