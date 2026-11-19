using Am.Keyward.Mcp;

namespace Am.Keyward.Tests;

/// <summary>
/// What the MCP server says when the Windows clipboard cannot be opened. Decision T1144 A (2026-11-19): «in use by
/// another application» was the only message, also when Windows denied access to the whole session and no application
/// held the clipboard — which sent the user looking for an application that did not exist.
/// </summary>
[TestClass]
public class SecretClipboardMessageTests
{
    [TestMethod, TestCategory("Unit")]
    public void A_holder_is_named_with_the_error_code()
    {
        var text = SecretClipboard.DescribeOpenFailure(5, "notepad (pid 4711)");

        StringAssert.Contains(text, "notepad (pid 4711)");
        StringAssert.Contains(text, "Win32 error 5");
    }

    [TestMethod, TestCategory("Unit")]
    public void Access_denied_without_a_holder_says_the_session_is_blocked_not_that_it_is_in_use()
    {
        var text = SecretClipboard.DescribeOpenFailure(5, null);

        StringAssert.Contains(text, "blocked for this whole session");
        StringAssert.Contains(text, "Win32 error 5");
        Assert.IsFalse(text.Contains("in use", StringComparison.OrdinalIgnoreCase), text);
    }

    [TestMethod, TestCategory("Unit")]
    public void Any_other_error_carries_its_code()
    {
        StringAssert.Contains(SecretClipboard.DescribeOpenFailure(1418, null), "Win32 error 1418");
        StringAssert.Contains(SecretClipboard.DescribeOpenFailure(0, null), "no reason");
    }
}
