namespace Am.Keyward.Ui.Blazor;

/// <summary>The time left of a reveal request, short enough for a badge and the same in every language.</summary>
internal static class RevealTime
{
    /// <summary>«4:32 min» from a minute on, «45 s» below it; never negative. A started second counts as a whole one.</summary>
    public static string Left(TimeSpan left)
    {
        var seconds = Math.Max(0, (int)Math.Ceiling(left.TotalSeconds));
        return seconds >= 60 ? $"{seconds / 60}:{seconds % 60:00} min" : $"{seconds} s";
    }
}
