using Microsoft.AspNetCore.Components;

namespace Am.Keyward.Ui.Blazor;

/// <summary>One step of the trail behind the section in <see cref="KeywardPageHeader"/>: a vault, a folder, an application.
/// Without <paramref name="OnClick"/> it is only named — the last step always is.</summary>
public sealed record KeywardCrumb(string Text, EventCallback? OnClick = null);
