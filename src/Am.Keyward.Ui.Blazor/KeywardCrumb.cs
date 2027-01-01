using Microsoft.AspNetCore.Components;

namespace Am.Keyward.Ui.Blazor;

/// <summary>One step of the trail behind the section in <see cref="KeywardPageHeader"/>: a vault, a folder, an application,
/// an entry. With a <paramref name="Menu"/> it opens the list of what else there is on its level; this is how a user moves
/// between vaults, folders and applications (there is no list beside the content). Without one it is only named.</summary>
/// <param name="Placeholder">Nothing is picked on this level yet («All folders»): it does not count as where the user is.</param>
public sealed record KeywardCrumb(string Text, IReadOnlyList<KeywardCrumbGroup>? Menu = null, bool Placeholder = false);

/// <summary>A part of a crumb's menu, under a heading or separated by a line.</summary>
/// <param name="Class">CSS class for the heading and icons, e.g. <c>personal</c> / <c>team</c> for the two kinds of vault.</param>
public sealed record KeywardCrumbGroup(IReadOnlyList<KeywardCrumbItem> Items, string? Title = null, string? Class = null);

/// <summary>An entry of a crumb's menu.</summary>
/// <param name="Count">How many entries it holds.</param>
/// <param name="Depth">Indent, for folders below folders.</param>
public sealed record KeywardCrumbItem(string Text, string Icon, EventCallback OnClick, bool Active = false, int? Count = null, int Depth = 0);
