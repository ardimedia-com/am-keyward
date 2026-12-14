using Am.Keyward.Core.Domain.ValueObjects;

namespace Am.Keyward.Core.Domain.EmergencyCopy;

/// <summary>
/// A tenant's setting for the nightly emergency copy (decision T2352 A+, T2421 A): the passphrase the copies are
/// encrypted with, stored encrypted under the KEK like every value (AAD <see cref="Aad.ForEmergencyCopyPassphrase"/>).
/// In an emergency the passphrase comes from the paper in the envelope, not from here: this row only lets the
/// server write the copies while it runs.
/// </summary>
public sealed class EmergencyCopySetting
{
    public Guid TenantId { get; private set; }

    public EncryptedValue Passphrase { get; private set; }

    public DateTimeOffset UpdatedAt { get; private set; }

    /// <summary>The tenant admin who set the passphrase last.</summary>
    public Guid? UpdatedBy { get; private set; }

    public EmergencyCopySetting(Guid tenantId, EncryptedValue passphrase, DateTimeOffset updatedAt, Guid? updatedBy)
    {
        TenantId = tenantId;
        Passphrase = passphrase;
        UpdatedAt = updatedAt;
        UpdatedBy = updatedBy;
    }

    public void Replace(EncryptedValue passphrase, DateTimeOffset at, Guid? by)
    {
        Passphrase = passphrase;
        UpdatedAt = at;
        UpdatedBy = by;
    }
}
