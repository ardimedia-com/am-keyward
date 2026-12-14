using System.Diagnostics;
using Am.Keyward.Infrastructure.Kdbx;

namespace Am.Keyward.Tests;

/// <summary>
/// The KDBX 4 writer of the emergency copy (T2352 A+): a written file opens again with the passphrase, keeps every
/// field, groups and special characters, refuses a wrong passphrase and detects tampering. The format itself is
/// checked independently with pykeepass (see <c>docs/emergency-copy.md</c>, «Independent check»); set
/// KEYWARD_KDBX_SAMPLE to a path to have <see cref="Writes_a_sample_for_an_independent_reader"/> leave a sample.
/// </summary>
[TestClass]
public class KdbxTests
{
    private const string Passphrase = "correct-horse-battery-staple-2026";

    private static KdbxDocument Sample()
    {
        var root = new KdbxGroup("Keyward");
        var vaults = root.Child("Vaults").Child("IT");
        vaults.Entries.Add(new KdbxEntry("Firewall", "root", "pä$$w<ö>rd&\"'", "https://fw.example", "line 1\nline 2",
            "otpauth://totp/fw?secret=JBSWY3DPEHPK3PXP", "Login", new DateTimeOffset(2026, 12, 1, 8, 30, 0, TimeSpan.Zero)));
        vaults.Child("Server").Entries.Add(new KdbxEntry("SQL", "", "Server=x;Password=y", "", "", Tags: "ConnectionString"));
        root.Child("Applications").Child("Billing").Child("Production").Entries.Add(new KdbxEntry("Api:Key", "", "k-1", "", "rotate yearly", Tags: "Production"));
        root.Entries.Add(new KdbxEntry("control\u0001char", "", "emoji 🔑", "", ""));
        return new KdbxDocument("Keyward emergency copy", "test", root);
    }

    [TestMethod]
    public void A_written_file_opens_with_the_passphrase_and_keeps_every_field()
    {
        var bytes = KdbxWriter.Write(Sample(), Passphrase, aesKdfRounds: 1000, DateTimeOffset.UtcNow);
        var read = KdbxReader.Read(bytes, Passphrase);

        Assert.AreEqual("Keyward emergency copy", read.DatabaseName);
        Assert.AreEqual("Keyward", read.Root.Name);
        Assert.AreEqual(4, read.Root.AllEntries().Count());

        var firewall = read.Root.Groups.Single(g => g.Name == "Vaults").Groups.Single(g => g.Name == "IT").Entries.Single();
        Assert.AreEqual("root", firewall.UserName);
        Assert.AreEqual("pä$$w<ö>rd&\"'", firewall.Password);
        Assert.AreEqual("https://fw.example", firewall.Url);
        Assert.AreEqual("line 1\nline 2", firewall.Notes);
        Assert.AreEqual("otpauth://totp/fw?secret=JBSWY3DPEHPK3PXP", firewall.Otp);
        Assert.AreEqual("Login", firewall.Tags);
        Assert.AreEqual(new DateTimeOffset(2026, 12, 1, 8, 30, 0, TimeSpan.Zero), firewall.Modified);

        var odd = read.Root.Entries.Single();
        Assert.AreEqual("controlchar", odd.Title, "characters XML cannot carry are dropped, not fatal");
        Assert.AreEqual("emoji 🔑", odd.Password);
        Assert.AreEqual("k-1", read.Root.Groups.Single(g => g.Name == "Applications").AllEntries().Single().Password);
    }

    [TestMethod]
    public void A_wrong_passphrase_or_a_changed_byte_is_refused()
    {
        var bytes = KdbxWriter.Write(Sample(), Passphrase, aesKdfRounds: 1000, DateTimeOffset.UtcNow);

        Assert.ThrowsExactly<KdbxReader.KdbxAuthenticationException>(() => KdbxReader.Read(bytes, Passphrase + "x"));

        var tampered = (byte[])bytes.Clone();
        tampered[^40] ^= 0x01; // inside the encrypted payload
        Assert.ThrowsExactly<KdbxReader.KdbxAuthenticationException>(() => KdbxReader.Read(tampered, Passphrase));

        var header = (byte[])bytes.Clone();
        header[20] ^= 0x01; // inside the header
        Assert.Throws<Exception>(() => KdbxReader.Read(header, Passphrase));
    }

    [TestMethod]
    public void Two_copies_of_the_same_content_differ_completely()
    {
        var a = KdbxWriter.Write(Sample(), Passphrase, 1000, DateTimeOffset.UtcNow);
        var b = KdbxWriter.Write(Sample(), Passphrase, 1000, DateTimeOffset.UtcNow);
        Assert.IsFalse(a.AsSpan(12, 64).SequenceEqual(b.AsSpan(12, 64)), "fresh master seed, IV and KDF seed per file");
    }

    [TestMethod]
    public void The_default_key_derivation_takes_a_noticeable_but_bearable_time()
    {
        var watch = Stopwatch.StartNew();
        KdbxFormat.AesKdf(new byte[32], new byte[32], KdbxWriter.DefaultAesKdfRounds);
        watch.Stop();
        Assert.IsLessThan(TimeSpan.FromSeconds(10), watch.Elapsed, $"{KdbxWriter.DefaultAesKdfRounds} rounds took {watch.Elapsed}");
    }

    [TestMethod]
    public void Writes_a_sample_for_an_independent_reader()
    {
        var path = Environment.GetEnvironmentVariable("KEYWARD_KDBX_SAMPLE");
        if (string.IsNullOrWhiteSpace(path))
        {
            Assert.Inconclusive("KEYWARD_KDBX_SAMPLE not set — no sample written.");
            return;
        }

        File.WriteAllBytes(path, KdbxWriter.Write(Sample(), Passphrase, KdbxWriter.DefaultAesKdfRounds, DateTimeOffset.UtcNow));
    }
}
