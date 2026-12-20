using Microsoft.Win32;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace USBAnywhere.Services;

internal static class SecureIdentity
{
    internal const string ClientRole = "1.3.6.1.5.5.7.3.2";
    internal const string ServerRole = "1.3.6.1.5.5.7.3.1";
    private const string KeyName = "USBAnywhere.SecurePairing.v1";
    internal const string Settings = @"Software\USBAnywhere\SecurePairing";

    internal static bool Supported => OperatingSystem.IsWindowsVersionAtLeast(10, 0, 20348);

    internal static string Fingerprint(X509Certificate2 cert) =>
        cert.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();

    internal static string Normalize(string? value)
    {
        var hex = value?.Replace(" ", "").Replace(":", "");
        if (hex?.Length != 64 || !hex.All(Uri.IsHexDigit))
            throw new FormatException("Check all 64 fingerprint digits.");
        return hex.ToLowerInvariant();
    }

    // Only this channel trusts a self-signed leaf. The full approved DER pin replaces
    // CA and DNS trust. TLS proves possession and we still enforce dates and purpose.
    internal static bool Matches(X509Certificate2? cert, string expected, string role)
    {
        if (cert == null || expected.Length != 64 || !expected.All(Uri.IsHexDigit) ||
            !CryptographicOperations.FixedTimeEquals(cert.GetCertHash(HashAlgorithmName.SHA256), Convert.FromHexString(expected)))
            return false;

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(cert);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(role));
        var now = DateTime.UtcNow;
        using var key = cert.GetECDsaPublicKey();
        var purposes = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault()?.EnhancedKeyUsages;
        var usage = cert.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();
        return cert.NotBefore.ToUniversalTime() <= now && now < cert.NotAfter.ToUniversalTime() &&
            cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData) &&
            cert.SignatureAlgorithm.Value == "1.2.840.10045.4.3.2" &&
            key?.ExportParameters(false).Curve.Oid.Value == "1.2.840.10045.3.1.7" &&
            purposes?.Count == 1 && purposes[0].Value == role &&
            (usage == null || usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)) &&
            !cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority) &&
            chain.Build(cert) && chain.ChainElements.Count == 1;
    }

    internal static X509Certificate2 Issue(ECDsa key, string role, DateTimeOffset from, DateTimeOffset to)
    {
        var request = new CertificateRequest("CN=USBAnywhere " + (role == ClientRole ? "PC" : "Phone"),
            key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(role) }, true));
        return request.CreateSelfSigned(from, to);
    }

    internal static X509Certificate2 Open(bool create, bool replace = false)
    {
        if (!Supported) throw new PlatformNotSupportedException("Secure pairing requires TLS 1.3.");
        using var settings = Registry.CurrentUser.CreateSubKey(Settings);
        return OpenKey(settings, KeyName, create, replace);
    }

    internal static X509Certificate2 OpenKey(RegistryKey settings, string name, bool create, bool replace)
    {
        var der = settings.GetValue("Certificate") as byte[];
        if (replace && CngKey.Exists(name))
        {
            using var previous = CngKey.Open(name);
            previous.Delete();
        }
        if (replace || (create && der == null && !CngKey.Exists(name)))
        {
            using var created = CngKey.Create(CngAlgorithm.ECDsaP256, name, new CngKeyCreationParameters
            {
                ExportPolicy = CngExportPolicies.None,
                KeyUsage = CngKeyUsages.Signing
            });
            using var key = new ECDsaCng(created);
            using var issued = Issue(key, ClientRole, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(2));
            der = issued.RawData;
            settings.SetValue("Certificate", der);
        }
        if (der == null || !CngKey.Exists(name)) throw new AuthenticationException("PC identity unavailable.");
        using var stored = CngKey.Open(name);
        if (stored.ExportPolicy != CngExportPolicies.None) throw new AuthenticationException("Unexpected key policy.");
        using var signer = new ECDsaCng(stored);
        using var leaf = X509CertificateLoader.LoadCertificate(der);
        return leaf.CopyWithPrivateKey(signer);
    }
}
