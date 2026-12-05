using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace Sli.Agent.Core;

public sealed record ServerCaPin(string Fingerprint, string Certificate)
{
    public const string ReportHeader = "X-SLI-Server-Trust";

    public static bool IsFingerprint(string? value) =>
        value is { Length: 64 } && Regex.IsMatch(value, @"\A[0-9a-fA-F]{64}\z", RegexOptions.CultureInvariant);

    public static string FingerprintOf(X509Certificate2 certificate) =>
        Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    public static ServerCaPin? Validate(string? fingerprint, string? certificate, DateTimeOffset now)
    {
        if (!IsFingerprint(fingerprint) || string.IsNullOrEmpty(certificate)) return null;
        try
        {
            var der = Convert.FromBase64String(certificate);
            using var ca = X509CertificateLoader.LoadCertificate(der);
            var actual = FingerprintOf(ca);
            if (!der.AsSpan().SequenceEqual(ca.RawData) || !IsValidCa(ca, now)
                || !actual.Equals(fingerprint, StringComparison.OrdinalIgnoreCase)) return null;
            return new(actual, Convert.ToBase64String(der));
        }
        catch (Exception error) when (error is CryptographicException or FormatException)
        {
            return null;
        }
    }

    public static bool IsValidCa(X509Certificate2 certificate, DateTimeOffset now, bool requireP384 = false)
    {
        var constraints = certificate.Extensions.OfType<X509BasicConstraintsExtension>().ToArray();
        if (constraints.Length != 1 || !constraints[0].CertificateAuthority
            || certificate.NotBefore.ToUniversalTime() > now || certificate.NotAfter.ToUniversalTime() <= now)
            return false;
        using var key = certificate.GetECDsaPublicKey();
        return key is not null && (!requireP384 || key.ExportParameters(false).Curve.Oid.Value == "1.3.132.0.34");
    }
}
