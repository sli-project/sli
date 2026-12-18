using System.Security.Cryptography;

namespace Sli.Server.Storage.EventReports;

internal static class ReviewedEventCatalogs
{
    internal const string SourceName = "event_catalog.json";
    internal const string RadiusName = "radius_event_catalog.json";
    internal const string SourcePath = "config/" + SourceName;
    internal const string RadiusPath = "config/" + RadiusName;
    internal const string SourceLfSha256 = "16a5bd3567dea85c16936abecabbb65fea3d1eab19a3e621e17c5a36f44ca87e";
    internal const string RadiusLfSha256 = "6ff6ceb44bfe84c70f6ae4d9356cc94ca9de9c82f1acc16de166a730d9bacb6c";
    private const int MaximumCatalogBytes = 16 * 1024 * 1024;

    internal static bool Matches(Stream file, string expectedLf)
    {
        if (file.Length > MaximumCatalogBytes) return false;
        if (Convert.ToHexStringLower(SHA256.HashData(file)) == expectedLf) return true;

        // A Windows checkout may replace every LF with CRLF. Verify exactly
        // that transformation and leave every other byte covered by the pin.
        file.Position = 0;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> buffer = stackalloc byte[4096];
        bool expectLf = false;
        int read;
        while ((read = file.Read(buffer)) != 0)
        {
            int length = 0;
            for (int offset = 0; offset < read; offset++)
            {
                byte value = buffer[offset];
                if (expectLf)
                {
                    if (value != '\n') return false;
                    expectLf = false;
                }
                else if (value == '\n') return false;
                else if (value == '\r')
                {
                    expectLf = true;
                    continue;
                }
                buffer[length++] = value;
            }
            hash.AppendData(buffer[..length]);
        }
        return !expectLf && Convert.ToHexStringLower(hash.GetHashAndReset()) == expectedLf;
    }
}
