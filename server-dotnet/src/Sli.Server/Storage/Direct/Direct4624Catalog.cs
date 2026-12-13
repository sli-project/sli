using Sli.Server.Storage.EventReports;

namespace Sli.Server.Storage.Direct;

internal static class Direct4624Catalog
{
    internal static void RequireRadiusCatalog(string eventCatalogPath) =>
        Require(Path.Combine(Path.GetDirectoryName(eventCatalogPath)!, ReviewedEventCatalogs.RadiusName), ReviewedEventCatalogs.RadiusLfSha256);

    internal static void RequireSourceCatalog(string path) => Require(path, ReviewedEventCatalogs.SourceLfSha256);

    private static void Require(string path, string expected)
    {
        using var file = File.OpenRead(path);
        if (!ReviewedEventCatalogs.Matches(file, expected))
            throw new InvalidOperationException("storage_v2_catalog_generation_pending");
    }
}
