// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Agent.Configuration;

/// <summary>
/// Default FIM watch policy for web servers: the upload, media, cache and temp directories under the usual web roots,
/// where web shells get dropped. Feeds rules/web_post_exploit/php_webroot_webshell_drop.yml, whose directory names
/// match <see cref="UploadDirectoryNames"/>. Only directories that exist are added; nothing is created.
/// </summary>
public static class WebUploadFimPolicy
{
    /// <summary>Web roots searched by default, per platform.</summary>
    public static IReadOnlyList<string> DefaultWebRoots => OperatingSystem.IsWindows()
        ? new[] { @"C:\inetpub\wwwroot" }
        : new[] { "/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html" };

    /// <summary>Directory names the webshell-drop rule treats as upload locations.</summary>
    public static readonly IReadOnlySet<string> UploadDirectoryNames =
        new HashSet<string>(new[] { "uploads", "upload", "files", "media", "images", "tmp", "temp", "cache" }, StringComparer.OrdinalIgnoreCase);

    public const int MaxDepth = 4;
    public const int MaxDirectories = 64;

    /// <summary>
    /// Upload directories under <paramref name="webRoots"/>, at most <see cref="MaxDepth"/> levels down and
    /// <see cref="MaxDirectories"/> in total. A match is not searched further: FIM watches it recursively.
    /// Symbolic links and unreadable directories are skipped.
    /// </summary>
    public static IReadOnlyList<string> Discover(IEnumerable<string> webRoots)
    {
        var found = new List<string>();
        foreach (string root in webRoots.Where(r => !string.IsNullOrWhiteSpace(r)))
        {
            Walk(Path.GetFullPath(root), 0, found);
            if (found.Count >= MaxDirectories)
            {
                break;
            }
        }

        return found;
    }

    private static void Walk(string dir, int depth, List<string> found)
    {
        if (depth > MaxDepth || found.Count >= MaxDirectories || !Directory.Exists(dir))
        {
            return;
        }

        IEnumerable<string> children;
        try
        {
            children = Directory.EnumerateDirectories(dir).OrderBy(d => d, StringComparer.Ordinal).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return;
        }

        foreach (string child in children)
        {
            if (found.Count >= MaxDirectories)
            {
                return;
            }

            if (new DirectoryInfo(child).LinkTarget != null)
            {
                continue;   // a link can point outside the web root, or back into it
            }

            if (UploadDirectoryNames.Contains(Path.GetFileName(child)))
            {
                found.Add(child);
            }
            else
            {
                Walk(child, depth + 1, found);
            }
        }
    }
}
