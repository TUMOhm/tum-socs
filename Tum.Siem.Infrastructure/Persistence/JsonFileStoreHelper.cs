// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Tum.Siem.Infrastructure.Persistence;

internal static class JsonFileStoreHelper
{
    public static bool TryLoadList<T>(
        string filePath,
        Func<string, List<T>?> deserialize,
        List<T> target,
        ILogger logger)
    {
        if (!File.Exists(filePath))
        {
            return true;
        }

        try
        {
            string json = File.ReadAllText(filePath, Encoding.UTF8);
            var loaded = deserialize(json);
            if (loaded != null)
            {
                target.Clear();
                target.AddRange(loaded);
            }

            return true;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to load JSON store from '{Path}'.", filePath);
            return false;
        }
    }

    public static void SaveAtomic<T>(
        string filePath,
        List<T> records,
        Func<List<T>, string> serialize)
    {
        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{filePath}.{Guid.NewGuid():N}.tmp";
        string json = serialize(records);
        try
        {
            File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, filePath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
                // Preserve any original save exception.
            }
        }
    }
}
