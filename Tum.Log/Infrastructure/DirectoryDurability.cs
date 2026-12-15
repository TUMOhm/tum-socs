// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.IO;
using System.Runtime.InteropServices;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>Commits a directory's entries (created and renamed names) to disk.</summary>
    public static class DirectoryDurability
    {
        private const int ReadOnly = 0;
        private const int LinuxEinval = 22;
        private const int LinuxEopnotsupp = 95; // ENOTSUP == EOPNOTSUPP on Linux

        /// <summary>
        /// Returns true when <paramref name="errno"/> indicates that directory <c>fsync(2)</c> is unsupported
        /// by the underlying filesystem (e.g. Linux CIFS/SMB or NFS mounts returning <c>EINVAL</c> or <c>EOPNOTSUPP</c>/<c>ENOTSUP</c>).
        /// </summary>
        internal static bool IsDirectoryFsyncUnsupportedErrno(int errno)
            => errno is LinuxEinval or LinuxEopnotsupp;

        /// <summary>
        /// fsyncs <paramref name="directory"/> and throws <see cref="IOException"/> if that cannot be confirmed.
        /// Does nothing on Windows, which has no directory fsync (NTFS journals its metadata).
        /// Always fails closed on Linux errors, including network-mount <c>EINVAL</c>/<c>EOPNOTSUPP</c>;
        /// callers explicitly operating on a classified network share may opt in via
        /// <see cref="Flush(string, bool)"/>.
        /// </summary>
        public static void Flush(string directory)
            => Flush(directory, allowUnsupportedNetworkShareFsync: false);

        /// <summary>
        /// fsyncs <paramref name="directory"/> and throws <see cref="IOException"/> if that cannot be confirmed.
        /// When <paramref name="allowUnsupportedNetworkShareFsync"/> is <c>true</c> on Linux, returns gracefully
        /// if <c>fsync(2)</c> returns <c>EINVAL</c> (22) or <c>EOPNOTSUPP</c>/<c>ENOTSUP</c> (95) on CIFS/SMB/NFS mounts.
        /// </summary>
        public static void Flush(string directory, bool allowUnsupportedNetworkShareFsync)
        {
            if (OperatingSystem.IsWindows())
            {
                return;
            }

            int descriptor = Open(directory, ReadOnly);
            if (descriptor < 0)
            {
                throw new IOException($"Could not open directory '{directory}' to flush it (errno {Marshal.GetLastWin32Error()}).");
            }

            try
            {
                if (Fsync(descriptor) != 0)
                {
                    int errno = Marshal.GetLastWin32Error();
                    if (allowUnsupportedNetworkShareFsync &&
                        OperatingSystem.IsLinux() &&
                        IsDirectoryFsyncUnsupportedErrno(errno))
                    {
                        // CIFS/SMB and some NFS mounts do not implement fsync() on directory descriptors.
                        return;
                    }

                    throw new IOException($"Could not flush directory '{directory}' to disk (errno {errno}).");
                }
            }
            finally
            {
                _ = Close(descriptor);
            }
        }

        [DllImport("libc", EntryPoint = "open", SetLastError = true)]
        private static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

        [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
        private static extern int Fsync(int descriptor);

        [DllImport("libc", EntryPoint = "close")]
        private static extern int Close(int descriptor);
    }
}
