<#
    Native.ps1 - P/Invoke-Hilfen, die PowerShell nicht von Haus aus bietet.

    Alle verwendeten APIs sind dokumentierte bzw. seit Windows 8 vorhandene System-APIs:
      - ntdll!RtlDecompressBufferEx / RtlGetCompressionWorkSpaceSize  (Prefetch ab Win10 ist "MAM"-komprimiert, Xpress-Huffman)
      - kernel32!QueryDosDevice                                       (\Device\HarddiskVolumeN -> Laufwerksbuchstabe, fuer BAM)
      - advapi32!RegQueryInfoKey                                      (LastWriteTime von Registry-Schluesseln)
      - winsqlite3.dll (System32, ab Windows 10)                      (Browser-Datenbanken lesen, ohne SQLite nachzuinstallieren)

    Wird lokal und in der Remote-Session (WinRM) geladen. Add-Type kompiliert einmal pro Session.
#>

if (-not ('CleanerFish.Native' -as [type])) {
    Add-Type -Language CSharp -ReferencedAssemblies 'System.Data', 'System.Xml' -TypeDefinition @'
using System;
using System.Data;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace CleanerFish
{
    public static class Native
    {
        // ------------------------------------------------------------------ Prefetch (MAM)
        [DllImport("ntdll.dll")]
        private static extern uint RtlGetCompressionWorkSpaceSize(ushort compressionFormat, out uint bufferWorkSpaceSize, out uint fragmentWorkSpaceSize);

        [DllImport("ntdll.dll")]
        private static extern uint RtlDecompressBufferEx(ushort compressionFormat, byte[] uncompressedBuffer, uint uncompressedBufferSize,
                                                         byte[] compressedBuffer, uint compressedBufferSize, out uint finalUncompressedSize, IntPtr workSpace);

        /// <summary>Entpackt eine MAM-komprimierte Prefetch-Datei. Unkomprimierte Daten (Signatur SCCA) werden unveraendert zurueckgegeben.</summary>
        public static byte[] DecompressMam(byte[] data)
        {
            if (data == null || data.Length < 8) throw new ArgumentException("Datei zu kurz");
            if (data[0] != 0x4D || data[1] != 0x41 || data[2] != 0x4D) return data;   // kein "MAM" -> bereits unkomprimiert

            ushort format = (ushort)(data[3] & 0x0F);                                  // 4 = COMPRESSION_FORMAT_XPRESS_HUFF
            int headerSize = ((data[3] & 0xF0) != 0) ? 12 : 8;                         // gesetztes High-Nibble = zusaetzliche CRC32
            uint size = BitConverter.ToUInt32(data, 4);
            if (size == 0 || size > 64u * 1024 * 1024) throw new InvalidOperationException("Unplausible entpackte Groesse " + size);
            if (data.Length <= headerSize) throw new InvalidOperationException("Keine Nutzdaten");

            uint workSize, fragmentSize;
            uint status = RtlGetCompressionWorkSpaceSize(format, out workSize, out fragmentSize);
            if (status != 0) throw new InvalidOperationException("RtlGetCompressionWorkSpaceSize: NTSTATUS 0x" + status.ToString("X8"));

            byte[] compressed = new byte[data.Length - headerSize];
            Buffer.BlockCopy(data, headerSize, compressed, 0, compressed.Length);
            byte[] output = new byte[size];
            IntPtr work = Marshal.AllocHGlobal((int)Math.Max(workSize, 1));
            try
            {
                uint finalSize;
                status = RtlDecompressBufferEx(format, output, size, compressed, (uint)compressed.Length, out finalSize, work);
                if (status != 0) throw new InvalidOperationException("RtlDecompressBufferEx: NTSTATUS 0x" + status.ToString("X8"));
                if (finalSize != size) Array.Resize(ref output, (int)finalSize);
            }
            finally { Marshal.FreeHGlobal(work); }
            return output;
        }

        // ------------------------------------------------------------------ Geraetepfade
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string deviceName, StringBuilder targetPath, int maxChars);

        /// <summary>"C:" -> "\Device\HarddiskVolume3" (oder null).</summary>
        public static string GetDeviceForDrive(string drive)
        {
            var sb = new StringBuilder(1024);
            return QueryDosDevice(drive.TrimEnd('\\'), sb, sb.Capacity) == 0 ? null : sb.ToString();
        }

        // ------------------------------------------------------------------ Registry-LastWriteTime
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryInfoKey(SafeRegistryHandle hKey, IntPtr lpClass, IntPtr lpcchClass, IntPtr lpReserved,
                                                  IntPtr lpcSubKeys, IntPtr lpcbMaxSubKeyLen, IntPtr lpcbMaxClassLen, IntPtr lpcValues,
                                                  IntPtr lpcbMaxValueNameLen, IntPtr lpcbMaxValueLen, IntPtr lpcbSecurityDescriptor,
                                                  out long lpftLastWriteTime);

        public static DateTime? GetKeyLastWriteUtc(RegistryKey key)
        {
            if (key == null) return null;
            long ft;
            int rc = RegQueryInfoKey(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                                     IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ft);
            if (rc != 0 || ft <= 0) return null;
            return DateTime.FromFileTimeUtc(ft);
        }

        // ------------------------------------------------------------------ SQLite (winsqlite3.dll)
        private const string Sqlite = "winsqlite3.dll";
        private const int SQLITE_OK = 0, SQLITE_ROW = 100, SQLITE_DONE = 101;
        private const int OPEN_READWRITE = 0x2, OPEN_CREATE = 0x4;

        [DllImport(Sqlite, EntryPoint = "sqlite3_open_v2", CallingConvention = CallingConvention.StdCall)]
        private static extern int sqlite3_open_v2(byte[] filenameUtf8, out IntPtr db, int flags, IntPtr vfs);
        [DllImport(Sqlite, EntryPoint = "sqlite3_close_v2", CallingConvention = CallingConvention.StdCall)]
        private static extern int sqlite3_close_v2(IntPtr db);
        [DllImport(Sqlite, EntryPoint = "sqlite3_prepare16_v2", CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        private static extern int sqlite3_prepare16_v2(IntPtr db, string sql, int nByte, out IntPtr stmt, IntPtr tail);
        [DllImport(Sqlite, EntryPoint = "sqlite3_step", CallingConvention = CallingConvention.StdCall)]
        private static extern int sqlite3_step(IntPtr stmt);
        [DllImport(Sqlite, EntryPoint = "sqlite3_finalize", CallingConvention = CallingConvention.StdCall)]
        private static extern int sqlite3_finalize(IntPtr stmt);
        [DllImport(Sqlite, EntryPoint = "sqlite3_column_count", CallingConvention = CallingConvention.StdCall)]
        private static extern int sqlite3_column_count(IntPtr stmt);
        [DllImport(Sqlite, EntryPoint = "sqlite3_column_name16", CallingConvention = CallingConvention.StdCall)]
        private static extern IntPtr sqlite3_column_name16(IntPtr stmt, int col);
        [DllImport(Sqlite, EntryPoint = "sqlite3_column_type", CallingConvention = CallingConvention.StdCall)]
        private static extern int sqlite3_column_type(IntPtr stmt, int col);
        [DllImport(Sqlite, EntryPoint = "sqlite3_column_int64", CallingConvention = CallingConvention.StdCall)]
        private static extern long sqlite3_column_int64(IntPtr stmt, int col);
        [DllImport(Sqlite, EntryPoint = "sqlite3_column_double", CallingConvention = CallingConvention.StdCall)]
        private static extern double sqlite3_column_double(IntPtr stmt, int col);
        [DllImport(Sqlite, EntryPoint = "sqlite3_column_text16", CallingConvention = CallingConvention.StdCall)]
        private static extern IntPtr sqlite3_column_text16(IntPtr stmt, int col);
        [DllImport(Sqlite, EntryPoint = "sqlite3_column_bytes", CallingConvention = CallingConvention.StdCall)]
        private static extern int sqlite3_column_bytes(IntPtr stmt, int col);
        [DllImport(Sqlite, EntryPoint = "sqlite3_column_blob", CallingConvention = CallingConvention.StdCall)]
        private static extern IntPtr sqlite3_column_blob(IntPtr stmt, int col);
        [DllImport(Sqlite, EntryPoint = "sqlite3_errmsg16", CallingConvention = CallingConvention.StdCall)]
        private static extern IntPtr sqlite3_errmsg16(IntPtr db);

        /// <summary>Fuehrt eine SQL-Anweisung auf einer vorhandenen Datenbank(-Kopie) aus; Ergebnis als DataTable.</summary>
        public static DataTable SqliteQuery(string path, string sql) { return SqliteRun(path, sql, OPEN_READWRITE); }

        /// <summary>Wie SqliteQuery, legt die Datenbank aber an, falls sie fehlt (nur fuer Selbsttests).</summary>
        public static DataTable SqliteQueryCreate(string path, string sql) { return SqliteRun(path, sql, OPEN_READWRITE | OPEN_CREATE); }

        private static DataTable SqliteRun(string path, string sql, int flags)
        {
            IntPtr db;
            byte[] name = Encoding.UTF8.GetBytes(path + "\0");
            int rc = sqlite3_open_v2(name, out db, flags, IntPtr.Zero);
            try
            {
                if (rc != SQLITE_OK) throw new InvalidOperationException("sqlite3_open_v2 rc=" + rc + ": " + ErrMsg(db));
                IntPtr stmt;
                rc = sqlite3_prepare16_v2(db, sql, -1, out stmt, IntPtr.Zero);
                if (rc != SQLITE_OK) throw new InvalidOperationException("sqlite3_prepare rc=" + rc + ": " + ErrMsg(db));
                var table = new DataTable();
                try
                {
                    int cols = sqlite3_column_count(stmt);
                    for (int i = 0; i < cols; i++)
                    {
                        string col = Marshal.PtrToStringUni(sqlite3_column_name16(stmt, i)) ?? ("col" + i);
                        string unique = col; int n = 1;
                        while (table.Columns.Contains(unique)) unique = col + "_" + (n++);
                        table.Columns.Add(unique, typeof(object));
                    }
                    while (true)
                    {
                        rc = sqlite3_step(stmt);
                        if (rc == SQLITE_DONE) break;
                        if (rc != SQLITE_ROW) throw new InvalidOperationException("sqlite3_step rc=" + rc + ": " + ErrMsg(db));
                        object[] values = new object[cols];
                        for (int i = 0; i < cols; i++)
                        {
                            switch (sqlite3_column_type(stmt, i))
                            {
                                case 1: values[i] = sqlite3_column_int64(stmt, i); break;
                                case 2: values[i] = sqlite3_column_double(stmt, i); break;
                                case 3: values[i] = Marshal.PtrToStringUni(sqlite3_column_text16(stmt, i)); break;
                                case 4:
                                    int len = sqlite3_column_bytes(stmt, i);
                                    byte[] blob = new byte[len];
                                    if (len > 0) Marshal.Copy(sqlite3_column_blob(stmt, i), blob, 0, len);
                                    values[i] = blob; break;
                                default: values[i] = DBNull.Value; break;
                            }
                        }
                        table.Rows.Add(values);
                    }
                }
                finally { sqlite3_finalize(stmt); }
                return table;
            }
            finally { if (db != IntPtr.Zero) sqlite3_close_v2(db); }
        }

        private static string ErrMsg(IntPtr db)
        {
            if (db == IntPtr.Zero) return "(keine Verbindung)";
            return Marshal.PtrToStringUni(sqlite3_errmsg16(db));
        }
    }
}
'@
}
