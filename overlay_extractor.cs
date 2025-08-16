// OverlayExtractor.cs
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

class OverlayExtractor {
    static void Main() {
        var exePath = Process.GetCurrentProcess().MainModule!.FileName!;
        byte[] data = File.ReadAllBytes(exePath);

        if (data[0] != (byte)'M' || data[1] != (byte)'Z') throw new Exception("Not PE");

        int e_lfanew = BitConverter.ToInt32(data, 0x3C);
        int sizeOpt  = BitConverter.ToUInt16(data, e_lfanew + 4 + 16);
        int secOff   = e_lfanew + 24 + sizeOpt;
        int numSecs  = BitConverter.ToUInt16(data, e_lfanew + 4 + 2);

        int lastEnd = 0;
        for (int i = 0; i < numSecs; i++) {
            int off = secOff + i * 40;
            int rawSize = BitConverter.ToInt32(data, off + 16);
            int rawPtr  = BitConverter.ToInt32(data, off + 20);
            lastEnd = Math.Max(lastEnd, rawPtr + rawSize);
        }

        var overlay = new ArraySegment<byte>(data, lastEnd, data.Length - lastEnd).ToArray();
        var outPath = Path.Combine(Path.GetTempPath(), "payload.bin");
        File.WriteAllBytes(outPath, overlay);

        Process.Start(new ProcessStartInfo {
            FileName = outPath,
            UseShellExecute = true,
            WorkingDirectory = Path.GetDirectoryName(outPath)!
        });
    }
}
