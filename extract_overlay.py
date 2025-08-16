# extract_overlay.py
import struct, sys, os

def extract_overlay(exe_path, out_path):
    with open(exe_path, "rb") as f:
        data = f.read()

    if data[:2] != b"MZ":
        raise ValueError("Not a PE file")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    size_opt  = struct.unpack_from("<H", data, e_lfanew+4+16)[0]
    sec_off   = e_lfanew + 24 + size_opt
    num_secs  = struct.unpack_from("<H", data, e_lfanew+4+2)[0]

    last_end = 0
    for i in range(num_secs):
        off = sec_off + i*40
        raw_size = struct.unpack_from("<I", data, off+16)[0]
        raw_ptr  = struct.unpack_from("<I", data, off+20)[0]
        last_end = max(last_end, raw_ptr + raw_size)

    overlay = data[last_end:]
    with open(out_path, "wb") as f:
        f.write(overlay)
    print(f"Overlay bytes: {len(overlay)} -> {out_path}")

if __name__ == "__main__":
    exe = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else "overlay.bin"
    extract_overlay(exe, out)
