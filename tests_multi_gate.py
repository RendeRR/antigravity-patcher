#!/usr/bin/env python3
"""Multi-gate agy tests: both gate families (CLI screen + hub validator)
must patch together; a half-patched file (the state the old patcher left
on macOS ARM64) must upgrade without touching the pristine backup.

Fixtures are synthetic Mach-O arm64 and PE x64 binaries carrying the exact
gate byte patterns in executable ranges. Run: python3 tests_multi_gate.py
"""
import importlib.util
import os
import shutil
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "ap", os.path.join(HERE, "antigravity_patcher.py"))
ap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ap)

CLI64 = (b"\x48\x85\xc9\x0f\x84\x11\x11\x11\x11\x80\x79\x08\x00\x0f\x85\x22\x22\x22\x22"
         b"\x48\x89\xc8\xe8\x33\x33\x33\x33\x48\x8b\x0c\x24\x48\x89\x8c\x24\xa8\x00\x00\x00"
         b"\x48\x8b\x4c\x24\x08\x48\x89\x4c\x24\x60")
# agy 1.4.0 x64 CLI gate: same patch, older stack layout. Kept so older
# agy builds stay patchable alongside the 1.5.29 signature above.
CLI64_140 = (b"\x48\x85\xc9\x0f\x84\x11\x11\x11\x11\x80\x79\x08\x00\x0f\x85\x22\x22\x22\x22"
             b"\x48\x89\xc8\x90\xe8\x33\x33\x33\x33\x48\x89\x84\x24\xe0\x00\x00\x00"
             b"\x48\x89\x9c\x24\xe8\x00\x00\x00\x48\x89\x8c\x24\xf0\x00\x00\x00")
HUB64 = b"\x80\x78\x08\x00\x74\x10\x48\x8b\x54\x24\x70\x48\x89\x50\x60"
# Manager 2.38.0 / agy 1.5.22 --hub x64: same gate, the token is attached
# from [rsp+0x78] instead of [rsp+0x70].
HUB64_78 = b"\x80\x78\x08\x00\x74\x3e\x48\x8b\x54\x24\x78\x48\x89\x50\x60"
# agy 1.5.32+ x64 CLI gate: same patch, result copied to [rsp+0xa0] instead
# of [rsp+0xa8]. Byte pattern copied from the official Windows x64 1.6.2
# build; 1.5.29-1.5.31 still use the CLI64 layout above.
CLI64_1532 = (b"\x48\x85\xc9\x0f\x84\xd0\x01\x00\x00\x80\x79\x08\x00\x0f\x85\xc6\x01\x00\x00"
             b"\x48\x89\xc8\xe8\xfa\x26\xf9\xff\x48\x8b\x0c\x24\x48\x89\x8c\x24\xa0\x00\x00\x00"
             b"\x48\x8b\x4c\x24\x08\x48\x89\x4c\x24\x60")
# agy 1.5.30+ x64 hub gate: token attached from [rsp+disp32] (0x98 in
# 1.6.1/1.6.2, 0x88-0x90 in 1.5.30-1.6.0). Bytes from Windows x64 1.6.2.
HUB64_1530 = b"\x80\x78\x08\x00\x74\x47\x48\x8b\x94\x24\x98\x00\x00\x00\x48\x89\x50\x60"
# agy 1.6.6 x64 hub gate: same gate, but a two-byte NOP (66 90) sits
# between cmp byte[rax+8],0 and the je. Bytes from Windows x64 1.6.6.
HUB64_166 = (b"\x80\x78\x08\x00\x66\x90\x74\x47\x48\x8b\x94\x24\x98\x00\x00\x00"
             b"\x48\x89\x50\x60")
CLIARM_CTX = struct.pack("<II", 0xB5000021, 0xB4000040)
CLIARM = (b"\x02\x20\x40\x39\x02\xaa\x05\x37\xbb\xbb\xbb\x95"
          b"\xe0\x87\x0e\xa9\xe2\x8f\x0f\xa9\xe4\x97\x10\xa9\xe6\x9f\x11\xa9")
HUBARM = b"\x03\x20\x40\x39\x03\xaa\x05\x36\xe3\x13\x48\xa9\x03\x10\x06\xa9"
# agy 1.5.30 / 1.6.0 arm64 layouts: CLI result saved via str/str/mov
# instead of stp saves; hub AuthResult in x3, check in w4, token pair
# attached at +0x60. Byte patterns copied from the official mac-arm64
# builds (1.5.30); 1.5.24 still uses the old layouts above.
CLIARM_1530 = (b"\x02\x20\x40\x39\x62\x0b\x00\x37\x38\xcc\xfe\x97"
               b"\xe0\x53\x00\xf9\xe1\x2f\x00\xf9\xe0\x03\x7c\xb2")
HUBARM_X3 = b"\x64\x20\x40\x39\xa4\x01\x00\x36\xe4\x17\x4a\xa9\x64\x14\x06\xa9"


def build_pe(path, hub=HUB64, cli=CLI64):
    code = bytearray(b"\x90" * 512)
    code[0x40:0x40 + len(cli)] = cli
    code[0x100:0x100 + len(hub)] = hub
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 1, 0, 0, 0, 0, 0)
    sec = 0x80 + 24
    hdr[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<II", hdr, sec + 16, len(code), 0x200)
    struct.pack_into("<I", hdr, sec + 36, 0x20000000)
    with open(path, "wb") as f:
        f.write(hdr + code)
    return 0x200 + 0x40 + 9, 0x200 + 0x100  # cli fix off, hub fix off


def build_macho(path, cli=CLIARM, hub=HUBARM):
    code_off = 0x200
    code = bytearray(b"\x00" * 512)
    code[0x40:0x40 + 8] = CLIARM_CTX
    code[0x48:0x48 + len(cli)] = cli
    code[0x100:0x100 + len(hub)] = hub
    total = code_off + len(code)
    seg = bytearray()
    seg += struct.pack("<II", 0x19, 72 + 80)
    seg += b"__TEXT\0\0\0\0\0\0\0\0\0\0"
    seg += struct.pack("<QQQQiiII", 0, total, 0, total, 7, 5, 1, 0)
    sect = bytearray()
    sect += b"__text\0\0\0\0\0\0\0\0\0\0"
    sect += b"__TEXT\0\0\0\0\0\0\0\0\0\0"
    sect += struct.pack("<QQ", 0, len(code))
    sect += struct.pack("<I", code_off)
    sect += struct.pack("<IIIIIIII", 2, 0, 0, 0x80000400, 0, 0, 0, 0)
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(seg), 0, 0)
    blob = bytearray(total)
    blob[0:32] = hdr
    blob[32:32 + len(seg)] = seg + sect
    blob[code_off:code_off + len(code)] = code
    with open(path, "wb") as f:
        f.write(blob)
    return code_off + 0x48, code_off + 0x100


def lifecycle(path, cli_off, hub_off, cli_fix, hub_fix):
    orig = open(path, "rb").read()
    st = lambda: ap.gate_status(path, ap.AGY_GATES)[0]
    assert st() == "unpatched", st()
    # full patch: both families at once
    assert ap.gate_patch(path, ap.AGY_GATES, "agy-test"), "patch failed"
    data = open(path, "rb").read()
    assert data[cli_off:cli_off + len(cli_fix)] == cli_fix, "cli gate not written"
    assert data[hub_off:hub_off + len(hub_fix)] == hub_fix, "hub gate not written"
    assert st() == "patched", st()
    assert open(path + ap.BAK, "rb").read() == orig, "backup is not pristine"
    # restore is byte-identical
    assert ap.restore_file(path, lambda p: ap.gate_status(p, ap.AGY_GATES))
    assert open(path, "rb").read() == orig, "restore mismatch"
    assert st() == "unpatched", st()
    os.unlink(path + ap.BAK)

    # partial state (old patcher: CLI gate only) + pristine backup present
    with open(path, "r+b") as f:
        f.seek(cli_off)
        f.write(cli_fix)
    shutil.copy2(path, path + ".tmp")
    with open(path + ap.BAK, "wb") as f:
        f.write(orig)
    os.unlink(path + ".tmp")
    assert st() == "partial", st()
    assert ap.gate_patch(path, ap.AGY_GATES, "agy-test"), "partial upgrade failed"
    data = open(path, "rb").read()
    assert data[hub_off:hub_off + len(hub_fix)] == hub_fix, "hub gate not added"
    assert open(path + ap.BAK, "rb").read() == orig, "pristine backup overwritten!"
    assert st() == "patched", st()
    assert ap.restore_file(path, lambda p: ap.gate_status(p, ap.AGY_GATES))
    assert open(path, "rb").read() == orig
    os.unlink(path + ap.BAK)


def manager_lifecycle(path, fix_off, fix):
    """Manager/hub x64 gate: pick the right layout, patch, verify, restore."""
    orig = open(path, "rb").read()
    st = lambda: ap.gate_status(path, ap.MANAGER_GATE)[0]
    assert st() == "unpatched", st()
    assert ap.gate_patch(path, ap.MANAGER_GATE, "manager-test"), "patch failed"
    data = open(path, "rb").read()
    assert data[fix_off:fix_off + len(fix)] == fix, "manager gate not written"
    assert st() == "patched", st()
    assert open(path + ap.BAK, "rb").read() == orig, "backup is not pristine"
    assert ap.restore_file(path, lambda p: ap.gate_status(p, ap.MANAGER_GATE))
    assert open(path, "rb").read() == orig, "restore mismatch"
    assert st() == "unpatched", st()
    os.unlink(path + ap.BAK)


def main():
    tmp = tempfile.mkdtemp(prefix="agy-multi-")
    try:
        pe = os.path.join(tmp, "agy.exe")
        cli_off, hub_off = build_pe(pe)
        lifecycle(pe, cli_off, hub_off,
                  ap.CLI_GATE_X64.fix, ap.MANAGER_GATE_X64.fix)
        print("PE x64: full patch / restore / partial upgrade OK")

        pe140 = os.path.join(tmp, "agy-1.4.0.exe")
        cli_off, hub_off = build_pe(pe140, cli=CLI64_140)
        lifecycle(pe140, cli_off, hub_off,
                  ap.CLI_GATE_X64_140.fix, ap.MANAGER_GATE_X64.fix)
        print("PE x64 (agy 1.4.0 CLI layout): patch / restore / partial upgrade OK")

        pe1532 = os.path.join(tmp, "agy-1.6.2.exe")
        cli_off, hub_off = build_pe(pe1532, cli=CLI64_1532, hub=HUB64_1530)
        lifecycle(pe1532, cli_off, hub_off,
                  ap.CLI_GATE_X64_1532.fix, ap.MANAGER_GATE_X64_1530.fix)
        print("PE x64 (agy 1.5.32+ CLI / 1.5.30+ hub layouts): patch / "
              "restore / partial upgrade OK")

        pe166 = os.path.join(tmp, "agy-1.6.6.exe")
        cli_off, hub_off = build_pe(pe166, cli=CLI64_1532, hub=HUB64_166)
        lifecycle(pe166, cli_off, hub_off,
                  ap.CLI_GATE_X64_1532.fix, ap.MANAGER_GATE_X64_166.fix)
        print("PE x64 (agy 1.6.6 hub layout): patch / restore / "
              "partial upgrade OK")

        for label, hub, gate in (("rsp+0x70", HUB64, ap.MANAGER_GATE_X64),
                                 ("rsp+0x78", HUB64_78, ap.MANAGER_GATE_X64_78),
                                 ("rsp+disp32", HUB64_1530,
                                  ap.MANAGER_GATE_X64_1530),
                                 ("rsp+disp32-nop", HUB64_166,
                                  ap.MANAGER_GATE_X64_166)):
            mgr = os.path.join(tmp, "language_server-%s.exe" % label.replace("+", "_"))
            build_pe(mgr, hub=hub)
            manager_lifecycle(mgr, 0x200 + 0x100, gate.fix)
            print("Manager x64 gate (%s): patch / restore OK" % label)

        mo = os.path.join(tmp, "agy")
        cli_off, hub_off = build_macho(mo)
        lifecycle(mo, cli_off, hub_off,
                  ap.CLI_GATE_ARM64.fix, ap.MANAGER_GATE_ARM64.fix)
        print("Mach-O arm64: full patch / restore / partial upgrade OK")

        mo1530 = os.path.join(tmp, "agy-1.5.30")
        cli_off, hub_off = build_macho(mo1530, cli=CLIARM_1530, hub=HUBARM_X3)
        lifecycle(mo1530, cli_off, hub_off,
                  ap.CLI_GATE_ARM64_1530.fix, ap.MANAGER_GATE_ARM64_X3.fix)
        print("Mach-O arm64 (agy 1.5.30+ layouts): patch / restore / "
              "partial upgrade OK")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("ALL MULTI-GATE TESTS PASSED")


if __name__ == "__main__":
    sys.exit(main())
