import base64, hashlib, json, os, struct, subprocess, sys, urllib.request, zipfile
from pathlib import Path
import tomllib

work = Path.cwd()
out = work / "out"
out.mkdir(exist_ok=True)

def get_url(url):
    req = urllib.request.Request(url, headers={"User-Agent": "ci-helper"})
    tok = os.environ.get("GH_TOKEN")
    if tok and url.startswith("https://api.github.com"):
        req.add_header("Authorization", f"token {tok}")
    return urllib.request.urlopen(req, timeout=120).read()

(work / "BootShim.S").write_bytes(get_url("https://github.com/UniXNU/uefi-sheng/raw/66421cb7bb5694843aec8de1ca3d1de4c20cca38/BootShim/BootShim.S"))
subprocess.run(["clang", "--target=aarch64-none-elf", "-c", "-DFD_BASE=0xA7100000", "-DFD_SIZE=0x300000", "-DREQUIRES_KERNEL_HEADER=1", "BootShim.S", "-o", "shim.o"], check=True)
subprocess.run(["llvm-objcopy", "-O", "binary", "shim.o", str(out / "shim_192.bin")], check=True)
shim = (out / "shim_192.bin").read_bytes()
assert len(shim) == 192, len(shim)
assert shim[56:60] == b"ARM\x64", shim[56:60]
vals = struct.unpack_from("<QQ", shim, 8)
assert vals == (0xA7100000, 192 + 0x300000), vals
print("BootShim verified:", len(shim), vals, hashlib.sha256(shim).hexdigest())

subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", str(out / "hardware.dtb"), str(work / "hardware.dts")], check=True)
dtb = (out / "hardware.dtb").read_bytes()
assert dtb[:4] == b"\xd0\x0d\xfe\xed" and struct.unpack_from(">I", dtb, 4)[0] == len(dtb)
print("hardware.dtb size:", len(dtb), hashlib.sha256(dtb).hexdigest())

uni_sha = "0c1bac3d51a3009dca1708b15a5198f4b43d057a"
uz = get_url(f"https://codeload.github.com/UniXNU/UniXNU/zip/{uni_sha}")
(work / "uni.zip").write_bytes(uz)
zipfile.ZipFile(work / "uni.zip").extractall(work / "uni_src")
uni_root = next((work / "uni_src").iterdir())
sys.path.insert(0, str(uni_root))

soc_toml_bytes = get_url("https://github.com/loolooc/UniXNU-sm8650-common/raw/0ecf7ae0e65eae5f1771edf2c94d93b09b3cf0ef/soc.toml")
(work / "soc.toml").write_bytes(soc_toml_bytes)

gh_headers = {"Authorization": f"token {os.environ['GH_TOKEN']}"} if os.environ.get("GH_TOKEN") else {}
req = urllib.request.Request("https://api.github.com/repos/limingerf/UniXNU-tb710fu/branches/main", headers={"User-Agent": "ci-helper", **gh_headers})
dev_sha = json.loads(urllib.request.urlopen(req, timeout=60).read())["commit"]["sha"]
board_bytes = get_url(f"https://github.com/limingerf/UniXNU-tb710fu/raw/{dev_sha}/board.toml")
(work / "board.toml").write_bytes(board_bytes)
check_adt_src = get_url(f"https://github.com/limingerf/UniXNU-tb710fu/raw/{dev_sha}/tools/check_adt_identity.py")
(work / "check_adt_identity.py").write_bytes(check_adt_src)

from scripts.unixnu import devicetree as dt_mod, profiles as prof_mod
arch_profile_path = uni_root / "profiles/os/macos-27.3-26C5035r/profile.toml"
os_toml = tomllib.loads(arch_profile_path.read_text())
arch_name = os_toml.get("os", {}).get("arch", "arm64")
arch_toml = tomllib.loads((uni_root / "profiles/arch" / arch_name / "profile.toml").read_text())
soc_toml = tomllib.loads((work / "soc.toml").read_text())
dev_toml = tomllib.loads((work / "board.toml").read_text())

merged = {}
for part in (arch_toml, soc_toml, os_toml, dev_toml):
    merged = prof_mod.merge(merged, part)
overrides = merged.pop("os_overrides", {})
merged = prof_mod.merge(merged, overrides.get("macos-27.3-26C5035r", {}))

merged.setdefault("payload", {}).setdefault("adt", {})["packed_data_ramdisk"] = True
merged["payload"]["title"] = "UniXNU"
merged["payload"].setdefault("size_mib", 86)

adt_bytes = dt_mod.generate(out / "hardware.dtb", merged, unique_chip_id="0xcb0de6ad", data=True, trust=True, addon=True, root_policies=False)
(out / "kernel.macho.adt").write_bytes(adt_bytes)
print("kernel.macho.adt size:", len(adt_bytes), hashlib.sha256(adt_bytes).hexdigest())

# run official check_adt_identity.py
subprocess.run([sys.executable, str(work / "check_adt_identity.py"), "--adt", str(out / "kernel.macho.adt"), "--require-model", "Mac17,11"], check=True)

# deeper baseline checks: /arm-io base 0x17000000, intc props, PackedRAMDisk mapping
sys.path.insert(0, str(work))
import check_adt_identity as cai
root_props, children = cai.read_nodes(adt_bytes)
arm_io = next(c for c in children if cai.name_of(c) == "arm-io")
arm_props = {k: v for k, v in arm_io[0] if k != "name"}
ranges = struct.unpack("<3Q", arm_props["ranges"])
assert ranges[1] == 0x17000000, f"arm-io ranges base={hex(ranges[1])}"
intc = next((n for n in arm_io[1] if cai.name_of(n) == "intc"), None)
assert intc is not None, "missing /arm-io/intc"
intc_p = {k: v for k, v in intc[0] if k != "name"}
assert intc_p["compatible"] == b"arm,gic-v3\0"
assert intc_p["#interrupt-cells"] == struct.pack("<I", 3)
chosen = next(c for c in children if cai.name_of(c) == "chosen")
mmap = next(c for c in chosen[1] if cai.name_of(c) == "memory-map")
mmap_keys = [k for k, _ in mmap[0] if k != "name"]
assert "PackedRAMDisk" in mmap_keys and "TrustCache" in mmap_keys and "GpuAddon" in mmap_keys, mmap_keys

# unixnu.toml via payload.py exact formula
spec = merged["payload"]
line = " ".join(spec["kernel_args"])
assert "data-reset" not in line
config = (f'version = 1\n[boot]\ntimeout = {spec.get("timeout", 3)}\ndefault = "xnu"\n'
          f'[kits]\nautoload = false\n[[entry]]\nid = "xnu"\ntitle = "UniXNU"\ntype = "xnu"\n'
          f'path = "Payloads/kernel.macho"\ninitrd = "Payloads/scratch-data.img"\nargs = "{line}"\n'
          '[[entry]]\nid = "reset"\ntitle = "Restart"\ntype = "action"\naction = "reset"\n'
          '[[entry]]\nid = "shutdown"\ntitle = "Power off"\ntype = "action"\naction = "shutdown"\n')
(out / "unixnu.toml").write_text(config, encoding="utf-8")
b = config.encode()
assert b"data-reset" not in b and b"data-persist=2" in b and b"tb710fu-root-partition=unixnu" in b

meta = {
    "device_board_sha": dev_sha,
    "unixnu_commit": uni_sha,
    "arm_io_ranges": list(ranges),
    "arm_io_children": [cai.name_of(n) for n in arm_io[1]],
    "memory_map_keys": mmap_keys,
    "shim_sha256": hashlib.sha256(shim).hexdigest(),
    "hardware_dtb_sha256": hashlib.sha256(dtb).hexdigest(),
    "adt_sha256": hashlib.sha256(adt_bytes).hexdigest(),
    "kernel_args": line,
}
(out / "helper-meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
print("ALL HELPER GATES PASSED:", json.dumps(meta)[:600])
