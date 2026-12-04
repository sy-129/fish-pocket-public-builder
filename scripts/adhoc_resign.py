#!/usr/bin/env python3
"""ad-hoc 深度重签：按 Mach-O 魔数全量盘点，再由内到外逐对象签名并校验。

用法: python3 adhoc_resign.py <DshIOS.app> [--timeout 900]

要点
- 盘点不看扩展名：所有普通文件读前 4 字节判 thin/fat（32/64、双端），ar 静态库单独记账
- 解析 header 的 endian 与 filetype，排除 MH_OBJECT；MH_EXECUTE/DYLIB/BUNDLE 等视为可加载
- bundle 以 Info.plist（含 Versions/Current/Resources 旧布局）与 CFBundleExecutable 映射到真实 Mach-O
- 只有"含代码的 bundle"按目录签；纯资源 bundle 只记录、跳过、不删除
- 每个真实 Mach-O 归一到"最近的有效 bundle 可执行"或"自身"，去重后再签名
- 排序按路径深度降序（子先父后），主 App 最后单独签
- 每个对象签完立即 codesign --verify 校验；最后整体 deep strict + 调用方复验
"""

import os
import plistlib
import struct
import subprocess
import sys
import time

MH_OBJECT = 0x1
LOADABLE_FILETYPES = {
    0x2: "MH_EXECUTE",
    0x6: "MH_DYLIB",
    0x7: "MH_DYLINKER",
    0x8: "MH_BUNDLE",
    0xB: "MH_KEXT_BUNDLE",
    0x9: "MH_DYLIB_STUB",
}
BUNDLE_SUFFIXES = (".framework", ".appex", ".bundle", ".xpc", ".app")
AR_MAGIC = b"!<arch>\n"


class MachO:
    __slots__ = ("container", "bits", "endian", "filetype", "ncmds", "sizeofcmds", "note")

    def __init__(self, container, bits=None, endian=None, filetype=None, ncmds=0, sizeofcmds=0, note=""):
        self.container = container
        self.bits = bits
        self.endian = endian
        self.filetype = filetype
        self.ncmds = ncmds
        self.sizeofcmds = sizeofcmds
        self.note = note

    @property
    def is_loadable(self):
        return self.container in ("thin", "fat") and self.filetype in LOADABLE_FILETYPES

    @property
    def filetype_name(self):
        return LOADABLE_FILETYPES.get(self.filetype, "MH_OBJECT" if self.filetype == MH_OBJECT else ("0x%x" % self.filetype if self.filetype is not None else "?"))

    def __str__(self):
        return "%s%s%s filetype=%s(%s) ncmds=%s%s" % (
            self.container,
            "" if self.bits is None else "%d" % self.bits,
            "" if self.endian is None else ("LE" if self.endian == "<" else "BE"),
            self.filetype_name,
            "0x%x" % self.filetype if self.filetype is not None else "?",
            self.ncmds,
            (" " + self.note) if self.note else "",
        )


def _u32(buf, off, endian):
    if off + 4 > len(buf):
        return None
    return struct.unpack(endian + "I", buf[off:off + 4])[0]


RAW_THIN = {
    b"\xfe\xed\xfa\xce": (32, ">", 0xFEEDFACE),
    b"\xce\xfa\xed\xfe": (32, "<", 0xFEEDFACE),
    b"\xfe\xed\xfa\xcf": (64, ">", 0xFEEDFACF),
    b"\xcf\xfa\xed\xfe": (64, "<", 0xFEEDFACF),
}
RAW_FAT = {
    b"\xca\xfe\xba\xbe": (32, ">"),
    b"\xbe\xba\xfe\xca": (32, "<"),
    b"\xca\xfe\xba\xbf": (64, ">"),
    b"\xbf\xba\xfe\xca": (64, "<"),
}


def probe_macho(path):
    """按原始魔数字节判定 thin/fat（32/64、双端）与 filetype。"""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return None
    if len(head) < 4:
        return None
    if head[:8] == AR_MAGIC:
        return MachO("ar", note="static archive")
    magic = head[:4]
    if magic in RAW_THIN:
        bits, endian, _ = RAW_THIN[magic]
        filetype = _u32(head, 12, endian)
        ncmds = _u32(head, 16, endian) or 0
        sizeofcmds = _u32(head, 20, endian) or 0
        return MachO("thin", bits, endian, filetype, ncmds, sizeofcmds)
    if magic in RAW_FAT:
        bits, endian = RAW_FAT[magic]
        return MachO("fat", bits, endian, None, 0, 0, note="fat binary")
    return None


def code_signature(path):
    """返回 (has_slot, dataoff, datasize)；thin 用原始魔数判端序，fat 返回 (None,0,0)。"""
    try:
        with open(path, "rb") as f:
            data = f.read(1 << 16)
    except OSError:
        return (None, 0, 0)
    if len(data) < 32:
        return (None, 0, 0)
    magic = data[:4]
    if magic not in RAW_THIN:
        return (None, 0, 0)
    _, endian, _ = RAW_THIN[magic]
    ncmds = _u32(data, 16, endian) or 0
    sizeofcmds = _u32(data, 20, endian) or 0
    need = 32 + sizeofcmds
    if len(data) < need:
        try:
            with open(path, "rb") as f:
                data = f.read(need)
        except OSError:
            return (None, 0, 0)
        if len(data) < need:
            return (None, 0, 0)
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd = _u32(data, off, endian)
        size = _u32(data, off + 4, endian)
        if cmd == 0x1D:
            return (True, _u32(data, off + 8, endian), _u32(data, off + 12, endian))
        if not size or size < 8:
            break
        off += size
    return (False, 0, 0)


def bundle_info_plist(bundle):
    for rel in ("Info.plist", os.path.join("Resources", "Info.plist"),
                os.path.join("Versions", "Current", "Resources", "Info.plist")):
        cand = os.path.join(bundle, rel)
        if os.path.isfile(cand):
            return cand
    return None


def bundle_executable(bundle):
    """返回 (exe_path or None, reason)。reason: ok / no-plist / no-executable-key / exe-missing。"""
    plist = bundle_info_plist(bundle)
    if not plist:
        return (None, "no-plist")
    try:
        with open(plist, "rb") as f:
            meta = plistlib.load(f)
    except Exception:
        return (None, "bad-plist")
    exe = meta.get("CFBundleExecutable")
    if not exe:
        return (None, "no-executable-key")
    candidates = [
        os.path.join(bundle, exe),
        os.path.join(bundle, "Versions", "Current", exe),
    ]
    versions = os.path.join(bundle, "Versions")
    if os.path.isdir(versions):
        for name in sorted(os.listdir(versions)):
            candidates.append(os.path.join(versions, name, exe))
    for cand in candidates:
        if os.path.isfile(cand):
            return (cand, "ok")
    return (None, "exe-missing")


def scan(app):
    """盘点：所有普通文件按魔数判 Mach-O；bundle 按 Info.plist 映射可执行。"""
    macho_files = []
    ar_files = []
    for root, dirs, files in os.walk(app):
        dirs[:] = [d for d in dirs if d != "_CodeSignature"]
        for fn in files:
            full = os.path.join(root, fn)
            if os.path.islink(full):
                continue
            info = probe_macho(full)
            if info is None:
                continue
            if info.container == "ar":
                ar_files.append((full, info))
            else:
                macho_files.append((full, info))

    bundles = []
    for root, dirs, files in os.walk(app):
        dirs[:] = [d for d in dirs if d != "_CodeSignature"]
        for d in list(dirs):
            full = os.path.join(root, d)
            if os.path.islink(full):
                continue
            if not d.endswith(BUNDLE_SUFFIXES) and bundle_info_plist(full) is None:
                continue
            bundles.append(full)

    code_bundles, resource_bundles, bundle_errors = [], [], []
    exe_to_bundle = {}
    for b in bundles:
        exe, reason = bundle_executable(b)
        if reason == "ok":
            info = probe_macho(exe)
            if info is not None and info.is_loadable:
                code_bundles.append((b, exe, info))
                exe_to_bundle[os.path.abspath(exe)] = b
            else:
                bundle_errors.append((b, "executable 不是可加载 Mach-O (%s)" % (info if info else "无法识别")))
        elif reason == "exe-missing":
            bundle_errors.append((b, "Info.plist 声明了 CFBundleExecutable 但文件缺失"))
        else:
            resource_bundles.append((b, reason))
    return macho_files, ar_files, code_bundles, resource_bundles, bundle_errors, exe_to_bundle


def build_targets(app, macho_files, code_bundles, exe_to_bundle, skip_paths=()):
    """把每个 Mach-O 归到最近 code bundle 可执行，或自身；去重后按深度降序。"""
    bundle_dirs = sorted({os.path.abspath(b) for b, _, _ in code_bundles}, key=len, reverse=True)
    targets = {}
    standalone = []
    skip = {os.path.abspath(x) for x in skip_paths}
    for path, info in macho_files:
        ap = os.path.abspath(path)
        if not info.is_loadable or ap in skip:
            continue
        if ap in exe_to_bundle:
            b = exe_to_bundle[ap]
            targets[os.path.abspath(b)] = (os.path.abspath(b), "bundle")
            continue
        owner = None
        for b in bundle_dirs:
            if ap.startswith(b + os.sep):
                owner = b
                break
        if owner:
            targets[owner] = (owner, "bundle")
        else:
            targets[ap] = (ap, "dylib" if path.endswith(".dylib") else "macho")
            standalone.append(ap)

    def depth(p):
        return p.count(os.sep)

    items = [(p, k) for p, k in targets.values()]
    items.sort(key=lambda t: (-depth(t[0]), t[0]))
    return items, standalone


def run_codesign(args, timeout):
    started = time.time()
    try:
        proc = subprocess.run(["codesign"] + args, capture_output=True, timeout=timeout)
        return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"), time.time() - started, False
    except subprocess.TimeoutExpired as exc:
        return None, (exc.stdout or b"").decode("utf-8", "replace"), (exc.stderr or b"").decode("utf-8", "replace"), time.time() - started, True
    except FileNotFoundError:
        print("找不到 codesign（需在 macOS 上运行）")
        sys.exit(2)


def main():
    if len(sys.argv) < 2:
        print("用法: adhoc_resign.py <app> [--timeout N]")
        return 2
    app = os.path.abspath(sys.argv[1])
    timeout = 900
    if "--timeout" in sys.argv:
        timeout = int(sys.argv[sys.argv.index("--timeout") + 1])
    if not os.path.isdir(app):
        print("不是目录: %s" % app)
        return 2

    with open(os.path.join(app, "Info.plist"), "rb") as f:
        meta = plistlib.load(f)
    bundle_id = meta.get("CFBundleIdentifier")
    exe_name = meta.get("CFBundleExecutable") or "DshIOS"
    main_bin = os.path.join(app, exe_name)
    print("主 App: %s" % app)
    print("Bundle ID: %s" % bundle_id)
    print("主二进制: %s" % main_bin)

    main_info = probe_macho(main_bin)
    print("主二进制类型: %s" % (main_info if main_info else "无法识别"))
    before = code_signature(main_bin)
    print("签名槽（前）: 存在=%s dataoff=%s datasize=%s" % before)

    macho_files, ar_files, code_bundles, resource_bundles, bundle_errors, exe_to_bundle = scan(app)
    print("盘点: Mach-O 文件 %d 个（可加载 %d 个）、ar 静态库 %d 个" % (
        len(macho_files), sum(1 for _, i in macho_files if i.is_loadable), len(ar_files)))
    print("代码 bundle: %d 个 | 资源 bundle: %d 个" % (len(code_bundles), len(resource_bundles)))
    for b, info in ar_files[:5]:
        print("  记录 ar: %s" % os.path.relpath(b, app))
    for b, reason in resource_bundles[:10]:
        print("  跳过资源 bundle (%s): %s" % (reason, os.path.relpath(b, app)))
    non_loadable = [(p, i) for p, i in macho_files if not i.is_loadable]
    for p, i in non_loadable[:10]:
        print("  非可加载 Mach-O 记录: %s (%s)" % (os.path.relpath(p, app), i.filetype_name))
    if bundle_errors:
        for b, err in bundle_errors:
            print("错误: bundle 声明可执行但不可签 —— %s: %s" % (os.path.relpath(b, app), err))
        print("中止: bundle 与可执行映射不一致")
        return 1

    items, standalone = build_targets(app, macho_files, code_bundles, exe_to_bundle, skip_paths=[main_bin])
    print("签名目标: %d 个（代码 bundle %d / 独立 Mach-O %d）" % (len(items), len(code_bundles), len(standalone)))

    failed = []
    signed_bundles = 0
    signed_files = 0
    for idx, (path, kind) in enumerate(items, 1):
        rel = os.path.relpath(path, app)
        rc, out, err, elapsed, timed_out = run_codesign(["--force", "--sign", "-", "--timestamp=none", path], timeout)
        if timed_out:
            print("[%d/%d] 超时 %.1fs %s (%s)" % (idx, len(items), elapsed, rel, kind))
            failed.append((rel, "timeout"))
            break
        if rc != 0:
            print("[%d/%d] 失败 rc=%d %.1fs %s (%s)" % (idx, len(items), rc, elapsed, rel, kind))
            if err.strip():
                print("  stderr: " + err.strip().splitlines()[-1][:400])
            failed.append((rel, "rc=%d" % rc))
            break
        vrc, vout, verr, velapsed, vtimeout = run_codesign(["--verify", "--strict", "--verbose=2", path], timeout)
        if vtimeout or vrc != 0:
            print("[%d/%d] 签后校验失败 rc=%s %.1fs %s (%s)" % (idx, len(items), vrc, velapsed, rel, kind))
            if verr.strip():
                print("  stderr: " + verr.strip().splitlines()[-1][:400])
            failed.append((rel, "verify-failed"))
            break
        if kind == "bundle":
            signed_bundles += 1
        else:
            signed_files += 1
        print("[%d/%d] ok 签 %.2fs 验 %.2fs %s (%s)" % (idx, len(items), elapsed, velapsed, rel, kind))

    if failed:
        print("中止: 首个失败对象 %s，共 %d 个失败" % (failed[0], len(failed)))
        return 1

    rc, out, err, elapsed, timed_out = run_codesign(["--force", "--sign", "-", "--timestamp=none", app], timeout * 3)
    if timed_out or rc != 0:
        print("主 App 签名失败 rc=%s %.1fs" % (rc, elapsed))
        if err.strip():
            print("  stderr: " + err.strip().splitlines()[-1][:400])
        return 1
    print("主 App 签名 ok %.2fs" % elapsed)

    after = code_signature(main_bin)
    print("签名槽（后）: 存在=%s dataoff=%s datasize=%s" % after)

    rc, out, err, elapsed, timed_out = run_codesign(["--verify", "--deep", "--strict", "--verbose=2", app], timeout * 3)
    print("最终 deep strict: rc=%s %.1fs" % (rc, elapsed))
    if timed_out or rc != 0:
        for line in [l for l in err.splitlines() if l.strip()][-15:]:
            print("  " + line[:300])
        return 1

    print("汇总: 盘点 Mach-O %d（可加载 %d）| 代码 bundle %d（已签 %d）| 独立代码 %d（已签 %d）| 资源 bundle 跳过 %d | ar 记录 %d" % (
        len(macho_files), sum(1 for _, i in macho_files if i.is_loadable),
        len(code_bundles), signed_bundles, len(standalone), signed_files,
        len(resource_bundles), len(ar_files)))
    print("结果: Bundle ID=%s | profile=无 | deep strict 通过" % bundle_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
