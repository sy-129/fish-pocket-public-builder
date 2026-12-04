#!/usr/bin/env python3
"""对已编译的 .app 做 ad-hoc 深度重签（由内到外，逐个对象记录耗时/超时/stderr）。

用法: python3 adhoc_resign.py <DshIOS.app> [--timeout 900]

原则：
- 不依赖 --deep 签名；顺序自己算：嵌套 bundle（深度降序）→ 独立 dylib → 主 App
- 每个对象独立 subprocess，带超时，失败立刻非零退出并打印该对象
- 结束后用 codesign --verify --deep --strict 做最终校验（这是校验，不是签名手段）
"""

import os
import plistlib
import shutil
import struct
import subprocess
import sys
import time

BUNDLE_SUFFIXES = (".framework", ".appex", ".bundle", ".xpc")
MACHO_MAGICS = {
    0xFEEDFACE: "macho32be", 0xCEFAEDFE: "macho32le",
    0xFEEDFACF: "macho64be", 0xCFFAEDFE: "macho64le",
    0xCAFEBABE: "fatbe", 0xBEBAFECA: "fatlе",
}
LC_CODE_SIGNATURE = 0x1D


def kind_of(path):
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return None
    if len(head) < 4:
        return None
    for fmt in ("<I", ">I"):
        val = struct.unpack(fmt, head)[0]
        if val in MACHO_MAGICS:
            return MACHO_MAGICS[val]
    return None


def code_signature_load_command(path):
    """返回 (是否存在槽, dataoff, datasize, ncmds)；解析失败返回 (None, 0, 0, 0)。"""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
            if len(head) < 32:
                return (None, 0, 0, 0)
            magic_le = struct.unpack("<I", head[:4])[0]
            magic_be = struct.unpack(">I", head[:4])[0]
            if magic_le in (0xFEEDFACF, 0xFEEDFACE):
                endian = "<"
            elif magic_be in (0xFEEDFACF, 0xFEEDFACE):
                endian = ">"
            else:
                return (None, 0, 0, 0)
            ncmds = struct.unpack(endian + "I", head[16:20])[0]
            sizeofcmds = struct.unpack(endian + "I", head[20:24])[0]
            need = 32 + sizeofcmds
            f.seek(0)
            buf = f.read(need)
            if len(buf) < need:
                return (None, 0, 0, ncmds)
            off = 32
            for _ in range(ncmds):
                if off + 8 > len(buf):
                    break
                cmd = struct.unpack(endian + "I", buf[off:off + 4])[0]
                size = struct.unpack(endian + "I", buf[off + 4:off + 8])[0]
                if cmd == LC_CODE_SIGNATURE:
                    dataoff = struct.unpack(endian + "I", buf[off + 8:off + 12])[0]
                    datasize = struct.unpack(endian + "I", buf[off + 12:off + 16])[0]
                    return (True, dataoff, datasize, ncmds)
                if size < 8:
                    break
                off += size
            return (False, 0, 0, ncmds)
    except OSError as exc:
        print("  读取失败: %s" % exc)
        return (None, 0, 0, 0)


def bundle_executable(bundle):
    """读 bundle 的 CFBundleExecutable → 返回其二进制绝对路径（不存在则 None）。"""
    info = os.path.join(bundle, "Info.plist")
    if not os.path.exists(info):
        return None
    try:
        with open(info, "rb") as f:
            data = plistlib.load(f)
    except Exception as exc:
        print("  Info.plist 解析失败 %s: %s" % (bundle, exc))
        return None
    exe = data.get("CFBundleExecutable")
    if not exe:
        return None
    cand = os.path.join(bundle, exe)
    return cand if os.path.exists(cand) else None


def collect_targets(app):
    """由内到外收集要签的对象：[(路径, 类型, 其二进制)]，已排序。

    - framework/appex/bundle/xpc：读 Info.plist 的 CFBundleExecutable 定位真实二进制
    - .dylib：直接用魔数判定
    跳过 _CodeSignature 与符号链接（避免重复签同一目标）。
    """
    bundles, dylibs = [], []
    for root, dirs, files in os.walk(app):
        dirs[:] = [d for d in dirs if d != "_CodeSignature"]
        for d in list(dirs):
            full = os.path.join(root, d)
            if os.path.islink(full) or not d.endswith(BUNDLE_SUFFIXES):
                continue
            exe = bundle_executable(full)
            bundles.append((full, "bundle", exe))
        for fn in files:
            full = os.path.join(root, fn)
            if os.path.islink(full) or not fn.endswith(".dylib"):
                continue
            if kind_of(full):
                dylibs.append((full, "dylib", full))

    def depth(p):
        return p.count(os.sep)

    bundles.sort(key=lambda t: (-depth(t[0]), t[0]))
    dylibs.sort(key=lambda t: (-depth(t[0]), t[0]))
    return bundles + dylibs


def run_codesign(args, timeout):
    started = time.time()
    try:
        proc = subprocess.run(["codesign"] + args, capture_output=True, timeout=timeout)
        elapsed = time.time() - started
        return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"), elapsed, False
    except subprocess.TimeoutExpired as exc:
        elapsed = time.time() - started
        out = (exc.stdout or b"").decode("utf-8", "replace")
        err = (exc.stderr or b"").decode("utf-8", "replace")
        return None, out, err, elapsed, True
    except FileNotFoundError:
        print("找不到 codesign（需要在 macOS runner 上运行）")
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

    main_bin = os.path.join(app, os.path.basename(app)[:-4] if os.path.basename(app).endswith(".app") else "DshIOS")
    info = os.path.join(app, "Info.plist")
    with open(info, "rb") as f:
        meta = plistlib.load(f)
    bundle_id = meta.get("CFBundleIdentifier")
    exe_name = meta.get("CFBundleExecutable")
    main_bin = os.path.join(app, exe_name) if exe_name else main_bin
    print("主 App: %s" % app)
    print("Bundle ID: %s" % bundle_id)
    print("主二进制: %s (%s)" % (main_bin, kind_of(main_bin)))

    before = code_signature_load_command(main_bin)
    print("签名槽（前）: 存在=%s dataoff=%s datasize=%s ncmds=%s" % before)

    if os.path.exists(os.path.join(app, "embedded.mobileprovision")):
        print("警告: 包里已有 embedded.mobileprovision（本流程不处理描述文件）")

    targets = collect_targets(app)
    n_bundle = sum(1 for _, t, _ in targets if t == "bundle")
    n_dylib = sum(1 for _, t, _ in targets if t == "dylib")
    print("待签对象: %d 个（嵌套 bundle %d / dylib %d）" % (len(targets), n_bundle, n_dylib))
    print("bundle → executable 映射（前 5 个）:")
    shown = 0
    for path, kind, exe in targets:
        if kind != "bundle" or shown >= 5:
            continue
        rel = os.path.relpath(path, app)
        exe_rel = os.path.relpath(exe, app) if exe else "（无 Info.plist 可执行）"
        exe_kind = kind_of(exe) if exe else None
        print("  %s → %s (%s)" % (rel, exe_rel, exe_kind))
        shown += 1

    failed = []
    for idx, (path, kind, _exe) in enumerate(targets, 1):
        rel = os.path.relpath(path, app)
        args = ["--force", "--sign", "-", "--timestamp=none", path]
        rc, out, err, elapsed, timed_out = run_codesign(args, timeout)
        if timed_out:
            print("[%d/%d] 超时 %s (%.1fs) %s" % (idx, len(targets), rel, elapsed, kind))
            failed.append((rel, "timeout"))
            break
        if rc != 0:
            print("[%d/%d] 失败 rc=%d %s (%.1fs) %s" % (idx, len(targets), rc, rel, elapsed, kind))
            if err.strip():
                print("  stderr: " + err.strip().splitlines()[-1][:300])
            failed.append((rel, "rc=%d" % rc))
            break
        print("[%d/%d] ok %.2fs %s (%s)" % (idx, len(targets), elapsed, rel, kind))

    if failed:
        print("中止: %d 个对象失败/超时，首个: %s" % (len(failed), failed[0]))
        return 1

    # 主 App 最后签（带与当前 Info.plist 一致的标识；不额外改 entitlements）
    rc, out, err, elapsed, timed_out = run_codesign(
        ["--force", "--sign", "-", "--timestamp=none", app], timeout * 3)
    if timed_out:
        print("主 App 签名超时 %.1fs" % elapsed)
        return 1
    if rc != 0:
        print("主 App 签名失败 rc=%d (%.1fs)" % (rc, elapsed))
        if err.strip():
            print("  stderr: " + err.strip().splitlines()[-1][:400])
        return 1
    print("主 App 签名 ok %.2fs" % elapsed)

    after = code_signature_load_command(main_bin)
    print("签名槽（后）: 存在=%s dataoff=%s datasize=%s ncmds=%s" % after)

    print("最终校验: codesign --verify --deep --strict")
    rc, out, err, elapsed, timed_out = run_codesign(
        ["--verify", "--deep", "--strict", "--verbose=2", app], timeout * 3)
    print("校验耗时 %.1fs rc=%s" % (elapsed, rc))
    if rc != 0:
        tail = [l for l in err.splitlines() if l.strip()][-15:]
        print("校验失败，最后几行:")
        for line in tail:
            print("  " + line[:300])
        return 1

    if os.path.exists(os.path.join(app, "embedded.mobileprovision")):
        print("错误: 结束后仍存在描述文件")
        return 1

    print("结果: Bundle ID=%s | profile=无 | deep strict=通过" % bundle_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
