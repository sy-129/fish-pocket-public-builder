#!/usr/bin/env python3
"""本地纯 stdlib 测试：构造假 .app，验证盘点/跳过/排序/端序。"""
import importlib.util
import os
import plistlib
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("adhoc_resign", os.path.join(HERE, "adhoc_resign.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def thin64_le(filetype=2):
    return struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, filetype, 0, 0, 0, 0)


def thin32_be(filetype=2):
    return struct.pack(">IiiIIII", 0xFEEDFACE, 12, 9, filetype, 0, 0, 0)


def fat32_be():
    return struct.pack(">II", 0xCAFEBABE, 1) + b"\0" * 16


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def plist(path, payload):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        plistlib.dump(payload, f)


def build_app(root):
    app = os.path.join(root, "DshIOS.app")
    write(os.path.join(app, "DshIOS"), thin64_le())
    plist(os.path.join(app, "Info.plist"), {"CFBundleIdentifier": "com.test.app", "CFBundleExecutable": "DshIOS"})

    # 1) 代码 framework（含嵌套子 framework）
    fw = os.path.join(app, "Frameworks", "A.framework")
    write(os.path.join(fw, "A"), thin64_le())
    plist(os.path.join(fw, "Info.plist"), {"CFBundleExecutable": "A"})
    sub = os.path.join(fw, "Frameworks", "B.framework")
    write(os.path.join(sub, "B"), thin64_le())
    plist(os.path.join(sub, "Info.plist"), {"CFBundleExecutable": "B"})

    # 2) 无扩展名的 Mach-O（node 侧的习惯）
    write(os.path.join(app, "nodejs-project", "bin", "noext"), thin64_le())

    # 3) 带 .so 后缀的 Mach-O
    write(os.path.join(app, "lib", "mod.so"), thin64_le())

    # 4) 大端 32 位 thin
    write(os.path.join(app, "Frameworks", "BE32.dylib"), thin32_be())

    # 5) fat 二进制
    write(os.path.join(app, "Frameworks", "Fat.dylib"), fat32_be())

    # 6) 纯资源 bundle：有 Info.plist 但没有 CFBundleExecutable
    res = os.path.join(app, "SwiftMath.bundle", "mathFonts.bundle")
    plist(os.path.join(res, "Info.plist"), {"CFBundleName": "mathFonts"})
    write(os.path.join(res, "font.ttf"), b"\0\1\0\0fake-font")

    # 6.5) Foo.framework：本体的可执行 → 归目录；内部 helper/dylib → 必须独立
    foo = os.path.join(app, "Frameworks", "Foo.framework")
    write(os.path.join(foo, "Foo"), thin64_le())
    plist(os.path.join(foo, "Info.plist"), {"CFBundleExecutable": "Foo"})
    write(os.path.join(foo, "Helpers", "helper"), thin64_le())          # 无后缀
    write(os.path.join(foo, "libextra.dylib"), thin64_le())            # .dylib

    # 7) MH_OBJECT（可加载但不应作为签名目标）
    write(os.path.join(app, "obj", "blob.o"), thin64_le(filetype=1))

    # 8) ar 静态库
    write(os.path.join(app, "lib", "libstatic.a"), b"!<arch>\n" + b"\0" * 64)

    # 9) 声明可执行但缺失 → 应报错
    bad = os.path.join(app, "Broken.framework")
    plist(os.path.join(bad, "Info.plist"), {"CFBundleExecutable": "Missing"})
    return app


def main():
    tmp = tempfile.mkdtemp(prefix="resign-test-")
    app = build_app(tmp)
    macho_files, ar_files, code_bundles, resource_bundles, bundle_errors, exe_map = mod.scan(app)

    names = lambda items: sorted(os.path.relpath(p, app) for p, *_ in items)

    def check(label, cond, detail=""):
        print(("PASS " if cond else "FAIL ") + label + (("  " + detail) if detail and not cond else ""))
        return cond

    ok = True
    ok &= check("无扩展名 Mach-O 被发现", "nodejs-project/bin/noext" in names(macho_files), str(names(macho_files)))
    ok &= check(".so Mach-O 被发现", "lib/mod.so" in names(macho_files), str(names(macho_files)))
    ok &= check("ar 静态库单独记账", len(ar_files) == 1, str(names(ar_files)))
    ok &= check("资源 bundle 被跳过", any("mathFonts.bundle" in os.path.relpath(p, app) for p, _ in resource_bundles))
    ok &= check("可执行缺失的 bundle 报错", any("Broken.framework" in os.path.relpath(p, app) for p, _ in bundle_errors), str(bundle_errors))

    be = [i for p, i in macho_files if p.endswith("BE32.dylib")][0]
    ok &= check("大端 32 位识别为 BE", be.endian == ">" and be.bits == 32, str(be))
    fat = [i for p, i in macho_files if p.endswith("Fat.dylib")][0]
    ok &= check("fat 识别为 fat32", fat.container == "fat" and fat.bits == 32, str(fat))
    obj = [i for p, i in macho_files if p.endswith("blob.o")][0]
    ok &= check("MH_OBJECT 非可加载", not obj.is_loadable, str(obj))

    items, standalone = mod.build_targets(app, macho_files, code_bundles, exe_map,
                                           skip_paths=[os.path.join(app, "DshIOS")])
    order = [os.path.relpath(p, app) for p, _ in items]
    idx_b = next(i for i, p in enumerate(order) if p.endswith("B.framework"))
    idx_a = next(i for i, p in enumerate(order) if p.endswith("A.framework") and "Frameworks/A.framework" in p)
    ok &= check("子框架先于父框架", idx_b < idx_a, "order=%s" % order)
    ok &= check("独立 Mach-O 进入目标", any("noext" in p for p in order) and any("mod.so" in p for p in order), str(order))
    ok &= check("MH_OBJECT 不进目标", not any("blob.o" in p for p in order), str(order))
    ok &= check("资源 bundle 不进目标", not any("mathFonts" in p for p in order), str(order))

    # --- 新增：Foo.framework 的合并/独立判定与精确目标数 ---
    has_foo_bundle = any(p == "Frameworks/Foo.framework" for p in order)
    has_helper = any(p == "Frameworks/Foo.framework/Helpers/helper" for p in order)
    has_extra = any(p == "Frameworks/Foo.framework/libextra.dylib" for p in order)
    ok &= check("Foo.framework 本体按目录签", has_foo_bundle, str(order))
    ok &= check("Foo 内无后缀 helper 独立成目标", has_helper, str(order))
    ok &= check("Foo 内 libextra.dylib 独立成目标", has_extra, str(order))
    idx_helper = order.index("Frameworks/Foo.framework/Helpers/helper") if has_helper else 999
    idx_extra = order.index("Frameworks/Foo.framework/libextra.dylib") if has_extra else 999
    idx_foo = order.index("Frameworks/Foo.framework") if has_foo_bundle else -1
    ok &= check("helper 先于父 Foo.framework", idx_helper < idx_foo, "helper=%d foo=%d" % (idx_helper, idx_foo))
    ok &= check("libextra 先于父 Foo.framework", idx_extra < idx_foo, "extra=%d foo=%d" % (idx_extra, idx_foo))
    ok &= check("精确目标数 = 9（3 bundle + 6 独立）", len(order) == 9, "len=%d %s" % (len(order), order))
    ok &= check("独立 Mach-O 计数 = 6", len(standalone) == 6, "standalone=%d" % len(standalone))

    print("\n全部通过" if ok else "\n存在失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
