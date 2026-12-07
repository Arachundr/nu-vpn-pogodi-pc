# -*- coding: utf-8 -*-
"""Copy the bridge sources from build/ (single source of truth) into dist/bridge/.

build/ is the source; dist/bridge/ is the shipped copy. Run after editing any
of bunny_bridge.py / bunny_api.py / providers.py / selftest.py in build/.
"""
import hashlib
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAMES = ("bunny_bridge.py", "bunny_api.py", "providers.py", "selftest.py")


def h(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    src = os.path.join(ROOT, "build")
    dst = os.path.join(ROOT, "dist", "bridge")
    for name in NAMES:
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        shutil.copy2(s, d)
        same = h(s) == h(d)
        print("%-16s %s  %s" % (name, h(d)[:12], "OK" if same else "MISMATCH"))


if __name__ == "__main__":
    main()
