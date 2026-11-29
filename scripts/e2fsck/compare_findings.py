"""Compare e2fsck -fn findings between original and written image files.

    python -I fsck_compare.py ORIG_DIR WRITTEN_DIR

For every image in WRITTEN_DIR, e2fsck runs (read-only) on it and on the
original of the same name; message kinds (numbers/names stripped) that
appear only after writing are reported. Image files only.
"""
import os, re, subprocess, sys

E = os.environ.get("E2FSCK", "e2fsck")  # path to the e2fsck you built
ENV = dict(os.environ, PATH=r"C:\msys64\usr\bin;" + os.environ["PATH"])
SKIP = re.compile(r"^(e2fsck \d|Pass \d|$|Fix\? no|Clear\? no|Recreate\? no|Ignore error\? no|Salvage\? no|Relocate\? no|Abort\? no)")


def kinds(path):
    p = subprocess.run([E, "-fn", path], capture_output=True, text=True, env=ENV, errors="replace")
    out = set()
    for line in (p.stdout + p.stderr).splitlines():
        line = line.strip()
        if SKIP.match(line) or path.replace("\\", "/").split("/")[-1] in line:
            continue
        k = re.sub(r"'[^']*'", "'X'", line)        # names
        k = re.sub(r"\(?-?\d[\d,\-x]*\)?", "N", k)  # numbers, ranges
        out.add(k)
    return p.returncode, out


orig, written = sys.argv[1], sys.argv[2]
new_total = 0
for name in sorted(os.listdir(written)):
    if not name.endswith(".img"):
        continue
    rc0, k0 = kinds(os.path.join(orig, name))
    rc1, k1 = kinds(os.path.join(written, name))
    new = sorted(k1 - k0)
    if new:
        new_total += 1
        print(f"== {name}: rc {rc0} -> {rc1}")
        for k in new[:12]:
            print("   +", k)
print(f"{new_total} images with finding kinds that appear only after writing")
