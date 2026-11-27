"""Randomized multi-threaded stress for a read-write ext4win mount.

Every operation is applied to the mounted drive AND to a shadow directory
on NTFS; afterwards both trees must be identical. Each thread works in its
own subtree so the expected result is deterministic.

    ext4win mount scratch.img T: --rw --stop-file stop.flag
    python scripts/winfsp_random_stress.py T:\\stress C:\\temp\\shadow 4 3000
    (create stop.flag) ; ext4win verify scratch.img

Only ever point this at a mount of a TEST image.
"""
import os, random, shutil, sys, threading, time

def worker(tid, mount_root, shadow_root, nops, errors, stats):
    rnd = random.Random(1000 + tid)
    roots = [os.path.join(mount_root, f"t{tid}"), os.path.join(shadow_root, f"t{tid}")]
    for r in roots:
        os.makedirs(r, exist_ok=True)
    files, dirs = [], [""]
    def both(fn):
        res = []
        for r in roots:
            try:
                res.append(("ok", fn(r)))
            except OSError as e:
                res.append(("err", type(e).__name__))
        if res[0][0] != res[1][0]:
            errors.append(f"t{tid}: outcome differs: mount={res[0]} shadow={res[1]}")
        return res[0][0] == "ok"
    for i in range(nops):
        op = rnd.random()
        d = rnd.choice(dirs)
        try:
            if op < 0.25 or not files:
                name = os.path.join(d, f"f{i}.bin")
                data = rnd.randbytes(rnd.choice([0, 1, 100, 4096, 5000, 70000, 300000]))
                if both(lambda r: open(os.path.join(r, name), "wb").write(data)):
                    files.append(name)
            elif op < 0.40:
                f = rnd.choice(files)
                data = rnd.randbytes(rnd.randint(1, 20000))
                both(lambda r: open(os.path.join(r, f), "ab").write(data))
            elif op < 0.52:
                f = rnd.choice(files)
                off = rnd.randint(0, 100000)
                data = rnd.randbytes(rnd.randint(1, 9000))
                def ow(r):
                    with open(os.path.join(r, f), "r+b") as h:
                        h.seek(off); h.write(data)
                both(ow)
            elif op < 0.60:
                f = rnd.choice(files)
                n = rnd.randint(0, 120000)
                def tr(r):
                    with open(os.path.join(r, f), "r+b") as h:
                        h.truncate(n)
                both(tr)
            elif op < 0.70:
                f = rnd.choice(files)
                nd = rnd.choice(dirs)
                nn = os.path.join(nd, f"r{i}.bin")
                if both(lambda r: os.replace(os.path.join(r, f), os.path.join(r, nn))):
                    files.remove(f); files.append(nn)
            elif op < 0.78:
                f = rnd.choice(files)
                if both(lambda r: os.remove(os.path.join(r, f))):
                    files.remove(f)
            elif op < 0.88 and len(dirs) < 60:
                nd = os.path.join(d, f"d{i}")
                if both(lambda r: os.mkdir(os.path.join(r, nd))):
                    dirs.append(nd)
            elif len(dirs) > 1:
                victim = rnd.choice(dirs[1:])
                if not any(x.startswith(victim + os.sep) for x in files + dirs):
                    if both(lambda r: os.rmdir(os.path.join(r, victim))):
                        dirs.remove(victim)
            stats[tid] = i + 1
        except Exception as e:  # harness bug guard
            errors.append(f"t{tid} op {i}: {e!r}")

def tree(root):
    out = {}
    for r, ds, fs in os.walk(root):
        rel = os.path.relpath(r, root)
        for d in ds:
            out[os.path.join(rel, d)] = None
        for f in fs:
            out[os.path.join(rel, f)] = open(os.path.join(r, f), "rb").read()
    return out

def main():
    mount_root, shadow_root, nthreads, nops = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    shutil.rmtree(shadow_root, ignore_errors=True)
    os.makedirs(mount_root, exist_ok=True)
    os.makedirs(shadow_root, exist_ok=True)
    errors, stats = [], [0] * nthreads
    t0 = time.time()
    ts = [threading.Thread(target=worker, args=(i, mount_root, shadow_root, nops, errors, stats)) for i in range(nthreads)]
    for t in ts: t.start()
    for t in ts: t.join()
    dt = time.time() - t0
    a, b = tree(mount_root), tree(shadow_root)
    diff = [k for k in set(a) | set(b) if a.get(k, "missing") != b.get(k, "missing")]
    print(f"{nthreads} threads x {nops} ops in {dt:.0f}s; {len(a)} entries on the mount, {len(b)} in the shadow")
    print(f"outcome mismatches: {len(errors)}; tree differences: {len(diff)}")
    for e in errors[:10]: print("  ", e)
    for k in sorted(diff)[:10]: print("   diff:", k)
    sys.exit(1 if errors or diff else 0)

main()
