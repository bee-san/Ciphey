"""deep_run.py OUT.jsonl --shard I/N --timeout S --bin NAME=PATH [--bin ...] CASES.json...
Runs each case of its shard on every binary, one after the other, and keeps the time, the answer and
the DEEP lines that a traced build prints."""
import json, os, re, shutil, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
CLONE = os.environ["CLONE"]
sys.path.insert(0, CLONE + "/benches/e2e")
import run

args = sys.argv[1:]


def take(name, default=None):
    found = []
    while name in args:
        i = args.index(name); found.append(args[i + 1]); del args[i:i + 2]
    return found or default


shard, shards = map(int, take("--shard", ["0/1"])[0].split("/"))
timeout, jobs = int(take("--timeout", ["30"])[0]), int(take("--jobs", ["2"])[0])
bins = [b.split("=", 1) for b in take("--bin")]
out = open(args[0], "w")
cases = [{**c, "set": os.path.basename(f)[:-5]} for f in args[1:] for c in json.load(open(f))]
cases = cases[shard::shards]
config = re.sub(r"(?m)^timeout = \d+", f"timeout = {timeout}", open(CLONE + "/benches/data/config.toml").read())
fold = lambda t: "".join(c for c in t.lower() if c.isalnum())


def one(job):
    index, case = job
    rows = []
    for name, binary in (bins if index % 2 else bins[::-1]):
        home = tempfile.mkdtemp(prefix="ab-")
        os.makedirs(home + "/.ciphey"); open(home + "/.ciphey/config.toml", "w").write(config)
        env = {"HOME": home, "PATH": os.environ["PATH"], "RAYON_NUM_THREADS": "2"}
        began = time.time()
        o, e, rc, secs = run.run_process([binary, "-d", "-c", str(timeout), "--text=" + case["input"]], env, timeout + 5)
        shutil.rmtree(home, ignore_errors=True)
        status, answer, path = run.parse_ciphey(o, e, rc)
        if case["expected"] is None:
            v = "wrong" if status == "answer" else "correct"
        elif status == "answer":
            v = "correct" if fold(answer) == fold(case["expected"]) else "wrong"
        else:
            v = "nothing"
        deep = [l.split("\t")[1:] for l in e.splitlines() if l.startswith("DEEP\t")]
        for l in deep:
            if l[0] == "pass": l[1] = round(int(l[1]) / 1000 - began, 3)
        rows.append({**case, "bin": name, "status": status, "answer": answer, "path": path, "secs": round(secs, 3), "verdict": v, "deep": deep})
    return rows


began = time.time()
with ThreadPoolExecutor(jobs) as pool:
    for n, rows in enumerate(pool.map(one, enumerate(cases))):
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
        out.flush()
print("shard", shard, "cases", len(cases), "%.0f s" % (time.time() - began))
