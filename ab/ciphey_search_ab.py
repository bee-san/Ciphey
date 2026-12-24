"""CLONE=/path/to/Ciphey ciphey_search_ab.py CASES.json OUT.json BINARY [NAME=VALUE ...] [--jobs N] [--timeout S] [--arg X]: runs each case, prints a table."""
import collections, json, os, re, shutil, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
CLONE = os.environ["CLONE"]
sys.path.insert(0, CLONE + "/benches/e2e")
import run

args = sys.argv[1:]
jobs, timeout, extra = 2, 5, []
while "--jobs" in args:
    i = args.index("--jobs"); jobs = int(args[i + 1]); del args[i:i + 2]
while "--timeout" in args:
    i = args.index("--timeout"); timeout = int(args[i + 1]); del args[i:i + 2]
while "--arg" in args:
    i = args.index("--arg"); extra.append(args[i + 1]); del args[i:i + 2]
cases, out, binary, envs = json.load(open(args[0])), args[1], args[2], dict(a.split("=", 1) for a in args[3:])
config = re.sub(r"(?m)^timeout = \d+", f"timeout = {timeout}", open(CLONE + "/benches/data/config.toml").read())
fold = lambda t: "".join(c for c in t.lower() if c.isalnum())


def one(case):
    home = tempfile.mkdtemp(prefix="ab-")
    os.makedirs(home + "/.ciphey"); open(home + "/.ciphey/config.toml", "w").write(config)
    env = {"HOME": home, "PATH": os.environ["PATH"], "RAYON_NUM_THREADS": "2", **envs}
    o, e, rc, secs = run.run_process([binary, "-d", "-c", str(timeout), *extra, "--text=" + case["input"]], env, timeout + 3)
    shutil.rmtree(home, ignore_errors=True)
    status, answer, path = run.parse_ciphey(o, e, rc)
    if case["expected"] is None:
        v = "wrong" if status == "answer" else "correct"
    elif status == "answer":
        v = "correct" if fold(answer) == fold(case["expected"]) else "wrong"
    else:
        v = "nothing"
    res = [l.split("\t") for l in e.splitlines() if l.startswith("RES\t")]
    return {**case, "status": status, "answer": answer, "path": path, "secs": secs, "verdict": v, "res": res}


with ThreadPoolExecutor(jobs) as pool:
    rows = list(pool.map(one, cases))
json.dump(rows, open(out, "w"))
table = collections.defaultdict(collections.Counter)
for x in rows:
    table[re.sub(r"\.(s?\d+)", "", x["id"])][x["verdict"]] += 1
for k, v in table.items():
    print(f"{k:32} {dict(v)}")
secs = sorted(x["secs"] for x in rows)
print("total", dict(collections.Counter(x["verdict"] for x in rows)), dict(collections.Counter(x["status"] for x in rows)),
      "median %.2f p90 %.2f max %.2f" % (secs[len(secs) // 2], secs[len(secs) * 9 // 10], secs[-1]))
