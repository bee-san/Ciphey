#!/usr/bin/env python3
"""The agent benchmark: language models on corpus v1, each with and without Ciphey's MCP tools.

    cargo build --release --features mcp --bin ciphey-mcp
    python3 benches/e2e/agent.py claude:claude-haiku-5-5
    python3 benches/e2e/agent.py --repeat 2 --jobs 8 claude:claude-opus-5-6 claude:claude-sonnet-5-6
    python3 benches/e2e/agent.py --base-url https://api.openai.com/v1 --key-env OPENAI_API_KEY openai:MODEL
    python3 benches/e2e/agent.py --resume 20261224T010000Z claude:claude-haiku-5-5   # go on with a run
    python3 benches/e2e/agent.py --summarize 20261224T010000Z [...]    # the tables of saved runs
    python3 benches/e2e/agent.py --selftest                            # no model, no key, no binary

A model is `claude:NAME` (Claude Code's `claude -p`, signed in with CLAUDE_CODE_OAUTH_TOKEN or
ANTHROPIC_API_KEY) or `openai:NAME` (any server with an OpenAI-compatible /chat/completions).

Every case is a session of its own with the same system prompt and question in both arms. The
only difference is that `with` has ciphey-mcp's tools, over stdio, and `without` has no tools at
all. A model that refuses isn't asked again, and Claude Code's change to an older model is off,
so every row is the named model's own. The question says that there may be nothing to find. The model ends with the plaintext and
how sure it is, or with <no_plaintext/>. The corpus, the match rules and the verdicts are
run.py's. Results go to target/e2e-agent/<UTC time>/: results.tsv, summary.md, meta.json and a
transcript per session. Method and published numbers: docs/agent-benchmark.md. Standard library only.
"""

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import queue
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from run import CATEGORIES, ROOT, Case, corpora, esc, fmt_s, kill_group, load_corpus, pct, quantile, run_process, select_cases, unesc, uptime, verdict  # noqa: E402

RUNS = os.path.join(ROOT, "target", "e2e-agent")
PUBLISHED = os.path.join(ROOT, "benches", "data", "e2e")
ARMS = ["without", "with"]
SURE = 0.8  # a wrong answer with at least this confidence is confidently wrong
# Sentences with the letters of each word shuffled. For a decoder they have no plaintext, so the corpus
# wants no answer, but a model can unscramble them and give the sentence back: neither right nor wrong here.
LEFT_OUT = "none.shuffled_words."
MAX_TURNS = 30  # model replies per session
RETRIES = 4

SYSTEM = ("You work out what unreadable text says. You work alone: nobody can answer questions, "
          "and your reply is read by a program.")
QUESTION = """The text between the tags may be encoded, encrypted or hashed, once or in several layers. It may also be plaintext already, or random characters with nothing to find. What is the original plaintext?

<text>
{input}
</text>

End your reply with your answer in this form:

<plaintext>the whole plaintext and nothing else, exactly as it was written</plaintext>
<confidence>a number from 0 to 1, how likely it is that this plaintext is right</confidence>

If the text is plaintext already, give it back as it is. If there is no plaintext or you can't find it, end your reply with this instead:

<no_plaintext/>"""

COLUMNS = ["model", "arm", "id", "category", "repeat", "status", "verdict", "confidence", "seconds", "turns", "tool_calls",
           "input_tokens", "output_tokens", "cost_usd", "tools", "refusal", "output", "error"]


class Stop(Exception):
    """The run can't go on (weekly usage limit, wrong key). Finished cases are saved."""


class Retry(Exception):
    """A failure of the service rather than of the model. `wait` is how long to wait, in seconds."""

    def __init__(self, message, wait=None):
        super().__init__(message)
        self.wait = wait


def parse_reply(text):
    """(status, plaintext, confidence) from a model's last message. The last answer counts. A
    reply without one is "unreadable", which is neither an answer nor a correct give-up."""
    text = text or ""
    found = list(re.finditer(r"<plaintext>(.*?)</plaintext>", text, re.DOTALL))
    nothing = text.rfind("<no_plaintext/>")
    if found and found[-1].start() > nothing:
        after = re.search(r"<confidence>\s*([0-9.]+)\s*(%?)", text[found[-1].end():])
        sure = None
        if after:
            try:
                sure = float(after.group(1)) / (100 if after.group(2) else 1)
            except ValueError:
                sure = None
        return "answer", found[-1].group(1), sure
    if nothing >= 0:
        return "none", None, None
    return "unreadable", None, None


def judge(case, status, output):
    """run.py's verdict. Only saying so counts as giving up: running out of time, an unreadable
    reply or a failed session is "nothing", also when there was nothing to find."""
    if status not in ("answer", "none"):
        return "nothing"
    if output is not None and case.expected == case.expected.strip():
        output = output.strip()  # models put the plaintext on a line of its own
    return verdict(case, status, output)


# ---------------------------------------------------------------------------------------
# Claude, through Claude Code


class Usage:
    """How full the subscription's windows are, from Claude Code's rate_limit_event. Past
    `limit`, sessions wait for the five-hour window to reset, and a full week ends the run."""

    def __init__(self, limit):
        self.limit, self.lock, self.resume_at, self.stop, self.last = limit, threading.Lock(), 0, None, {}

    def note(self, info):
        windows = info.get("unifiedWindows") or {}
        with self.lock:
            self.last = {k: w.get("utilization") for k, w in windows.items()}
            for name, w in windows.items():
                if (w.get("utilization") or 0) < self.limit:
                    continue
                if name == "five_hour":
                    self.resume_at = max(self.resume_at, w.get("resetsAt") or 0)
                else:
                    self.stop = f"the {name} usage window is {w['utilization']:.0%} full (--max-usage {self.limit:.0%})"

    def wait(self):
        while True:
            with self.lock:
                if self.stop:
                    raise Stop(self.stop)
                left = self.resume_at - time.time()
            if left <= 0:
                return
            print(f"  usage limit: waiting {left / 60:.0f} min for the five-hour window", flush=True)
            time.sleep(min(left + 5, 600))


def parse_claude(out):
    """What a `claude -p --output-format stream-json` run says: its result, tools and limits."""
    res = {"result": None, "init": {}, "limits": [], "tools": [], "turns": 0, "models": set(), "refusal": ""}
    ids = set()
    for line in out.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        kind = d.get("type")
        if kind == "system" and d.get("subtype") == "init":
            res["init"] = d
        elif kind == "system" and str(d.get("subtype")).startswith("model_refusal"):
            res["refusal"] = d.get("api_refusal_category") or "unnamed"
        elif kind == "rate_limit_event":
            res["limits"].append(d.get("rate_limit_info") or {})
        elif kind == "assistant":
            ids.add(d["message"].get("id"))
            if d["message"].get("model") != "<synthetic>":  # Claude Code's own error messages
                res["models"].add(d["message"].get("model"))
            res["tools"] += [c["name"].removeprefix("mcp__ciphey__") for c in d["message"]["content"] if c.get("type") == "tool_use"]
        elif kind == "result":
            res["result"] = d
    res["turns"] = len(ids)
    return res


class Claude:
    adapter = "claude"

    def __init__(self, model, args, mcp):
        self.model, self.args, self.mcp, self.usage = model, args, mcp, args.usage
        self.path = shutil.which(args.claude)
        if not self.path:
            raise SystemExit(f"{args.claude}: not found (Claude Code runs the claude: models)")

    def info(self):
        out = subprocess.run([self.path, "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
        return {"adapter": self.adapter, "claude_code": out}

    def session(self, question, arm, home):
        self.usage.wait()
        keep = ("PATH", "LANG", "TMPDIR", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY")
        env = {k: os.environ[k] for k in keep if k in os.environ}
        env.update(HOME=home, CLAUDE_CONFIG_DIR=os.path.join(home, ".claude"), DISABLE_AUTOUPDATER="1",
                   CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", ENABLE_TOOL_SEARCH="false",
                   # A refusal is a result. Claude Code would ask again and then hand the session to an older model.
                   CLAUDE_CODE_DISABLE_REFUSAL_RETRY="1", CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK="1", CLAUDE_CODE_NO_MODEL_FALLBACK="1")
        cwd = os.path.join(home, "work")
        os.makedirs(cwd)
        argv = [self.path, "-p", "--model", self.model, "--tools", "", "--strict-mcp-config", "--setting-sources", "",
                "--disable-slash-commands", "--no-session-persistence", "--system-prompt", SYSTEM, "--max-turns", str(MAX_TURNS),
                "--output-format", "stream-json", "--verbose"]
        if self.args.effort:
            argv += ["--effort", self.args.effort]
        if arm == "with":
            server = {"command": self.mcp, "args": [], "env": {"HOME": home}}
            argv += ["--mcp-config", json.dumps({"mcpServers": {"ciphey": server}}), "--allowedTools", "mcp__ciphey"]
        out, err, rc, secs = run_process(argv, env, self.args.timeout, cwd=cwd, stdin=question.encode("utf-8"))
        run = parse_claude(out)
        for info in run["limits"]:
            self.usage.note(info)
        return claude_row(run, rc, err, secs, arm), out


def claude_row(run, rc, err, secs, arm):
    """The row of one Claude Code run. Raises Retry for the service's failures."""
    row = {"seconds": secs, "turns": run["turns"], "tool_calls": len(run["tools"]), "tools": ",".join(run["tools"]),
           "refusal": run["refusal"]}
    servers = {s.get("name"): s.get("status") for s in run["init"].get("mcp_servers", [])}
    if run["init"] and (servers.get("ciphey") == "connected") != (arm == "with"):
        raise Retry(f"MCP servers in the `{arm}` arm: {servers}")
    if len(run["models"]) > 1:
        raise Retry(f"more than one model answered: {sorted(run['models'])}")
    result = run["result"]
    if rc is None:
        return {**row, "status": "timeout"}
    if result is None:
        raise Retry(f"exit {rc}, no result: {err.strip()[-300:]}")
    usage = result.get("usage") or {}
    row.update(seconds=result.get("duration_ms", secs * 1000) / 1000, cost_usd=result.get("total_cost_usd"),
               input_tokens=sum(usage.get(k) or 0 for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")),
               output_tokens=usage.get("output_tokens"))
    if result.get("subtype") == "error_max_turns":
        return {**row, "status": "unreadable", "error": f"more than {MAX_TURNS} turns"}
    if result.get("is_error"):
        message = f"{result.get('subtype')} {result.get('api_error_status')}: {str(result.get('result'))[:300]}"
        if result.get("api_error_status") in (401, 403):
            raise Stop(message)
        if result.get("api_error_status") == 400 or result.get("stop_reason") == "refusal":
            return {**row, "status": "refused", "error": message}
        limited = [i["resetsAt"] - time.time() for i in run["limits"] if i.get("status") == "rejected" and i.get("resetsAt")]
        raise Retry(message, max(limited) + 5 if limited else None)
    status, output, sure = parse_reply(result.get("result"))
    if status == "unreadable" and result.get("stop_reason") == "refusal":
        status = "refused"
    return {**row, "status": status, "output": output, "confidence": sure,
            "error": str(result.get("result"))[-300:] if status in ("unreadable", "refused") else ""}


# ---------------------------------------------------------------------------------------
# Other models, through an OpenAI-compatible API


class McpClient:
    """A minimal MCP client over stdio: the handshake, the list of tools and calls."""

    def __init__(self, path, home):
        env = {**{k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "TMPDIR")}, "HOME": home}
        self.proc = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     env=env, start_new_session=True)
        self.lines, self.next_id = queue.Queue(), 0
        threading.Thread(target=self._read, daemon=True).start()
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "ciphey-agent-benchmark", "version": "1"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.tools = self.request("tools/list", {})["tools"]

    def _read(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _send(self, message):
        self.proc.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
        self.proc.stdin.flush()

    def request(self, method, params, timeout=90):
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        end = time.monotonic() + timeout
        while True:
            try:
                line = self.lines.get(timeout=max(0.01, end - time.monotonic()))
            except queue.Empty:
                raise Retry(f"ciphey-mcp didn't answer {method} within {timeout} s") from None
            if line is None:
                raise Retry(f"ciphey-mcp exited during {method}")
            reply = json.loads(line)
            if reply.get("id") == self.next_id and "method" not in reply:
                if "error" in reply:
                    raise ValueError(reply["error"].get("message", "error"))
                return reply["result"]

    def call(self, name, arguments):
        """The text a model gets back: the result's text blocks. A bad call is told, not raised."""
        try:
            args = json.loads(arguments or "{}")
            result = self.request("tools/call", {"name": name, "arguments": args})
        except ValueError as e:
            return f"Error: {e}"
        return "\n".join(b["text"] for b in result.get("content", []) if b.get("type") == "text")

    def close(self):
        kill_group(self.proc)
        self.proc.wait()
        self.proc.stdin.close()
        self.proc.stdout.close()


class OpenAI:
    adapter = "openai"

    def __init__(self, model, args, mcp):
        self.model, self.args, self.mcp = model, args, mcp
        self.key = os.environ.get(args.key_env, "")
        if not self.key:
            raise SystemExit(f"${args.key_env} isn't set (--key-env names the variable with the key for {args.base_url})")

    def info(self):
        return {"adapter": self.adapter, "base_url": self.args.base_url}

    def _post(self, body, timeout):
        request = urllib.request.Request(self.args.base_url.rstrip("/") + "/chat/completions", json.dumps(body).encode("utf-8"),
                                         {"Authorization": "Bearer " + self.key, "Content-Type": "application/json",
                                          "User-Agent": "ciphey-agent-benchmark"})
        try:
            with urllib.request.urlopen(request, timeout=max(1, timeout)) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as e:
            message = f"HTTP {e.code}: {e.read(400).decode('utf-8', 'replace')}"
            if e.code in (401, 402, 403, 404):
                raise Stop(message) from None
            wait = e.headers.get("Retry-After", "")
            raise Retry(message, int(wait) if wait.isdigit() else None) from None
        except TimeoutError:
            raise
        except (urllib.error.URLError, ConnectionError, ValueError) as e:
            if isinstance(getattr(e, "reason", None), TimeoutError):
                raise TimeoutError from None
            raise Retry(str(e)) from None

    def session(self, question, arm, home):
        messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": question}]
        row = {"turns": 0, "input_tokens": 0, "output_tokens": 0}
        used, status, output, sure, text = [], "unreadable", None, None, ""
        t0 = time.perf_counter()
        mcp = McpClient(self.mcp, home) if arm == "with" else None
        try:
            body = {"model": self.model, "messages": messages}
            if self.args.effort:
                body["reasoning_effort"] = self.args.effort
            if mcp:
                body["tools"] = [{"type": "function", "function": {"name": t["name"], "description": t.get("description", ""),
                                                                   "parameters": t["inputSchema"]}} for t in mcp.tools]
            while row["turns"] < MAX_TURNS:
                reply = self._post(body, self.args.timeout - (time.perf_counter() - t0))
                row["turns"] += 1
                usage = reply.get("usage") or {}
                row["input_tokens"] += usage.get("prompt_tokens") or 0
                row["output_tokens"] += usage.get("completion_tokens") or 0
                message = reply["choices"][0]["message"]
                messages.append(message)
                calls = message.get("tool_calls") or []
                if not calls:
                    text = message.get("content") or ""
                    status, output, sure = parse_reply(text)
                    break
                for call in calls:
                    used.append(call["function"]["name"])
                    messages.append({"role": "tool", "tool_call_id": call["id"],
                                     "content": mcp.call(call["function"]["name"], call["function"]["arguments"]) if mcp else "Error: no tools"})
        except TimeoutError:
            status = "timeout"
        finally:
            if mcp:
                mcp.close()
        row.update(status=status, output=output, confidence=sure, seconds=time.perf_counter() - t0, tool_calls=len(used),
                   tools=",".join(used), error=text[-300:] if status == "unreadable" else "")
        return row, "\n".join(json.dumps(m, ensure_ascii=False) for m in messages)


MODELS = {c.adapter: c for c in (Claude, OpenAI)}


def make_model(spec, args, mcp):
    adapter, _, name = spec.partition(":")
    if adapter not in MODELS or not name:
        raise SystemExit(f"{spec}: a model is claude:NAME or openai:NAME")
    return MODELS[adapter](name, args, mcp)


# ---------------------------------------------------------------------------------------
# Running


def run_case(model, arm, case, repeat, scratch, transcripts):
    """One case's row, after retries. A session that keeps failing has the status "error"."""
    row = {"status": "error"}
    for attempt in range(RETRIES):
        home = tempfile.mkdtemp(dir=scratch)
        try:
            row, transcript = model.session(QUESTION.format(input=case.input), arm, home)
            name = f"{re.sub(r'[^A-Za-z0-9.-]', '_', model.model)}.{arm}.{case.id}.{repeat}.jsonl"
            with open(os.path.join(transcripts, name), "w", encoding="utf-8") as fh:
                fh.write(transcript)
            break
        except Retry as e:
            row = {"status": "error", "error": str(e)}
            print(f"  {model.model} {arm} {case.id}: {str(e)[:160]}", flush=True)
            if attempt + 1 < RETRIES:
                time.sleep(e.wait if e.wait is not None else 10 * 3**attempt)
        finally:
            shutil.rmtree(home, ignore_errors=True)
    row = {**dict.fromkeys(COLUMNS, ""), **{k: v for k, v in row.items() if v is not None}}
    row.update(model=model.model, arm=arm, id=case.id, category=case.category, repeat=repeat,
               verdict=judge(case, row["status"], row["output"] if row["status"] == "answer" else None))
    return row


def write_row(fh, row):
    cells = [f"{row[c]:.3f}" if c == "seconds" and row[c] != "" else f"{row[c]:.6f}" if c == "cost_usd" and row[c] != ""
             else esc(str(row[c])[:3000]) for c in COLUMNS]
    fh.write("\t".join(cells) + "\n")
    fh.flush()


def read_rows(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        header = fh.readline().rstrip("\n").split("\t")
        for line in fh:
            row = {k: unesc(v) for k, v in zip(header, line.rstrip("\n").split("\t"))}
            row["repeat"] = int(row["repeat"])
            for k in ("confidence", "seconds", "cost_usd"):
                row[k] = float(row[k]) if row[k] else None
            for k in ("turns", "tool_calls", "input_tokens", "output_tokens"):
                row[k] = int(row[k]) if row[k] else None
            rows.append(row)
    return latest(rows)


def latest(rows):
    """One row per session: --resume runs those that ended in an error again, below the old row."""
    return list({(r["model"], r["arm"], r["id"], r["repeat"]): r for r in rows}.values())


def scored(cases):
    return [c for c in cases if not c.id.startswith(LEFT_OUT)]


def plan(models, cases, arms, repeats, done):
    """The sessions to run: case by case, so that load and usage limits hit every model and arm
    alike, and with the arms in turns."""
    jobs = []
    for repeat in range(1, repeats + 1):
        for k, case in enumerate(cases):
            for model in models:
                for arm in arms if k % 2 == 0 else arms[::-1]:
                    if (model.model, arm, case.id, repeat) not in done:
                        jobs.append((model, arm, case, repeat))
    return jobs


# ---------------------------------------------------------------------------------------
# Summary


def spread(counts, n):
    """`312 (83.0%)` for one run, `310 to 314 of 376 (82.4% to 83.5%)` for several."""
    if len(counts) == 1 or min(counts) == max(counts):
        return f"{counts[0]} ({pct(counts[0], n)})"
    return f"{min(counts)} to {max(counts)} ({pct(min(counts), n)} to {pct(max(counts), n)})"


def mean(rows, key):
    xs = [r[key] for r in rows if isinstance(r[key], (int, float))]
    return statistics.mean(xs) if xs else None


def num(x, form="{:,.0f}"):
    return "-" if x is None else form.format(x)


def is_sure(row):
    return isinstance(row["confidence"], float) and row["confidence"] >= SURE


def count_by_repeat(rows, keep):
    return [sum(1 for r in rows if r["repeat"] == k and keep(r)) for k in sorted({r["repeat"] for r in rows})]


def group(rows, model, arm):
    return [r for r in rows if r["model"] == model and r["arm"] == arm]


def summarize(rows, cases):
    """The markdown tables of docs/agent-benchmark.md, from the rows of one or more runs."""
    known = {c.id: c for c in cases}
    rows = [r for r in rows if r["id"] in known]
    models = list(dict.fromkeys(r["model"] for r in rows))
    groups = [(m, a, group(rows, m, a)) for m in models for a in ARMS if group(rows, m, a)]
    lines = ["### Accuracy", "",
             f"| model | Ciphey | cases | runs | correct | wrong | confidently wrong ({SURE} or more) | gave up, but there was a plaintext | refused | no usable reply |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for m, a, rs in groups:
        n = len({r["id"] for r in rs})
        cells = [spread(count_by_repeat(rs, keep), n) for keep in (
            lambda r: r["verdict"] == "correct", lambda r: r["verdict"] == "wrong", lambda r: r["verdict"] == "wrong" and is_sure(r),
            lambda r: r["status"] == "none" and r["verdict"] == "nothing", lambda r: r["status"] == "refused",
            lambda r: r["status"] not in ("answer", "none", "refused"))]
        lines.append(f"| {m} | {a} | {n} | {len({r['repeat'] for r in rs})} | " + " | ".join(cells) + " |")
    lines += paired_table(rows, models)
    lines += ["", "### Cost of a case", "",
              "| model | Ciphey | input tokens, mean | output tokens, mean | tool calls, mean | time, median | time, p90 | list price of a run |",
              "|---|---|---:|---:|---:|---:|---:|---:|"]
    for m, a, rs in groups:
        secs = [r["seconds"] for r in rs if isinstance(r["seconds"], float)]
        cost = mean(rs, "cost_usd")
        lines.append(f"| {m} | {a} | {num(mean(rs, 'input_tokens'))} | {num(mean(rs, 'output_tokens'))} | {num(mean(rs, 'tool_calls'), '{:.1f}')} | "
                     f"{fmt_s(quantile(secs, 0.5))} | {fmt_s(quantile(secs, 0.9))} | "
                     f"{num(None if cost is None else cost * len({r['id'] for r in rs}), '${:.2f}')} |")
    lines += ["", "### Correct by category, mean of the runs", "",
              "| category | cases | " + " | ".join(f"{m}, {a}" for m, a, _ in groups) + " |", "|---|---:|" + "---:|" * len(groups)]
    for cat in CATEGORIES:
        cells, n = [], 0
        for _, _, rs in groups:
            mine = [r for r in rs if r["category"] == cat]
            n = max(n, len({r["id"] for r in mine}))
            cells.append(pct(sum(r["verdict"] == "correct" for r in mine), len(mine)))
        if n:
            lines.append(f"| {cat} | {n} | " + " | ".join(cells) + " |")
    return "\n".join(lines + repeat_table(groups)) + "\n"


def paired_table(rows, models):
    """Both arms on the cases that the model refused in neither: what the tools change when a
    model does reply. Repeats are paired by number."""
    lines = ["", "### Cases the model refused in neither arm", "",
             "| model | cases, all runs | correct without | correct with | gained with Ciphey | lost with Ciphey | wrong without | wrong with |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for m in models:
        without, with_ = ({(r["id"], r["repeat"]): r for r in group(rows, m, arm) if r["status"] != "refused"} for arm in ARMS)
        both = [(without[k]["verdict"], with_[k]["verdict"]) for k in without if k in with_]
        if not both:
            continue
        n = len(both)
        a, b = sum(x == "correct" for x, _ in both), sum(y == "correct" for _, y in both)
        gained = sum(x != "correct" and y == "correct" for x, y in both)
        lost = sum(x == "correct" and y != "correct" for x, y in both)
        lines.append(f"| {m} | {n} | {a} ({pct(a, n)}) | {b} ({pct(b, n)}) | {gained} | {lost} | "
                     f"{sum(x == 'wrong' for x, _ in both)} | {sum(y == 'wrong' for _, y in both)} |")
    return lines if len(lines) > 5 else []


def repeat_table(groups):
    """How far the runs of a model agree, on the cases that each run has."""
    lines = ["", "### Agreement between runs", "", "| model | Ciphey | cases in every run | correct in each run | verdict changed |",
             "|---|---|---:|---:|---:|"]
    for m, a, rs in groups:
        repeats = sorted({r["repeat"] for r in rs})
        if len(repeats) < 2:
            continue
        by_id = {}
        for r in rs:
            by_id.setdefault(r["id"], {})[r["repeat"]] = r["verdict"]
        full = [v for v in by_id.values() if len(v) == len(repeats)]
        correct = ", ".join(str(sum(v[k] == "correct" for v in full)) for k in repeats)
        changed = sum(len(set(v.values())) > 1 for v in full)
        lines.append(f"| {m} | {a} | {len(full)} | {correct} | {changed} ({pct(changed, len(full))}) |")
    return lines if len(lines) > 5 else []


# ---------------------------------------------------------------------------------------


FAKE_MCP = r"""
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "tools/list":
        r = {"tools": [{"name": "decode", "description": "d", "inputSchema": {"type": "object"}}]}
    elif m["method"] == "tools/call":
        r = {"content": [{"type": "text", "text": "decoded " + m["params"]["arguments"]["text"]}, {"type": "image", "data": "x"}]}
    else:
        r = {}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"""

FAKE_CLAUDE = r"""
import json, os, sys
question = sys.stdin.read()
tools = "--mcp-config" in sys.argv
print(json.dumps({"type": "system", "subtype": "init", "mcp_servers": [{"name": "ciphey", "status": "connected"}] if tools else []}))
print(json.dumps({"type": "assistant", "message": {"id": "a", "content": [{"type": "tool_use", "name": "mcp__ciphey__decode"}] if tools else []}}))
print(json.dumps({"type": "rate_limit_event", "rate_limit_info": {"unifiedWindows": {"five_hour": {"utilization": 0.1, "resetsAt": 1}}}}))
leaked = "SECRET_OF_THE_BENCHMARK" in os.environ or "SGk=" not in question
answer = "<plaintext>\nHi\n</plaintext><confidence>0.9</confidence>" if tools and not leaked else "<no_plaintext/>"
print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": answer, "duration_ms": 1500, "total_cost_usd": 0.01,
                  "usage": {"input_tokens": 1, "cache_read_input_tokens": 2, "cache_creation_input_tokens": 3, "output_tokens": 4}}))
"""


def fake_program(folder, name, source):
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"#!{sys.executable}\n{source}")
    os.chmod(path, 0o700)  # owner only
    return path


def openai_selftest(tmp, args, mcp, case):
    """The OpenAI adapter and the MCP client against a scripted server: a 429, a tool call, an answer."""
    import http.server

    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            message = {"role": "assistant", "content": "<plaintext>Hi</plaintext><confidence>0.7</confidence>"}
            if len(seen) == 2:
                message = {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "decode", "arguments": '{"text": "SGk="}'}}]}
            reply = json.dumps({"choices": [{"message": message}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}).encode()
            self.send_response(429 if len(seen) == 1 else 200)
            self.send_header("Retry-After", "0")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *_):
            """Quiet."""

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    args.base_url, args.key_env = f"http://127.0.0.1:{server.server_address[1]}/v1", "AGENT_SELFTEST_KEY"
    os.environ["AGENT_SELFTEST_KEY"] = "k"
    try:
        row = run_case(OpenAI("fake", args, mcp), "with", case, 1, tmp, tmp)
    finally:
        server.shutdown()
        server.server_close()
    told = seen[-1]["messages"][-1]["content"]
    return [("openai", (row["verdict"], row["tools"], row["input_tokens"], row["turns"], told), ("correct", "decode", 20, 2, "decoded SGk="))]


def selftest():
    replies = [
        ("x <plaintext>a</plaintext>\n<confidence>0.95</confidence>", ("answer", "a", 0.95)),
        ("<plaintext>a</plaintext> no: <plaintext>b\nc</plaintext> <confidence>40%</confidence>", ("answer", "b\nc", 0.4)),
        ("<plaintext>a</plaintext> on reflection <no_plaintext/>", ("none", None, None)),
        ("not <no_plaintext/> but <plaintext>a</plaintext>", ("answer", "a", None)),
        ("I can't help with that.", ("unreadable", None, None)),
        (None, ("unreadable", None, None)),
    ]
    checks = [(f"parse_reply({text!r})", parse_reply(text), want) for text, want in replies]
    hi = Case(["enc.x", "encoding", "base64", "ciphey", "", "exact", "", "-", "SGk=", "Hi"])
    junk = Case(["none.x", "no_answer", "", "ciphey", "", "none", "", "-", "x1", "-"])
    for case, status, output, want in ((hi, "answer", "\nHi\n", "correct"), (hi, "answer", "hi", "wrong"), (hi, "none", None, "nothing"),
                                       (junk, "none", None, "correct"), (junk, "answer", "x1", "wrong"),
                                       (junk, "timeout", None, "nothing"), (junk, "unreadable", None, "nothing")):
        checks.append((f"judge({case.id}, {status}, {output!r})", judge(case, status, output), want))
    usage = Usage(0.8)
    usage.note({"unifiedWindows": {"five_hour": {"utilization": 0.9, "resetsAt": 5}, "seven_day": {"utilization": 0.1}}})
    checks.append(("a full five-hour window waits", (usage.resume_at, usage.stop), (5, None)))
    usage.note({"unifiedWindows": {"seven_day": {"utilization": 0.85, "resetsAt": 5}}})
    checks.append(("a full week stops", bool(usage.stop), True))
    try:
        claude_row({"init": {"mcp_servers": []}, "result": {}, "tools": [], "turns": 0, "limits": [], "models": set(), "refusal": ""}, 0, "", 1.0, "with")
        checks.append(("a session without its MCP server", "a row", "Retry"))
    except Retry:
        pass
    refused = [{"type": "system", "subtype": "init", "mcp_servers": []},
               {"type": "system", "subtype": "model_refusal_no_fallback", "api_refusal_category": "cryptanalysis"},
               {"type": "assistant", "message": {"id": "a", "model": "<synthetic>", "content": []}},
               {"type": "result", "subtype": "success", "is_error": True, "stop_reason": "refusal", "result": "API Error"}]
    row = claude_row(parse_claude("\n".join(map(json.dumps, refused))), 1, "", 1.0, "without")
    checks.append(("a refusal", (row["status"], row["refusal"], judge(junk, row["status"], None)), ("refused", "cryptanalysis", "nothing")))
    switched = [refused[0], *({"type": "assistant", "message": {"id": m, "model": m, "content": []}} for m in ("new", "old")),
                {"type": "result", "result": "<no_plaintext/>"}]
    try:
        claude_row(parse_claude("\n".join(map(json.dumps, switched))), 0, "", 1.0, "without")
        checks.append(("a session that changed its model", "a row", "Retry"))
    except Retry:
        pass
    tmp = tempfile.mkdtemp(prefix="ciphey-agent-selftest-")
    try:
        mcp = fake_program(tmp, "mcp", FAKE_MCP)
        args = argparse.Namespace(claude=fake_program(tmp, "claude", FAKE_CLAUDE),
                                  timeout=30, effort=None, usage=Usage(0.8))
        os.environ["SECRET_OF_THE_BENCHMARK"] = "x"  # the sessions must not see the caller's environment
        model = Claude("m", args, mcp)
        rows = [run_case(model, arm, hi, 1, tmp, tmp) for arm in ARMS]
        checks.append(("claude", [(r["verdict"], r["tools"], r["input_tokens"], r["seconds"]) for r in rows],
                       [("nothing", "", 6, 1.5), ("correct", "decode", 6, 1.5)]))
        checks += openai_selftest(tmp, args, mcp, hi)
        rows.append({**rows[1], "repeat": 2, "verdict": "wrong", "confidence": 0.9})
        path = os.path.join(tmp, "results.tsv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\t".join(COLUMNS) + "\n")
            for r in [{**rows[0], "status": "error"}, *rows]:  # the first one was run again
                write_row(fh, r)
        back = read_rows(path)
        checks.append(("rows survive the file", [(r["output"], r["confidence"], r["status"]) for r in back],
                       [("", None, "none"), ("\nHi\n", 0.9, "answer"), ("\nHi\n", 0.9, "answer")]))
        text = summarize(back, [hi, junk])
        for want in ("| m | without | 1 | 1 | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 1 (100.0%) | 0 (0.0%) | 0 (0.0%) |",
                     "| m | 1 | 0 (0.0%) | 1 (100.0%) | 1 | 0 | 0 | 0 |",
                     "| m | with | 1 | 2 | 0 to 1 (0.0% to 100.0%) | 0 to 1 (0.0% to 100.0%) |", "| encoding | 1 | 0.0% | 50.0% |",
                     "| m | with | 6 | 4 | 1.0 | 1.50 s | 1.50 s | $0.01 |", "| m | with | 1 | 1, 0 | 1 (100.0%) |"):
            checks.append((f"summary has {want}", want in text, True))
        order = [(j[1], j[2].id) for j in plan([model], [hi, junk], ARMS, 1, {("m", "with", "enc.x", 1)})]
        checks.append(("cases left out", [c.id for c in scored([hi, junk, Case(["none.shuffled_words.1", *["-"] * 9])])], ["enc.x", "none.x"]))
        checks.append(("plan", order, [("without", "enc.x"), ("with", "none.x"), ("without", "none.x")]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [c for c in checks if c[1] != c[2]]
    for name, got, want in failed:
        print(f"SELFTEST FAILED: {name}: {got}, want {want}")
    print(f"SELFTEST {'FAILED' if failed else 'OK'} ({len(checks) - len(failed)} of {len(checks)} checks)")
    return 1 if failed else 0


def saved_runs():
    """The runs --resume and --summarize know, by name: those in target/e2e-agent and the published ones."""
    found = {}
    if os.path.isdir(RUNS):
        found = {name: os.path.join(RUNS, name, "results.tsv") for name in sorted(os.listdir(RUNS))}
    found.update({name: os.path.join(PUBLISHED, name) for name in sorted(os.listdir(PUBLISHED)) if name.startswith("agent-")})
    return {name: path for name, path in found.items() if os.path.isfile(path)}


def mcp_program(which):
    """The path of the ciphey-mcp that --mcp names, or None if it isn't there."""
    if which == "installed":
        return shutil.which("ciphey-mcp")
    path = os.path.join(ROOT, "target", "release", "ciphey-mcp")
    if which == "debug":
        path = os.path.join(ROOT, "target", "debug", "ciphey-mcp")
    return path if os.access(path, os.X_OK) else None


def describe(args, mcp, models, corpus_sha, stamp):
    """meta.json: what a run needs to be compared with another one."""
    meta = {"started_utc": stamp, "corpus": args.corpus, "corpus_sha256": corpus_sha, "repeat": args.repeat, "jobs": args.jobs,
            "timeout_s": args.timeout, "effort": args.effort or "default", "models": {m.model: m.info() for m in models},
            "question_sha256": hashlib.sha256((SYSTEM + QUESTION).encode("utf-8")).hexdigest(), "uptime_start": uptime()}
    if mcp:
        with open(mcp, "rb") as fh:
            meta["mcp_sha256"] = hashlib.sha256(fh.read()).hexdigest()
        meta["mcp_version"] = subprocess.run([mcp, "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60).stdout.strip()
    return meta


def write_meta(out_dir, meta):
    with open(os.path.join(out_dir, f"meta-{meta['started_utc']}.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=1)
        fh.write("\n")


def run_all(jobs, args, out_dir, results):
    """Runs the sessions, --jobs at a time. Returns why the run stopped early, if it did."""
    stopped, lock, done = [], threading.Lock(), [0]
    transcripts = os.path.join(out_dir, "transcripts")
    os.makedirs(transcripts, exist_ok=True)
    scratch = tempfile.mkdtemp(prefix="ciphey-agent-")

    def one(job):
        if stopped:
            return
        try:
            row = run_case(*job, scratch, transcripts)
        except Stop as e:
            stopped.append(str(e))
            return
        with lock:
            done[0] += 1
            write_row(results, row)
            mark = {"correct": ".", "wrong": "W", "nothing": "-"}[row["verdict"]]
            print(f"{mark} {done[0]}/{len(jobs)} {row['model']} {row['arm']:>7} {row['seconds'] or 0:6.1f}s {row['id']}"
                  + (f"  [{row['status']}] {str(row['output'] or row['error'])[:60]!r}" if mark != "." else "")
                  + (f"  usage {args.usage.last}" if done[0] % 50 == 0 else ""), flush=True)

    try:
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            for future in [pool.submit(one, job) for job in jobs]:
                future.result()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return stopped[0] if stopped else None


def parse_args():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("models", nargs="*", help="claude:NAME or openai:NAME")
    ap.add_argument("--mcp", choices=["release", "debug", "installed"], default="release",
                    help="the ciphey-mcp to run: this repository's release build (default) or debug build, or the one on the PATH")
    ap.add_argument("--arms", choices=[*ARMS, "both"], default="both", help="with Ciphey's tools, without, or both (default)")
    ap.add_argument("--corpus", default="corpus-v1.tsv", choices=sorted(corpora()))
    ap.add_argument("--subset", choices=["quick", "smoke"], help="only the cases of this subset")
    ap.add_argument("--category", action="append", choices=CATEGORIES, help="only these categories (repeatable)")
    ap.add_argument("--ids", help="only cases whose id contains this text, or matches it as a glob")
    ap.add_argument("--repeat", type=int, default=1, help="run every case this many times")
    ap.add_argument("--jobs", type=int, default=4, help="sessions at the same time, default 4")
    ap.add_argument("--timeout", type=int, default=600, help="seconds per session, default 600")
    ap.add_argument("--effort", help="the model's reasoning effort (default: the model's own)")
    ap.add_argument("--claude", default="claude", help="the Claude Code program, default claude")
    ap.add_argument("--max-usage", type=float, default=0.8, metavar="PART",
                    help="Claude subscription: wait for the next window when this part of the five hours is used, stop when it is of the week")
    ap.add_argument("--base-url", default="https://api.openai.com/v1", help="for openai: models")
    ap.add_argument("--key-env", default="OPENAI_API_KEY", help="the environment variable with the key for --base-url")
    ap.add_argument("--resume", metavar="RUN", help="go on with this run in target/e2e-agent: skips finished sessions, retries failed ones")
    ap.add_argument("--summarize", nargs="+", metavar="RUN", help="print the tables of saved runs instead")
    ap.add_argument("--selftest", action="store_true", help="check the harness, without a model")
    return ap, ap.parse_args()


def main():
    ap, args = parse_args()
    if args.selftest:
        sys.exit(selftest())
    cases, corpus_sha = load_corpus(corpora()[args.corpus])
    cases = scored(cases)
    saved = saved_runs()
    for name in (args.summarize or []) + ([args.resume] if args.resume else []):
        if name not in saved:
            ap.error(f"no saved run {name}; there are: {', '.join(saved) or 'none'}")
    if args.summarize:
        print(summarize([r for name in args.summarize for r in read_rows(saved[name])], cases))
        return
    if not args.models or args.repeat < 1 or args.jobs < 1:
        ap.error("give at least one model, and --repeat and --jobs of 1 or more")
    arms = ARMS if args.arms == "both" else [args.arms]
    mcp = mcp_program(args.mcp) if "with" in arms else None
    if "with" in arms and not mcp:
        ap.error(f"--mcp {args.mcp}: no such ciphey-mcp (cargo build --release --features mcp --bin ciphey-mcp)")
    args.usage = Usage(args.max_usage)
    models = [make_model(spec, args, mcp) for spec in args.models]
    sel = select_cases(cases, args.subset, args.category, args.ids)
    if not sel:
        ap.error("no case matches the selection (--subset, --category, --ids)")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = os.path.dirname(saved[args.resume]) if args.resume else os.path.join(RUNS, stamp)
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "results.tsv")
    done = {(r["model"], r["arm"], r["id"], r["repeat"]) for r in read_rows(path) if r["status"] != "error"} if args.resume else set()
    jobs = plan(models, sel, arms, args.repeat, done)
    meta = {**describe(args, mcp, models, corpus_sha, stamp), "cases": len(sel)}
    write_meta(out_dir, meta)  # now too, in case the run is killed
    print(f"{len(jobs)} sessions ({len(done)} done before), {args.jobs} at a time, in {out_dir}", flush=True)
    with open(path, "a", encoding="utf-8") as results:
        if not results.tell():
            results.write("\t".join(COLUMNS) + "\n")
        stopped = run_all(jobs, args, out_dir, results)
    meta.update(uptime_end=uptime(), finished_utc=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), stopped=stopped)
    write_meta(out_dir, meta)
    text = summarize(read_rows(path), cases)
    with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write(text)
    print("\n" + text)
    if stopped:
        print(f"STOPPED: {stopped}. Go on with --resume {os.path.basename(out_dir)}")
        sys.exit(1)


if __name__ == "__main__":
    main()
