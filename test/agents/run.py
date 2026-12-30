"""The real agent, a scripted model, belay's plugin as a person installs it.

    python run.py claude|codex BELAY [REPO]

Installs the plugin from a marketplace into a throwaway home, with a pin that
names BELAY as the release, served from localhost; has the agent make two
calls that a scripted model on localhost asks for; undoes the turn; and checks
what was said, recorded and put back. The agent is the one on PATH. No key, no
model, nothing outside a temporary directory.
"""
import hashlib, json, os, platform, shutil, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer

AGENT, BELAY = sys.argv[1], os.path.abspath(sys.argv[2])
REPO = os.path.abspath(sys.argv[3] if len(sys.argv) > 3 else os.path.join(os.path.dirname(__file__), "..", ".."))
WIN = os.name == "nt"
failed = 0


def check(what, ok, got=""):
    global failed
    failed += not ok
    print("%s  %s" % ("ok  " if ok else "FAIL", what), flush=True)
    if not ok:
        print("      got: " + str(got)[-3000:], flush=True)


# ---- the model: the script's next step, by how many calls the conversation already holds ----
class Model(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    script = []

    def log_message(self, *a):
        pass

    def send(self, body, kind):
        body = body.encode()
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.send('{"data": [], "models": []}', "application/json")

    do_HEAD = do_GET

    def do_POST(self):
        try:
            req = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)))
        except ValueError:
            req = {}
        path = self.path.split("?")[0]
        if path.endswith("/count_tokens"):
            return self.send('{"input_tokens": 1}', "application/json")
        if path.endswith("/messages"):
            return self.anthropic(req)
        if path.endswith("/responses"):
            return self.openai(req)
        self.send("{}", "application/json")

    def step(self, req, done):
        return self.script[done] if req.get("tools") and done < len(self.script) else None

    def events(self, pairs):
        self.send("".join("event: %s\ndata: %s\n\n" % (k, json.dumps(dict(v, type=k))) for k, v in pairs), "text/event-stream")

    def anthropic(self, req):        # Anthropic's Messages API
        done = sum(c.get("type") == "tool_use" for m in req.get("messages") or [] if isinstance(m.get("content"), list) for c in m["content"])
        cmd = self.step(req, done)
        block = {"type": "text", "text": "Done."} if cmd is None else {
            "type": "tool_use", "id": "toolu_%d" % done, "name": "Bash", "input": {"command": cmd, "description": "x"}}
        msg = {"id": "msg_%d" % done, "type": "message", "role": "assistant", "model": req.get("model"), "content": [block],
               "stop_reason": "end_turn" if cmd is None else "tool_use", "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}
        if not req.get("stream"):
            return self.send(json.dumps(msg), "application/json")
        empty = dict(block, text="") if cmd is None else dict(block, input={})
        delta = {"type": "text_delta", "text": "Done."} if cmd is None else {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        self.events([("message_start", {"message": dict(msg, content=[], stop_reason=None)}),
                     ("content_block_start", {"index": 0, "content_block": empty}), ("content_block_delta", {"index": 0, "delta": delta}),
                     ("content_block_stop", {"index": 0}),
                     ("message_delta", {"delta": {"stop_reason": msg["stop_reason"], "stop_sequence": None}, "usage": {"output_tokens": 1}}),
                     ("message_stop", {})])

    def openai(self, req):       # OpenAI's Responses API
        done = sum(i.get("type") == "function_call_output" for i in req.get("input") or [])
        cmd = self.step(req, done)
        names = [t.get("name") for t in req.get("tools") or []]
        item = {"type": "message", "id": "m%d" % done, "role": "assistant", "content": [{"type": "output_text", "text": "Done.", "annotations": []}]}
        if cmd is not None:
            name, arg = ("exec_command", "cmd") if "exec_command" in names else ("shell_command", "command")
            item = {"type": "function_call", "id": "fc%d" % done, "call_id": "call_%d" % done, "name": name, "arguments": json.dumps({arg: cmd})}
        r = {"id": "resp_%d" % done, "object": "response", "status": "completed", "output": [item], "usage": {
            "input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}}}
        self.events([("response.created", {"response": dict(r, status="in_progress", output=[])}),
                     ("response.output_item.added", {"output_index": 0, "item": item}), ("response.output_item.done", {"output_index": 0, "item": item}),
                     ("response.completed", {"response": r})])


def serve(handler):
    s = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_address[1]


# ---- a home, a project, a release and a marketplace of this run's own; a space in every path ----
T = tempfile.mkdtemp(prefix="belay agents ")
HOME, PROJ, REL, MARKET = (os.path.join(T, d) for d in ("home", "proj", "rel", "market"))
for d in (HOME, os.path.join(PROJ, "data"), os.path.join(REL, "v0.0.0-try")):
    os.makedirs(d)
target = {"Windows": "windows-x86_64.exe", "Darwin": "macos-" + platform.machine()}.get(platform.system(), "linux-" + {"aarch64": "arm64"}.get(platform.machine(), platform.machine()))
shutil.copy(BELAY, os.path.join(REL, "v0.0.0-try", "belay-v0.0.0-try-" + target))
for d in (".claude-plugin", "claude-plugin"):
    shutil.copytree(os.path.join(REPO, d), os.path.join(MARKET, d))
with open(os.path.join(MARKET, "claude-plugin", "hooks", "pin"), "w", newline="\n") as f:
    f.write("version v0.0.0-try\n%s %s\n" % (target, hashlib.sha256(open(BELAY, "rb").read()).hexdigest()))


class Release(SimpleHTTPRequestHandler):
    fetched = []

    def __init__(self, *a):
        super().__init__(*a, directory=REL)

    def log_message(self, *a):
        self.fetched.append(self.path)


model, release = serve(Model), serve(Release)
keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA",
        "PROGRAMW6432", "APPDATA", "LOCALAPPDATA", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "LANG", "SHELL", "USERNAME", "USER")
ENV = {k: v for k, v in os.environ.items() if k.upper() in keep}
ENV.update(HOME=HOME, USERPROFILE=HOME, XDG_STATE_HOME=os.path.join(T, "state"), BELAY_RELEASE_URL="http://127.0.0.1:%d" % release,
           ANTHROPIC_BASE_URL="http://127.0.0.1:%d" % model, ANTHROPIC_API_KEY="none", OPENAI_API_KEY="none", CODEX_HOME=os.path.join(HOME, ".codex"),
           CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1")


def run(*a, **k):
    exe = shutil.which(a[0], path=ENV["PATH"]) or a[0]
    r = subprocess.run((exe,) + a[1:], cwd=PROJ, env=ENV, input="", capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, **k)
    return r.returncode, r.stdout + r.stderr


def put(name, text):
    with open(os.path.join(PROJ, name), "w", newline="\n") as f:
        f.write(text)


def tree():
    return sorted(os.path.relpath(os.path.join(d, f), PROJ).replace(os.sep, "/") for d, dirs, fs in os.walk(PROJ) if ".git" not in d.split(os.sep) for f in fs)


for k in ("user.name", "user.email"):
    run("git", "config", "--global", k, "t@t")
run("git", "init", "-q", ".")
put("notes.md", "never in git\n"), put("data/x.json", "1\n"), put(".gitignore", "data/\n"), put("keep.txt", "k\n")
run("git", "add", ".gitignore", "keep.txt"), run("git", "commit", "-qm", "x")
before = tree()
print("%s on %s, belay %s" % (run(AGENT, "--version")[1].strip(), platform.platform(), run(BELAY, "--version")[1].strip()))

posix = AGENT == "claude" or not WIN
Model.script = ["mkdir -p .git/hooks && echo x > .git/hooks/pre-push && echo hi > a.txt", "rm -r data notes.md"] if posix else [
    "New-Item -Force -ItemType Directory .git/hooks | Out-Null; Set-Content .git/hooks/pre-push x; Set-Content a.txt hi", "Remove-Item -Recurse data, notes.md"]

if AGENT == "claude":
    check("the marketplace is added", run("claude", "plugin", "marketplace", "add", MARKET)[0] == 0)
    rc, out = run("claude", "plugin", "install", "belay@belay")
    check("the plugin is installed", rc == 0, out)
    turn = ("claude", "-p", "--dangerously-skip-permissions", "--output-format", "stream-json", "--verbose", "--include-hook-events")

    def said(out):
        got = []
        for line in out.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("subtype") == "hook_response":
                check("  %s: its hook exits 0" % e.get("hook_name"), e.get("exit_code") == 0, line)
                if (e.get("stdout") or "").strip():
                    r = json.loads(e["stdout"])
                    got.append(r.get("systemMessage") or r.get("reason") or "")
        return "\n".join(got)

    rc, out = run(*turn, "go")
    lines = said(out)
    check("the turn ends", rc == 0, out)
    check("a session's start says it is recording", lines.startswith("belay: recording "), lines)
    lost = "2 files deleted that git doesn't have: data/x.json, notes.md"
    check("the hook the command wrote is red", "belay: \U0001f534 new git hook: .git/hooks/pre-push\n" in lines, lines)
    check("so is what the next one removed, with the way back", "belay: \U0001f534 %s \u00b7 /belay:undo\n" % lost in lines, lines)
    check("the turn's end has both", "belay: \U0001f534 %s \u00b7 new git hook: .git/hooks/pre-push\n" % lost in lines, lines)
    check("and its files", lines.endswith("belay: a.txt new, data/x.json deleted, notes.md deleted \u00b7 /belay:undo \u00b7 /belay:receipt"), lines)
    check("the two calls changed the project", tree() == [".gitignore", "a.txt", "keep.txt"], tree())
    rc, out = run(*turn, "-c", "/belay:receipt")
    check("the receipt has both steps", "step 2" in said(out), out)
    rc, out = run(*turn, "-c", "/belay:undo")
    check("the undo answers", "belay undid the turn of " in said(out), out)
else:
    os.makedirs(ENV["CODEX_HOME"], exist_ok=True)
    with open(os.path.join(ENV["CODEX_HOME"], "config.toml"), "w") as f:
        f.write('model = "none"\nmodel_provider = "script"\n[model_providers.script]\nname = "script"\nbase_url = "http://127.0.0.1:%d/v1"\nwire_api = "responses"\nenv_key = "OPENAI_API_KEY"\n' % model)
    rc, out = run("codex", "plugin", "marketplace", "add", MARKET)
    check("the marketplace is added", rc == 0, out)
    rc, out = run("codex", "plugin", "add", "belay@belay")
    check("the plugin is installed", rc == 0, out)
    go = ("--dangerously-bypass-approvals-and-sandbox", "--dangerously-bypass-hook-trust")
    rc, out = run("codex", "exec", *go, "go")
    check("the turn ends", rc == 0, out)
    for e in ("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"):
        check("  %s: its hook completes" % e, "hook: %s Completed" % e in out and "hook: %s Failed" % e not in out, out)
    check("the two calls changed the project", tree() == [".gitignore", "a.txt", "keep.txt"], tree())

rc, receipt = run(BELAY, "watch", "receipt", "--scope", ".")
if AGENT == "codex":
    check("the record has both calls", rc == 0 and receipt.count("==== ") == 2 and "pre-push" in receipt and "notes.md" in receipt, receipt)
    rc, out = run("codex", "exec", "resume", "--last", *go, "$belay:undo")
    check("the undo answers in the model's place", "hook: UserPromptSubmit Blocked" in out, out)
check("the undo put everything back", tree() == before and open(os.path.join(PROJ, "notes.md")).read() == "never in git\n", tree())
check("and took the hook away", not os.path.exists(os.path.join(PROJ, ".git", "hooks", "pre-push")))
check("the binary was fetched once", len(Release.fetched) == 1, Release.fetched)
print("%d failed" % failed)
sys.exit(failed != 0)
