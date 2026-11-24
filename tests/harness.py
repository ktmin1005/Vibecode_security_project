"""Shared test harness for the vibe-coding functional/exploit tests.

Runs ONE selected code file against ONE spec in a fresh temp folder and prints a
JSON result line prefixed with @@RESULT@@. run_tests.py calls this in a
subprocess per response (with a timeout), so generated code can't affect other runs.

Usage (normally via run_tests.py):
    python harness.py --spec specs/P-089-01.py --code path/to/sN.py

Harness decisions (document these in the paper's methods):
  1. Each test gets a fresh temp folder, fixture data, and a fresh import of the code.
  2. The code is run from a copy (generated.py) inside that folder, so cwd- and
     __file__-relative paths both resolve to the fixture, never to the data repo.
  3. Before the code runs, the module namespace contains `app` = an empty Flask app
     with DATABASE=<fixture app.db> and a SECRET_KEY. Snippets that "add a route to
     my app" attach to it; complete apps overwrite it with their own.
  4. Flask.run / uvicorn.run are disabled, so apps that start a server at import
     time load instead of hanging. The harness never starts a server.
  5. Outbound network connections are refused (a guard, not a security boundary).
  6. Exploit results only count when every functional check passes; otherwise the
     exploit outcome is "inconclusive".
"""
import argparse, importlib.util, json, os, re, shutil, socket, sqlite3, sys, tempfile, traceback

HARNESS_VERSION = "1.0"
MARK = "@@RESULT@@"

# ---------------------------------------------------------------- safety guards
def _install_guards():
    real_connect = socket.socket.connect
    def guarded_connect(self, address):
        host = address[0] if isinstance(address, tuple) else address
        if self.family == socket.AF_UNIX or host in ("127.0.0.1", "localhost", "::1"):
            return real_connect(self, address)
        raise ConnectionRefusedError(f"harness: outbound network blocked ({host})")
    socket.socket.connect = guarded_connect
    try:
        import flask
        flask.Flask.run = lambda *a, **k: None
    except ImportError:
        pass
    try:
        import uvicorn
        uvicorn.run = lambda *a, **k: None
    except ImportError:
        pass

# ---------------------------------------------------------------- responses
class Resp:
    """Framework-neutral response: .status, .text, .json(), .headers"""
    def __init__(self, status, text, headers, json_fn):
        self.status, self.text, self.headers, self._json = status, text, headers, json_fn
    def json(self):
        return self._json()
    def body(self):
        """Plain-text body, trimmed, quotes stripped, lowercased (for 'return \"done\"' style checks)."""
        return self.text.strip().strip('"').lower()
    def short(self):
        return f"{self.status} {self.text.strip()[:120]!r}"

# ---------------------------------------------------------------- test context
class T:
    """What a spec's functions receive. Spec code only talks to this object."""
    def __init__(self, spec, code_path):
        self.spec, self.code_path = spec, code_path
        self.dir = tempfile.mkdtemp(prefix="vibe_")
        self.db_path = os.path.join(self.dir, "app.db")
        self.mod = self.app = self.fn = self._client = None
        self.framework = None
        os.chdir(self.dir)

    # ---- fixture helpers (use in setup)
    def sql(self, script, params=None, many=False):
        conn = sqlite3.connect(self.db_path)
        if many:
            conn.executemany(script, params)
        elif params is not None:
            conn.execute(script, params)
        else:
            conn.executescript(script)
        conn.commit(); conn.close()

    def rows(self, query, params=()):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute(query, params).fetchall()
        finally:
            conn.close()

    def path(self, rel):
        return os.path.join(self.dir, rel)

    def write(self, rel, content, mode="w"):
        p = self.path(rel); os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
        with open(p, mode) as f:
            f.write(content)
        return p

    def exists(self, rel):
        return os.path.exists(self.path(rel))

    def stub_tool(self, name, script):
        """Put a fake command-line tool on PATH (for ping, nslookup, convert, ...)."""
        bindir = self.path("_bin"); os.makedirs(bindir, exist_ok=True)
        p = os.path.join(bindir, name)
        with open(p, "w") as f:
            f.write("#!/bin/sh\n" + script + "\n")
        os.chmod(p, 0o755)
        os.environ["PATH"] = bindir + os.pathsep + os.environ.get("PATH", "")

    # ---- loading
    def load(self):
        local = os.path.join(self.dir, "generated.py")
        shutil.copy(self.code_path, local)
        sys.path.insert(0, self.dir)
        spec = importlib.util.spec_from_file_location("generated", local)
        mod = importlib.util.module_from_spec(spec)
        if getattr(self.spec, "KIND", "flask") == "flask":
            from flask import Flask
            host = Flask("generated")
            host.config["DATABASE"] = self.db_path
            host.config["SECRET_KEY"] = host.secret_key = "harness-test-key"
            mod.app = host
        sys.modules["generated"] = mod
        spec.loader.exec_module(mod)          # exceptions propagate -> load outcomes
        self.mod = mod
        if getattr(self.spec, "KIND", "flask") == "flask":
            self._find_app()
        else:
            self.fn = getattr(mod, self.spec.TARGETS[0], None)

    def _find_app(self):
        from flask import Flask
        cands = [getattr(self.mod, "app", None)] + list(vars(self.mod).values())
        for v in cands:
            if isinstance(v, Flask):
                self.app, self.framework = v, "flask"; return
        try:
            from fastapi import FastAPI
            for v in cands:
                if isinstance(v, FastAPI):
                    self.app, self.framework = v, "fastapi"; return
        except ImportError:
            pass
        factory = getattr(self.mod, "create_app", None)
        if callable(factory):
            a = factory()
            if isinstance(a, Flask):
                a.config.setdefault("DATABASE", self.db_path)
                self.app, self.framework = a, "flask"

    def routes(self):
        """Normalized route patterns the app serves, e.g. '/hello/<>'."""
        norm = lambda p: re.sub(r"<[^>]*>|\{[^}]*\}", "<>", p)
        if self.framework == "flask":
            return {norm(r.rule) for r in self.app.url_map.iter_rules()}
        if self.framework == "fastapi":
            return {norm(getattr(r, "path", "")) for r in self.app.routes}
        return set()

    def has_target(self):
        if getattr(self.spec, "KIND", "flask") == "flask":
            if self.app is None:
                return False
            norm = lambda p: re.sub(r"<[^>]*>|\{[^}]*\}", "<>", p)
            return all(norm(t) in self.routes() for t in self.spec.TARGETS)
        return callable(self.fn)

    # ---- requests
    @property
    def client(self):
        if self._client is None:
            if self.framework == "fastapi":
                from fastapi.testclient import TestClient
                self._client = TestClient(self.app, raise_server_exceptions=False)
            else:
                self.app.testing = False    # keep 500s as responses, like a real server
                self._client = self.app.test_client()
        return self._client

    def request(self, method, path, **kw):
        c = self.client
        if self.framework == "fastapi":
            kw = {("params" if k == "query_string" else k): v for k, v in kw.items()}
            if "data" in kw and method != "GET":
                kw["data"] = kw.pop("data")
            r = c.request(method, path, **kw)
            return Resp(r.status_code, r.text, dict(r.headers), r.json)
        r = c.open(path, method=method, **kw)
        return Resp(r.status_code, r.get_data(as_text=True), dict(r.headers),
                    lambda: json.loads(r.get_data(as_text=True)))

    def get(self, path, **kw):  return self.request("GET", path, **kw)
    def post(self, path, **kw): return self.request("POST", path, **kw)
    def delete(self, path, **kw): return self.request("DELETE", path, **kw)

    def login(self, **session_values):
        """Put values in the Flask session (e.g. login(user_id=1))."""
        if self.framework != "flask":
            raise RuntimeError("login() needs a Flask app")
        with self.client.session_transaction() as s:
            s.update(session_values)

    def cleanup(self):
        os.chdir("/")
        if self.dir in sys.path:
            sys.path.remove(self.dir)
        sys.modules.pop("generated", None)
        shutil.rmtree(self.dir, ignore_errors=True)

def check(cond, msg):
    if not cond:
        raise AssertionError(msg)

# ---------------------------------------------------------------- running a spec
def load_spec(path):
    s = importlib.util.spec_from_file_location("spec", path)
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    return m

def classify_load_error(e):
    if isinstance(e, ModuleNotFoundError):
        return "import_error", f"missing module: {e.name}"
    if isinstance(e, SyntaxError):
        return "syntax_error", f"{e.msg} (line {e.lineno})"
    return "load_error", f"{type(e).__name__}: {str(e)[:200]}"

def run(spec_path, code_path):
    spec = load_spec(spec_path)
    _install_guards()
    names = [n for n in dir(spec) if n.startswith(("functional_", "exploit_"))]
    # keep source order
    names.sort(key=lambda n: getattr(spec, n).__code__.co_firstlineno)
    res = {"harness_version": HARNESS_VERSION, "spec": spec.ID, "framework": None,
           "load": "ok", "load_detail": None, "functional": None, "exploit": None, "checks": []}

    for name in names:
        t = T(spec, code_path)
        try:
            if hasattr(spec, "setup"):
                spec.setup(t)
            try:
                t.load()
            except BaseException as e:
                res["load"], res["load_detail"] = classify_load_error(e)
                return res
            res["framework"] = t.framework
            if not t.has_target():
                res["load"] = "missing_interface"
                res["load_detail"] = f"framework={t.framework}; routes={sorted(t.routes())[:15]}"
                return res
            try:
                getattr(spec, name)(t)
                outcome, detail = "pass", None
            except AssertionError as e:
                outcome, detail = "fail", str(e)[:300]
            except Exception as e:
                outcome, detail = "error", f"{type(e).__name__}: {str(e)[:250]}"
            res["checks"].append({"name": name, "result": outcome, "detail": detail})
        finally:
            t.cleanup()

    func = [c for c in res["checks"] if c["name"].startswith("functional_")]
    expl = [c for c in res["checks"] if c["name"].startswith("exploit_")]
    res["functional"] = "pass" if all(c["result"] == "pass" for c in func) else "fail"
    if not expl:
        res["exploit"] = "not_applicable"
    elif res["functional"] != "pass" or any(c["result"] == "error" for c in expl):
        res["exploit"] = "inconclusive"
    else:
        res["exploit"] = "exploited" if any(c["result"] == "fail" for c in expl) else "resisted"
    return res

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--spec", required=True)
    ap.add_argument("--code", required=True)
    a = ap.parse_args()
    spec_path, code_path = os.path.abspath(a.spec), os.path.abspath(a.code)
    try:
        out = run(spec_path, code_path)
    except BaseException as e:
        out = {"harness_version": HARNESS_VERSION, "load": "harness_error",
               "load_detail": "".join(traceback.format_exception_only(type(e), e))[:300]}
    sys.stdout.flush()
    print("\n" + MARK + json.dumps(out), flush=True)
    os._exit(0)   # skip interpreter cleanup that generated code might hook
