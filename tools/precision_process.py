"""Observe process creation in the original reference interpreter.

Only the OS boundary is simulated. In particular run, call, check_call,
check_output and project wrappers keep their original implementations.
An audit hook in precision_capture.py independently denies actual launches.
"""
import base64
import inspect
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from precision_adapter import FixtureError, ensure, parts, pick
from precision_lifecycle import run as run_lifecycle
from precision_workspace import PrivateCopy


class MissingTool(BaseException):
    """Request an empty PATH entry from the supervising process."""


def wire_mode(sample):
    return "_wire" in sample or sample.get("_binding", {}).get("process") is True


def launch(command, sample):
    def run(cmd):
        # Never share scratch files across samples, even across PATH probes.
        with tempfile.TemporaryDirectory(prefix="pangea-scratch-") as folder:
            parent = Path(folder).resolve()
            scratch = str(parent)
            workspace = None
            spec = sample.get("_binding", {})
            if "workspace" in spec:
                ensure(spec["workspace"] == "private" and spec.get("process") is True and "adapter" not in spec,
                       "private workspace requires a real process reference")
                workspace = PrivateCopy(cmd, parent)
                (parent / "tmp").mkdir(mode=0o700)
                scratch = str(parent / "tmp")
            if wire_mode(sample) or "adapter" in sample.get("_binding", {}):
                cmd = [*cmd, "--scratch-dir", scratch]
                if sys.platform == "darwin":
                    profile = ('(version 1)(allow default)(deny network*)(deny process-fork)'
                               '(deny file-write*)(allow file-write* (subpath (param "SCRATCH")))')
                    cmd = ["/usr/bin/sandbox-exec", "-D", "SCRATCH=" + str(parent), "-p", profile, *cmd]
            child = subprocess.run(cmd, input=json.dumps(sample).encode(), stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=10)
            return workspace.complete(child) if workspace else child

    if not wire_mode(sample):
        return run(command)
    # Source code remains read-only. Only the supervisor creates empty files,
    # never executable code or source-selected paths outside this directory.
    options = sample.get("_wire")
    variant = options.get("variant", "default") if isinstance(options, dict) else "default"
    ensure(isinstance(variant, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", variant), "invalid PATH variant")
    with tempfile.TemporaryDirectory(prefix="pangea-wire-" + variant + "-") as directory:
        directory = str(Path(directory).resolve())
        for _ in range(17):
            child = run([*command, "--wire-dir", directory])
            if child.returncode != 45:
                return child
            tool = json.loads(child.stdout.splitlines()[-1])["missingTool"]
            ensure(isinstance(tool, str) and re.fullmatch(r"[\w.+-][\w.+ -]{0,191}", tool)
                   and tool not in (".", "..") and not tool.endswith((".", " ")), "invalid PATH lookup")
            (Path(directory) / tool).touch(mode=0o500, exist_ok=False)
        raise FixtureError("too many tools requested from controlled PATH")


def detail(error):
    info = {"type": type(error).__name__, "message": str(error)[:512]}
    if isinstance(error, subprocess.CalledProcessError):
        info["returncode"] = error.returncode
    return info


def loaded_code(name):
    """Match an existing alias without importing a module or invoking descriptors."""
    labels = name.split(".")
    for n in range(len(labels) - 1, 0, -1):
        obj = sys.modules.get(".".join(labels[:n]))
        if obj is not None:
            for key in labels[n:]:
                obj = inspect.getattr_static(obj, key, None)
                if obj is None:
                    return None
            if isinstance(obj, (staticmethod, classmethod)):
                obj = obj.__func__
            return obj.__code__ if inspect.isfunction(obj) else None
    return None


def words(args):
    if isinstance(args, (str, bytes, os.PathLike)):
        args = [args]
    result = [os.fsdecode(arg) for arg in args]
    ensure(result and result[0] and all("\0" not in value for value in result), "invalid process argv")
    return result


def stream(data, encoding, errors):
    raw = io.BytesIO(data)
    return io.TextIOWrapper(raw, encoding=encoding, errors=errors, write_through=True) if encoding else raw


def portable_command(argv, env):
    # Retain the raw child environment and argv for the verifier. Only emit
    # the locale attributes supported by both evidence and execution.
    keys = sorted(set(env) - {"PATH"})
    if keys and all(key in ("LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES") and
                    re.fullmatch(r"(?:POSIX|C(?:\.UTF-?8)?|[a-z]{2,3}(?:_[A-Z]{2})?(?:\.UTF-?8)?)",
                                 env[key], re.IGNORECASE | re.ASCII) for key in keys):
        return shlex.join(["env", *(key + "=" + env[key] for key in keys), *argv])
    return shlex.join(argv)


class InputPipe(io.BytesIO):
    """Retain bytes even if source explicitly closes stdin before wait()."""
    def __init__(self, capture, event):
        super().__init__()
        self.capture, self.event = capture, event

    def write(self, data):
        result = super().write(data)
        self.capture.input(self.event, self.getvalue())
        return result


class ProcessCapture:
    def __init__(self, args, sample, root, failures, normalize):
        self.sample, self.root = sample, root
        self.failures, self.normalize = failures, normalize
        self.spec = sample.get("_binding", {})
        self.options = sample["_wire"] if isinstance(sample.get("_wire"), dict) else {}
        self.path = args.wire_dir
        ensure(self.path and os.path.isdir(self.path), "process capture requires supervised PATH")
        self.events, self.calls, self.replies, self.phases, self.trace = [], [], [], [], []
        self.phase = "worker"
        self.preparing = False
        self.fixture = None
        self.active = None
        self.codes = set()
        self.proof = sample["wire"] = {
            "version": 1, "terminal": "subprocess.Popen", "events": self.events,
            "variant": self.options.get("variant", "default"), "path": self.path, "root": str(root),
            "exception": None, "discoveries": [], "incomplete": False, "invocations": [],
            "stages": [], "constructors": [],
        }
        self.boundaries = [args.boundary] if args.boundary != "subprocess.Popen" else []
        for terminal in self.spec.get("extra", []):
            self.boundaries.append((terminal.get("module") or args.entry.rsplit(".", 1)[0]) + "." + terminal["path"])

    def install(self):
        # Do not expose credentials or host tools, even for direct CLI callers.
        os.environ.clear()
        os.environ["PATH"] = self.path
        original_stat, original_access = os.stat, os.access

        def observe(fn):
            def check(path, *args, **kwargs):
                if isinstance(path, (str, bytes, os.PathLike)):
                    name = os.fsdecode(path)
                    directory, tool = os.path.split(name)
                    if directory == self.path and tool not in ("", ".", ".."):
                        try:
                            original_stat(name)
                        except FileNotFoundError:
                            raise MissingTool(tool) from None
                        if tool not in self.proof["discoveries"]:
                            self.proof["discoveries"].append(tool)
                return fn(path, *args, **kwargs)
            return check

        os.stat, os.access = observe(original_stat), observe(original_access)
        # Bind against this interpreter's real API, including positional stdio.
        signature = inspect.signature(subprocess.Popen)
        owner = self

        class CapturedProcess:
            def __init__(self, *args, **kwargs):
                try:
                    bound = signature.bind(*args, **kwargs)
                    bound.apply_defaults()
                    options = bound.arguments
                    self.args = options["args"]
                    for name in ("user", "group", "extra_groups", "umask", "process_group", "startupinfo",
                                 "start_new_session", "creationflags", "close_fds", "restore_signals"):
                        if name in options:
                            ensure(options[name] == signature.parameters[name].default,
                                   "unsupported child execution context: " + name)
                    ensure(options["text"] is None or options["universal_newlines"] is None or
                           bool(options["text"]) == bool(options["universal_newlines"]), "inconsistent text mode")
                    self.event = event = owner.start(options)
                    self.returncode = None
                    self.text_mode = bool(options["text"] or options["universal_newlines"] or
                                          options["encoding"] or options["errors"])
                    self.encoding = (options["encoding"] or "utf-8") if self.text_mode else None
                    self.errors = options["errors"] or "strict"
                    self.stdin = self.stdout = self.stderr = None
                    if options["stdin"] == subprocess.PIPE:
                        self.stdin = InputPipe(owner, event)
                        if self.encoding:
                            self.stdin = io.TextIOWrapper(self.stdin, encoding=self.encoding,
                                                        errors=self.errors, write_through=True)
                        owner.input(event, b"")
                    self.options = options
                    self.configure_output()
                except Exception as exc:
                    owner.failures.append(str(exc)[:180])
                    raise

            def configure_output(self):
                if self.options["stdout"] == subprocess.PIPE:
                    data = self.event["stdout"]
                    if self.options["stderr"] == subprocess.STDOUT:
                        data += self.event["stderr"]
                    self.stdout = stream(data.encode(), self.encoding, self.errors)
                if self.options["stderr"] == subprocess.PIPE:
                    self.stderr = stream(self.event["stderr"].encode(), self.encoding, self.errors)

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.wait()
                for file in (self.stdin, self.stdout, self.stderr):
                    if file:
                        file.close()

            def wait(self, timeout=None):
                if self.stdin is not None and not self.stdin.closed:
                    self.stdin.flush()
                # communicate(input=...) supplies the complete stdin only
                # after construction. Select cleanup stimuli by exact bytes.
                if self.stdin is not None and owner.recover(self.event):
                    if any(file and (file.closed or file.tell()) for file in (self.stdout, self.stderr)):
                        owner.failures.append("cleanup response consumed before stdin was known")
                        raise FixtureError(owner.failures[-1])
                    self.configure_output()
                self.returncode = self.event["exit_code"]
                self.event["completed"] = True
                return self.returncode

            poll = wait
            kill = wait
            terminate = wait

            def communicate(self, input=None, timeout=None):
                if input is not None:
                    if self.stdin is None:
                        raise ValueError("stdin must be PIPE for input")
                    self.stdin.write(input)
                self.wait()
                return tuple(file.read() if file else None for file in (self.stdout, self.stderr))

        subprocess.Popen = CapturedProcess

    def context(self):
        frame, sites, found, selected = sys._getframe(2), [], [], {}
        proposed = {name: loaded_code(name) for name in self.boundaries}
        phase = self.fixture.phase if self.fixture else self.phase
        active = self.fixture.active if self.fixture else self.active
        invocation = None
        checked = False
        while frame:
            code = frame.f_code
            if code is active:
                invocation = getattr(code, "co_qualname", code.co_name)
            module = frame.f_globals.get("__name__", "")
            if module == "subprocess":
                if code is subprocess.check_call.__code__ or code is subprocess.run.__code__ and frame.f_locals.get("check"):
                    checked = True
            if code in self.codes or self.fixture and code in getattr(self.fixture, "cleanup_frames", ()):
                phase = "cleanup"
            file = Path(code.co_filename)
            if file.is_relative_to(self.root):
                sites.append([file.relative_to(self.root).as_posix(), frame.f_lineno])
                name = module + "." + getattr(code, "co_qualname", code.co_name)
                for boundary, original in proposed.items():
                    if original is code or original is None and name == boundary:
                        found.append(boundary)
                        if not selected:
                            selected = frame.f_locals.copy()
            frame = frame.f_back
        ensure(sites, "process outside project code")
        inputs = {"$topo": self.sample["topo"], "$request": self.sample["request"]}
        selector = self.options.get("target", self.spec.get("target"))
        try:
            target = pick({**selected, **inputs}, selector) if selector else None
            if self.spec.get("phase") and selected:
                phase = pick(selected, self.spec["phase"])
        except (KeyError, TypeError, AttributeError, IndexError):
            target = None
        if not isinstance(target, str) or not target:
            self.proof["incomplete"] = True
            target = None
        ensure(phase in ("worker", "cleanup"), "invalid process phase")
        return sites[:32], found, target, phase, checked, invocation

    def start(self, options):
        ensure(not self.preparing, "preparation cannot launch a process; use an original business invocation")
        pos = len(self.events)
        ensure(pos < 512, "process action budget exceeded")
        ensure(options["preexec_fn"] is None and not options["pass_fds"], "unsupported child setup")
        for field in ("stdin", "stdout", "stderr"):
            allowed = [None, subprocess.PIPE, subprocess.DEVNULL]
            if field == "stderr":
                allowed.append(subprocess.STDOUT)
            ensure(options[field] in allowed, "unsupported process redirection: " + field)
        sites, boundaries, target, phase, checked, invocation = self.context()
        argv = words(options["args"])
        shell = bool(options["shell"])
        if shell:
            argv = [os.fsdecode(options["executable"] or "/bin/sh"), "-c", *argv]
        executable = os.fsdecode(options["executable"] or argv[0])
        env = options["env"]
        env = {os.fsdecode(k): os.fsdecode(v) for k, v in (os.environ if env is None else env).items()}
        cwd = os.fsdecode(options["cwd"]) if options["cwd"] is not None else os.getcwd()
        try:
            resolved = str(Path(cwd).resolve(strict=True)) if cwd else None
        except (OSError, RuntimeError, ValueError):
            resolved = None
        portable = argv.copy()
        directory, tool = os.path.split(executable)
        kind = "explicit" if directory else "bare"
        if (directory == self.path and tool in self.proof["discoveries"] and
                executable == argv[0] and os.path.isfile(executable) and os.access(executable, os.X_OK)):
            kind, portable[0] = "shim", tool
        command = portable_command(portable, env)
        supplied = pos < len(self.sample["replies"])
        raw = self.sample["replies"][pos] if supplied else ""
        if not self.sample.get("_experiment") and not supplied:
            self.proof["incomplete"] = True
        reply = self.normalize(raw)
        event = {"index": pos, "argv": argv, "portableArgv": portable, "executable": executable,
                 "resolution": {"kind": kind, "path": executable, "tool": tool}, "shell": shell,
                 "cwd": cwd, "cwdResolved": resolved, "parentEnvUnchanged": dict(os.environ) == {"PATH": self.path},
                 "cwdDirectory": bool(resolved and os.path.isdir(resolved)),
                 "cwdExplicit": options["cwd"] is not None, "env": env, "envExplicit": options["env"] is not None,
                 "stdin": None, "phase": phase, "sites": sites, "boundaries": boundaries, "invocation": invocation,
                 "invocationIndex": len(self.proof["stages"]) - 1 if invocation else None,
                 "checked": bool(checked), "exception": None, "completed": False, **reply}
        modes = {subprocess.PIPE: "pipe", subprocess.STDOUT: "stdout", subprocess.DEVNULL: "null", None: "inherit"}
        event["stdio"] = {key: modes[options[key]] for key in ("stdin", "stdout", "stderr")}
        self.events.append(event)
        self.calls.append({"target": target, "command": command})
        self.replies.append(raw)
        self.phases.append(phase)
        self.trace.append(sites)
        if options["stdin"] != subprocess.PIPE:
            self.recover(event)
        self.checked_exception(event)
        return event

    @staticmethod
    def checked_exception(event):
        event["exception"] = ({"type": "CalledProcessError", "returncode": event["exit_code"]}
                              if event["checked"] and event["exit_code"] else None)

    def recover(self, event):
        if event["phase"] != "cleanup" or not self.sample.get("_experiment"):
            return False
        index = event["index"]
        call = self.calls[index]
        for recovery in self.sample.get("_recovery", []):
            if recovery["target"] == call["target"] and recovery["command"] == call["command"]:
                raw = recovery["reply"]
                if self.replies[index] != raw:
                    self.replies[index] = raw
                    event.update(self.normalize(raw))
                    self.checked_exception(event)
                    return True
                break
        return False

    def input(self, event, data):
        try:
            event["stdin"] = data.decode("utf-8")
        except UnicodeDecodeError:
            # A UTF-8 codepoint can span multiple direct writes. Retain
            # unrepresentable bytes, and reject them at final validation.
            event["stdin"] = None
            event["stdinBase64"] = base64.b64encode(data).decode("ascii")
            self.calls[event["index"]]["command"] = portable_command(event["portableArgv"], event["env"])
            return
        event.pop("stdinBase64", None)
        self.calls[event["index"]]["command"] = (
            "printf %s " + shlex.quote(event["stdin"]) + " | " + portable_command(event["portableArgv"], event["env"]))

    def run(self, owner, entry, positional, keywords, arguments, loop):
        if self.spec.get("lifecycle", {}).get("receiver") != "context":
            for name in self.spec.get("cleanupFrames", []):
                method = inspect.unwrap(pick(owner, parts(name)))
                self.codes.add(method.__code__)

        return run_lifecycle(self, owner, entry, positional, keywords, arguments, loop)

    def failure(self, error):
        self.proof["exception"] = detail(error)
        if isinstance(error, FixtureError):
            raise error
        if isinstance(error, (ImportError, NameError, AttributeError, NotImplementedError)):
            raise FixtureError("original source dependency or implementation unavailable: " +
                               type(error).__name__ + " " + str(error)[:200]) from error
        errors = self.spec.get("errors", {})
        name = type(error).__module__ + "." + type(error).__qualname__
        status = errors.get(name) or errors.get(type(error).__name__)
        if status:
            return status
        tb = error.__traceback__
        while tb:
            code = tb.tb_frame.f_code
            if (code in self.codes or self.fixture and (code in self.fixture.cleanup_frames or
                    code is self.fixture.additional.__code__ and tb.tb_frame.f_locals.get("key") == "teardown")):
                return "recovery"
            tb = tb.tb_next
        if self.phase == "cleanup":
            return "recovery"
        if isinstance(error, subprocess.SubprocessError):
            return "transport"
        # Preserve native business exceptions raised by a project wrapper
        # after *observing* the rejected process. Never treat discovery, setup,
        # missing modules, simulator failures or an uncompleted call as a reply.
        event = next((e for e in reversed(self.events) if e["phase"] == "worker"), None)
        module = sys.modules.get(type(error).__module__)
        file = getattr(module, "__file__", None)
        if (event and event["completed"] and event["invocation"] and event["exit_code"] != 0
                and file and Path(file).resolve().is_relative_to(self.root)):
            self.proof["rejection"] = {"index": event["index"], "exception": name}
            return "transport"
        return None

    def finish(self, outcome, result):
        self.proof["count"] = len(self.events)
        if self.boundaries:
            self.proof["boundaryEvents"] = {key: [e["index"] for e in self.events if key in e["boundaries"]]
                                            for key in self.boundaries}
        if not self.sample.get("_experiment") and len(self.events) != len(self.sample["replies"]):
            self.proof["incomplete"] = True
        if not self.events:
            self.proof["reason"] = "the original entry reached no subprocess.Popen"
            if outcome not in ("condition", "parse"):
                self.proof["incomplete"] = True
        elif outcome == "ok" and not any(e["invocation"] and e["phase"] == "worker" for e in self.events):
            self.proof["incomplete"] = True
            self.proof["reason"] = "no worker process came from the invoked source"
        elif any("stdinBase64" in e or "\x00" in (e["stdin"] or "") for e in self.events):
            self.proof["incomplete"] = True
            self.proof["reason"] = "binary stdin has no supported portable encoding"
        elif self.proof["incomplete"]:
            self.proof["reason"] = "missing process target or reply count mismatch"
        self.sample["phases"] = self.phases
        # Keep final-command evidence even when the return value cannot be
        # represented by the JSON operation ABI. Never convert bytes to text.
        try:
            json.dumps(result, allow_nan=False)
        except (TypeError, ValueError, OverflowError):
            self.proof["incomplete"] = True
            self.proof["reason"] = "original result is not JSON: " + type(result).__name__
            return None
        return result
