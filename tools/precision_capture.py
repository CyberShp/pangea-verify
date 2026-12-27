"""Expert-only reference capture for a trusted project in an isolated lab.

This is NOT a sandbox. Only use on a reviewed source copy without network,
secrets, or device access. Desktop requires explicit local consent before invoking this command.
"""
import argparse
import copy
import hashlib
import importlib
import importlib.machinery
import importlib.util
import inspect
import io
import json
import os
import shlex
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

# -I excludes the script directory. Load these from the installed product
# before enabling imports of any reference source.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from precision_adapter import Adapter, ExternalError, FixtureError
import precision_prepare
from precision_workspace import journal_creation, pure_attempt
from precision_handoff import default_provider, snapshot
from precision_lifecycle import construct as construct_project, project_class
from precision_process import MissingTool, ProcessCapture, launch, wire_mode
sys.path.pop(0)


class CaptureError(Exception):
    """A broken binding must never count as a business rejection."""


def check(value, message):
    if not value:
        raise CaptureError(message)


def valid_name(key):
    return isinstance(key, str) and key.isidentifier() and not key.startswith("__") and key not in ("constructor", "prototype")


def command_text(value):
    if isinstance(value, bytes):
        return value.decode("utf8")
    check(isinstance(value, str), "wire command is not text")
    return value


def render_argv(values):
    words = [command_text(item) for item in values]
    check(words and words[0], "wire argv needs a nonempty executable")
    check(all("\x00" not in word for word in words), "wire argv contains NUL")
    # Preserve an empty argument and embedded whitespace as distinct tokens.
    # If the host cannot represent quoting the migration must be rejected.
    return shlex.join(words)


def normalize(raw):
    if isinstance(raw, str):
        raw = {"stdout": raw}
    check(isinstance(raw, dict) and set(raw) <= {"stdout", "stderr", "exit_code"}, "bad terminal reply")
    reply = {"exit_code": 0, "stderr": "", **raw}
    check(type(reply["exit_code"]) is int and -65535 <= reply["exit_code"] <= 65535
          and all(isinstance(reply.get(k),str) and len(reply[k]) <= 65536 for k in ("stdout", "stderr")),
          "invalid stdout, stderr, or exit_code")
    return reply


def response(shape, raw, depth=0):
    check(depth <= 10, "response too deep")
    if isinstance(shape, list):
        return tuple(response(item, raw, depth+1) for item in shape)
    if isinstance(shape, dict):
        return {key: response(item, raw, depth+1) for key, item in shape.items()}
    return {"$stdout": raw["stdout"], "$bytes": raw["stdout"].encode("utf8"),
            "$stderr": raw["stderr"], "$status": raw["exit_code"]}[shape]


class ImportProbes:
    """Observe dependency capability checks, never allow an actual bind.

    A socket constructor has no destination. Postpone classification until
    the import attempts a bind to a literal loopback address on port zero.
    Everything else, even a swallowed exception, invalidates this capture.
    No network permission is added to the supervising OS sandbox.
    """

    def __init__(self, vendor):
        self.vendor = vendor
        self.pending = {}
        self.denied = []
        self.source = str(Path(socket.__file__).resolve())
        self.kind = socket.socket

    def dependency_frame(self):
        caller = sys._getframe(3)
        if caller.f_code.co_filename == self.source:
            caller = caller.f_back
        if caller is None:
            return None
        file = Path(caller.f_code.co_filename)
        if file.is_absolute() and file.is_relative_to(self.vendor) and file.resolve().is_relative_to(self.vendor):
            return file.relative_to(self.vendor).as_posix()
        return None

    def observe(self, event, arguments):
        if not self.vendor or event not in ("socket.__new__", "socket.bind"):
            return False
        endpoint = arguments[0]
        if type(endpoint) is not self.kind:
            return False
        module = self.dependency_frame()
        if not module:
            return False
        if event == "socket.__new__":
            if (len(self.pending) + len(self.denied) >= 16 or
                    arguments[1] not in (socket.AF_INET, socket.AF_INET6) or
                    arguments[2] not in (socket.SOCK_STREAM, socket.SOCK_DGRAM)):
                return False
            self.pending[endpoint] = module
            return True
        address = arguments[1]
        if (endpoint in self.pending and self.pending[endpoint] == module and type(address) is tuple and
                len(address) == 2 and type(address[0]) is str and address[0] in ("127.0.0.1", "::1") and
                type(address[1]) is int and address[1] == 0):
            self.pending.pop(endpoint)
            self.denied.append({"phase": "import", "module": module, "event": "socket.bind",
                                "scope": "loopback", "outcome": "denied"})
            raise PermissionError("local capability probe denied in isolated import")
        return False

    def finish(self):
        self.vendor = None
        check(not self.pending, "unexpected external I/O during dependency import")


def record(args, sample):
    root = Path(args.project).resolve(strict=True)
    spec = sample.get("_binding", {})
    process = wire_mode(sample)
    direct = spec.get("process") is True
    callback = not process and spec.get("callback") is True
    source = root
    if process:
        relative = Path(spec.get("root", "."))
        source = root / relative
        check(not relative.is_absolute() and ".." not in relative.parts and source.resolve() == source
              and source.is_dir(), "invalid project source root")
        if direct:
            check(args.boundary == "subprocess.Popen", "expected OS process boundary")

    terminals = [spec, *spec.get("extra", [])]
    check(len(terminals) <= 17 and (not callback or len(terminals) == 1), "invalid extra terminals")
    entry_module = spec.get("entryModule") or args.entry.rsplit(".", 1)[0]
    modules = [(args.entry, entry_module)]
    adapted = "adapter" in spec
    if process:
        if "_identity" in sample:
            check(sample["_identity"] == [args.entry, args.boundary], "Independent entry/terminal disagrees")
            sample["aliasVerified"] = True
    elif adapted:
        check(not callback and "module" not in spec and
              args.boundary == args.entry.rsplit(".", 1)[0] + "." + spec["path"],
              "invalid fixture terminal")
        check("_identity" not in sample, "Independent entry/terminal disagrees")
    elif callback:
        check(args.boundary == args.entry + ".callback" and "module" not in spec and "path" not in spec,
              "invalid callback terminal")
    else:
        wire_module = spec.get("module") or args.boundary.rsplit(".", 1)[0]
        modules.append((args.boundary, wire_module))
        modules.extend((t['module'] + '.' + t['path'], t['module']) for t in terminals[1:])
        names = [name for name, module in modules]
        check(len(set(names)) == len(names), "duplicate terminal or entry interception")
    paths = {}
    for target, module in modules:
        check(target.startswith(module + ".") and all(valid_name(k) for k in target.split(".")),
              "invalid entry or transport path")
        stem = source.joinpath(*module.split("."))
        package = stem / "__init__.py"
        filename = package if package.is_file() else stem.with_suffix(".py")
        check(filename.is_file() and filename.resolve() == filename,
              "reference entry and boundary must be regular project modules")
        paths[module] = filename

    # A re-export or synchronous decorator can return an awaitable. Allocate
    # the event loop's own socketpair before loading any project code.
    import asyncio
    import sysconfig
    # Resolve the interpreter's own immutable build/OS settings now, before
    # the reference or its wheels can participate in import resolution. This
    # keeps lazy stdlib consumers under the same subsequent filesystem policy.
    sysconfig.get_config_vars()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    # -I -S supplies only the interpreter's own import locations. Freeze
    # these before any project import or addition to sys.path.
    vendor = Path(args.dependencies).resolve(strict=True) if args.dependencies else None
    if vendor:
        check(vendor.is_dir() and not vendor.is_relative_to(root) and not root.is_relative_to(vendor),
              "dependencies must be in a separate directory")
        # Explicit, immutable import root only. Never process .pth, pyvenv
        # scripts, user-site, PATH from the source, or sitecustomize.
        sys.path.append(str(vendor))
    probes = ImportProbes(vendor if process and sys.platform == "darwin" else None)
    runtime_paths = tuple(Path(p).resolve() for p in sys.path if os.path.isabs(p))
    tool = Path(__file__).resolve()
    scratch = None
    if args.scratch_dir:
        import tempfile
        scratch = Path(args.scratch_dir).resolve(strict=True)
        check(scratch.is_dir() and not scratch.is_relative_to(root) and not root.is_relative_to(scratch)
              and not any(scratch.is_relative_to(p) or p.is_relative_to(scratch) for p in runtime_paths),
              "scratch space must be separate from the project and import paths")
        tempfile.tempdir = str(scratch)
        if sys.platform == "darwin":
            import fcntl
        if os.name == "posix":
            import resource
            limit = 8 * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    isolated = bool(getattr(args, "private_copy", False))
    check(isolated == ("workspace" in spec), "private workspaces require a supervisor")
    if isolated:
        check(direct and spec.get("workspace") == "private" and sys.platform == "darwin" and scratch
              and root.name == "stage" and root.parent == scratch.parent and scratch.name == "tmp",
              "invalid isolated initialization directory")
    os.chdir(root)
    sys.dont_write_bytecode = True
    # Point the bytecode cache under a regular file so even a stale local
    # __pycache__ cannot be substituted for the source whose digest we report.
    sys.pycache_prefix = str(paths[entry_module] / "unused")
    resources = set(paths.values())
    failures = []
    write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

    def scratch_member(path, fd=-1):
        if not isinstance(path, (str, bytes)):
            return False
        path = Path(os.fsdecode(path))
        # shutil.rmtree uses unlinkat relative to an already opened directory.
        # Resolve the actual descriptor rather than trusting a basename.
        if not path.is_absolute():
            if not isinstance(fd, int) or fd < 0 or path.name != str(path) or path.name in ("", ".."):
                return False
            try:
                if sys.platform == "darwin":
                    parent = os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).split(b"\x00", 1)[0])
                elif sys.platform.startswith("linux"):
                    parent = os.readlink("/proc/self/fd/" + str(fd))
                else:
                    return False
                path = Path(parent) / path
            except OSError:
                return False
        return path.resolve().is_relative_to(scratch)

    # Defense in depth against accidental device traffic from setup hooks.
    # This audit hook is NOT an OS sandbox for malicious Python.
    def audit(event, values):
        if scratch and event in ("open", "os.mkdir", "os.remove", "os.rmdir", "os.listdir", "os.scandir", "os.rename"):
            if event == "os.rename":
                if scratch_member(values[0], values[2]) and scratch_member(values[1], values[3]):
                    return
            elif scratch_member(values[0], values[1] if event in ("os.remove", "os.rmdir") else -1):
                return
        if event.startswith(("socket.", "subprocess.", "ctypes.")) or event in (
                "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork"):
            if probes.observe(event, values):
                return
            failures.append("unexpected external I/O during reference capture: " + event)
            raise PermissionError(failures[-1])
        if isolated and not invoking and monitor and pure_attempt(event, values, root):
            return
        if isolated and not invoking and monitor and (
                (event == "open" and values[2] & write_flags) or
                (event == "os.mkdir" and values[2] == -1)):
            if journal_creation(root, values[0], values[2] if event == "open" else None, monitor, invoking):
                return
        if event in ("os.chdir", "os.chmod", "os.chown", "os.link", "os.mkdir", "os.remove",
                     "os.rename", "os.rmdir", "os.symlink", "os.truncate", "os.utime") or (
                event == "open" and values[2] & write_flags):
            hint = ""
            if direct and not invoking and not isolated and event in ("open", "os.mkdir"):
                hint = '; for new empty setup files only try boundary.workspace="private" with channel="transcript"'
            failures.append("unexpected file write during reference capture: " + event + hint)
            raise PermissionError(failures[-1])
        if event in ("open", "os.listdir", "os.scandir") and isinstance(values[0], (str, bytes)):
            filename = Path(os.fsdecode(values[0])).resolve()
            if filename.is_relative_to(root):
                if event == "open" and filename.is_file():
                    if isolated and monitor and any(e["path"] == filename.relative_to(root).as_posix()
                                                    for e in monitor.proof["workspace"]):
                        return
                    resources.add(filename)
            elif filename != tool and not any(filename.is_relative_to(p) for p in runtime_paths):
                failures.append("unexpected read outside reference project: " + str(filename))
                raise PermissionError(failures[-1])

    invoking = False
    monitor = None
    sys.addaudithook(audit)
    sys.path.insert(0, str(source))
    monitor = ProcessCapture(args, sample, root, failures, normalize) if process else None
    if monitor:
        if isolated:
            monitor.proof["workspace"] = []
        monitor.install()
    fixture = Adapter(args.entry, source, paths[entry_module], sample) if adapted else None
    if monitor:
        monitor.fixture = fixture
    calls = []
    phases = []
    trace = []
    replies = []
    originals = {}
    terminal_names = []
    invoking = False
    if callback:
        handoff = sample["handoff"] = {"version": 1, "terminal": args.boundary, "events": [],
                                       "overrides": [], "exception": None}
    observation = {"read": "cat -- ", "list": "ls -1A -- ", "glob": "ls -d1 -- ",
                   "exists": "test -e ", "islink": "test -L ", "readlink": "readlink -- ",
                   "realpath": "readlink -e -- "}
    def origins():
        # Capture only project-relative call sites. No locals or source text.
        frame = sys._getframe(2)
        sites = []
        while frame:
            file = Path(frame.f_code.co_filename)
            if file.is_relative_to(root):
                sites.append([file.relative_to(root).as_posix(), frame.f_lineno])
            frame = frame.f_back
        return sites[:16]

    def pick(obj, keys):
        for key in keys:
            if isinstance(key, str) and key.startswith("__"):
                raise ValueError("private attribute")
            if isinstance(key, str) and isinstance(obj, tuple) and key in getattr(obj, "_fields", ()):
                obj = getattr(obj, key)
            elif isinstance(obj, (dict, list, tuple)):
                obj = obj[key]
            else:
                obj = getattr(obj, key)
        return obj

    def capture(index, values, kwargs):
        spec = terminals[index]
        phase = None
        if callback:
            received = snapshot(values, kwargs)
        if spec:
            if callback or fixture:
                fields = {"args": values, "kwargs": kwargs}
            else:
                bound = inspect.signature(originals[index]).bind(*values, **kwargs)
                bound.apply_defaults()
                fields = bound.arguments
            if fixture:
                detected_phase = fixture.check_wire()
                fields["$topo"] = sample["topo"]
                fields["$request"] = sample["request"]
            # Generic process interfaces may expose standard input separately
            # from argv. If present it must survive the import even when the
            # candidate forgot to ask for it. Binding arbitrary input names
            # remains possible using the explicit argument selector.
            for key, value in fields.items():
                if callback or fixture:
                    options = key == "kwargs"
                else:
                    options = bound.signature.parameters[key].kind is inspect.Parameter.VAR_KEYWORD
                channels = [([key, k], v) for k, v in value.items()] if options else [([key], value)]
                for selector, data in channels:
                    if selector[-1].replace('_', '').lower() in ('stdin', 'standardinput', 'processinput'):
                        check(data is None or spec.get('stdin') == selector,
                              "missing standard input binding: stdin=" + repr(selector))
            target = pick(fields, spec["target"])
            if "phase" in spec:
                phase = pick(fields, spec["phase"])
                check(isinstance(phase, str) and phase in ("worker", "cleanup"), "invalid wire phase")
                phases.append(phase)
            elif fixture:
                phase = detected_phase
                phases.append(phase)
            source = spec["command"]
            if isinstance(source, list):
                command = pick(fields, source)
            else:
                join = source.get("join", " ")
                check(join in ("", " ", "shell"), "invalid token separator")
                tokens = []
                for path in source["parts"]:
                    part = pick(fields, path)
                    if isinstance(part, (list, tuple)):
                        check(join != "", "cannot collapse argv into raw text")
                        tokens.extend(part)
                    else:
                        tokens.append(part)
                command = "".join(map(command_text, tokens)) if join == "" else render_argv(tokens)
        else:
            target, command = values
        if 'observe' in spec:
            check('stdin' not in spec and spec['observe'] in observation, "invalid observation")
            path = os.fsdecode(command)
            check(os.path.isabs(path), "observation requires an absolute path")
            # No command here is executed. The host constrains the candidate's
            # path separately and requires a literal wire match with this call.
            command = observation[spec['observe']] + path
        else:
            command = render_argv(command) if isinstance(command, (list, tuple)) else command_text(command)
            if 'stdin' in spec:
                selector = spec['stdin']
                # Omitted optional keyword and None are different from an
                # explicit empty input, which still creates a pipe.
                options = selector[0] == 'kwargs' if callback or fixture else (
                    bound.signature.parameters[selector[0]].kind is inspect.Parameter.VAR_KEYWORD)
                supplied = not (options and len(selector) == 2 and selector[1] not in fields[selector[0]])
                data = pick(fields, selector) if supplied else None
                if data is not None:
                    command = 'printf %s ' + shlex.quote(command_text(data)) + ' | ' + command
        check(command and "\x00" not in command, "invalid empty or NUL wire command")
        check(isinstance(target, str), "wire target is not text")
        check(len(calls) < 512, "reference exceeded the action budget")
        calls.append({"target": target, "command": command})
        sites = origins()
        if len(terminals) > 1 or spec.get('observe') or spec.get('stdin'):
            check(sites, "typed transport has no source call frame")
        trace.append(sites)
        terminal_names.append(index)
        pos = len(calls)-1
        if sample.get("_experiment"):
            # Early exits can jump directly to finally handlers. Select their
            # responses by exact wire identity, independently of the candidate.
            raw = sample["replies"][pos] if pos < len(sample["replies"]) else ""
            for event in sample.get("_recovery", []):
                if phase != "worker" and event["target"] == target and event["command"] == command:
                    raw = event["reply"]
                    break
        else:
            check(pos < len(sample["replies"]), "missing reply %d for %s" % (pos+1, command[:160]))
            raw = sample["replies"][pos]
        replies.append(raw)
        raw = normalize(raw)
        if callback:
            handoff["events"].append({**received, "index": pos, "phase": phase, "sites": sites,
                                      "invoking": invoking, "reply": dict(raw)})
        if spec.get('observe'):
            output, kind = raw['stdout'], spec.get("reply")
            if kind == 'boolean':
                check(raw['exit_code'] in (0, 1) and not raw["stderr"], "ambiguous observation status")
                return raw["exit_code"] == 0
            if kind in ('file', 'lines', 'link'):
                check(raw['exit_code'] == 0 and not raw["stderr"], "failed or incomplete metadata observation")
                if kind == 'file':
                    mode = kwargs.get('mode', values[1] if len(values) > 1 else 'r')
                    check(mode in ('r', 'rt') and not kwargs.keys() - {'mode', 'encoding', 'errors', 'newline'}
                          and len(values) <= 2, "read-only text open required")
                    return io.StringIO(output)
                return output.splitlines() if kind == 'lines' else output.rstrip('\n')
        elif fixture:
            error = fixture.process_error(fields, raw)
            if error is not None:
                raise error
        if spec.get("reply") == "bytes":
            return raw["stdout"].encode("utf8")
        if spec.get("reply") == "tuple":
            return (raw["exit_code"], raw["stdout"], raw["stderr"])
        if spec.get("reply") == "mapping":
            return raw
        if spec.get("reply", "text") != "text":
            return response(spec["reply"], raw)
        return raw["stdout"]

    def replacements(index):
        def handler(*values, **kwargs):
            try:
                return capture(index, values, kwargs)
            except Exception as error:
                if fixture and isinstance(error, ExternalError):
                    raise
                failures.append(str(error)[:180])
                raise CaptureError("invalid wire binding: " + failures[-1]) from error

        async def async_handler(*values, **kwargs):
            return handler(*values, **kwargs)
        return handler, async_handler

    stubs = [replacements(i) for i in range(len(terminals))]
    stub, async_stub = stubs[0]

    def load(module):
        loaded = importlib.import_module(module)
        check(Path(loaded.__file__).resolve() == paths[module], "reference resolved outside the selected project")
        return loaded

    if not callback and not fixture and not monitor:
        # Importing pkg.port can run pkg/__init__.py, which in turn imports
        # a scenario holding a direct alias. Patch before that import returns.
        targets = {}
        for index, (target, module) in enumerate(modules[1:]):
            targets.setdefault(module, []).append((index, target[len(module)+1:].split(".")))

        class WireLoader(importlib.machinery.SourceFileLoader):
            def exec_module(self, wire):
                super().exec_module(wire)
                for index, method in targets[self.name]:
                    owner = wire
                    for component in method[:-1]:
                        owner = getattr(owner, component)
                        check(inspect.isclass(owner) and Path(inspect.getfile(owner)).resolve().is_relative_to(root),
                              "terminal must be defined by a project class")
                    original = inspect.getattr_static(owner, method[-1])
                    descriptor = isinstance(original, (staticmethod, classmethod))
                    if descriptor:
                        wrapper = type(original)
                        original = original.__func__
                    check(callable(original), "invalid transport")
                    originals[index] = original
                    replacement = stubs[index][int(inspect.iscoroutinefunction(original))]
                    setattr(owner, method[-1], wrapper(replacement) if descriptor else replacement)

        class WireFinder:
            def find_spec(self, fullname, path=None, target=None):
                if fullname in targets:
                    filename = str(paths[fullname])
                    return importlib.util.spec_from_file_location(fullname, filename, loader=WireLoader(fullname, filename))

        finder = WireFinder()
        sys.meta_path.insert(0, finder)
        try:
            for module in targets:
                load(module)
            check(len(originals) == len(terminals), "transport was already imported")
        finally:
            sys.meta_path.remove(finder)
    scenario = None if fixture else load(entry_module)
    probes.finish()
    sample.pop("importProbes", None)
    if probes.denied:
        sample["importProbes"] = probes.denied
    # A scenario may mutate the received objects; the separate candidate must
    # get the identical original inputs, never the state after the execution.
    inputs = {"$topo": copy.deepcopy(sample["topo"]), "$request": copy.deepcopy(sample["request"])}
    injected = False
    constructed = 0
    prepared = precision_prepare.prepare(monitor, scenario, source, copy.deepcopy(inputs)) if direct else {}

    def construct(cls, binding, depth=0):
        check(inspect.isclass(cls) and Path(inspect.getfile(cls)).resolve().is_relative_to(root),
              "context must be a class defined in the project")
        args, kwargs = arguments(binding, depth)
        if callback:
            check_default(cls, args, kwargs)
        if monitor:
            return construct_project(monitor, cls, binding, args, kwargs)
        return cls(*args, **kwargs)

    def check_default(fn, args, kwargs):
        field = default_provider(fn, args, kwargs, async_stub if spec.get("async") else stub)
        if field:
            handoff["overrides"].append(field)

    def argument(value, depth):
        nonlocal injected, constructed
        check(not process or depth <= 10, "process arguments too deeply nested")
        if isinstance(value, list):
            return [argument(item, depth+1) for item in value]
        if isinstance(value, dict):
            if "$path" in value:
                keys = value["$path"]
                check(isinstance(keys, list) and 2 <= len(keys) <= 24 and keys[0] in inputs,
                      "invalid input path")
                selected = inputs[keys[0]]
                for key in keys[1:]:
                    check(isinstance(selected, (list, dict)), "invalid input selector")
                    selected = selected[key]
                return selected
            if direct and "$prepared" in value:
                check(len(value) == 1, "expected only a prepared reference")
                return precision_prepare.context(prepared, value["$prepared"], root)
            if "$new" in value:
                if monitor:
                    constructed += 1
                    check(constructed <= 16 and not value.keys() - {"$new", "args", "kwargs"},
                          "invalid project constructor or constructor limit")
                    cls = project_class(scenario, value["$new"], root)
                    return construct(cls, value, depth+1)
                check(valid_name(value["$new"]), "invalid class")
                return construct(inspect.getattr_static(scenario, value["$new"]), value)
            if "$attrs" in value:
                check(not process, "use an original project class")
                attrs = value["$attrs"]
                check(isinstance(attrs, dict) and all(map(valid_name, attrs)), "invalid context attributes")
                return SimpleNamespace(**{k: argument(v, depth+1) for k, v in attrs.items()})
            return {k: argument(v, depth+1) for k, v in value.items()}
        if process and value not in inputs:
            check(value != "$wire", "callback cannot prove a process launch")
            return value
        if callback and value == "$wire":
            injected = True
            return async_stub if spec.get("async") else stub
        check(value in inputs, "only Topo and request available")
        return inputs[value]

    def arguments(binding, depth=0):
        positional = binding.get("args", [])
        keywords = binding.get("kwargs", {})
        check(isinstance(positional, list) and isinstance(keywords, dict) and all(map(valid_name, keywords)),
              "invalid invocation arguments")
        return ([argument(item, depth+2) for item in positional],
                {k: argument(v, depth+2) for k, v in keywords.items()})

    if fixture:
        fixture.prepare([] if monitor else [pair[0] for pair in stubs], process=process)
        entry, positional, keywords = fixture.run, [], {}
    else:
        entry_path = args.entry[len(entry_module)+1:].split(".")
        owner = scenario
        for key in entry_path[:-1]:
            owner = inspect.getattr_static(owner, key)
            check(direct or inspect.isclass(owner), "invalid entry class")
        if direct:
            owner = precision_prepare.receiver(monitor, owner, len(entry_path) > 1, prepared)
        if "init" in spec or (process and inspect.isclass(owner) and not isinstance(
                inspect.getattr_static(owner, entry_path[-1]), (classmethod, staticmethod))):
            owner = construct(owner, spec.get("init", {}))
        entry = (precision_prepare.member(owner, entry_path[-1], root)
                 if direct else getattr(owner, entry_path[-1]))
        if "invoke" in spec:
            positional, keywords = arguments(spec["invoke"])
        elif spec.get("keywords"):
            positional, keywords = [], dict(zip(spec["keywords"], (inputs["$topo"], inputs["$request"])))
        else:
            positional, keywords = [inputs["$topo"], inputs["$request"]], {}
        check(not callback or injected, "callback requires $wire in invoke or init")
        if not process and "_identity" in sample:
            # Locate only already loaded, local definitions. Never import a new
            # module or follow a descriptor supplied by an independent reviewer.
            def defined(path):
                parts = path.split(".")
                for stop in range(len(parts)-1, 0, -1):
                    mod = sys.modules.get(".".join(parts[:stop]))
                    file = getattr(mod, "__file__", None)
                    if mod is None or not file or not Path(file).resolve().is_relative_to(root):
                        continue
                    value = mod
                    for part in parts[stop:]:
                        check(part.isidentifier() and not part.startswith("__"), "Unsafe alias")
                        value = inspect.getattr_static(value, part)
                    return value.__func__ if isinstance(value, (staticmethod, classmethod)) else value
                return None
            other_entry, other_wire = sample["_identity"]
            a = defined(other_entry)
            if callback:
                agrees = other_wire == other_entry + ".callback"
            else:
                b = defined(other_wire)
                agrees = b is originals[0] or b is stub or b is async_stub
            check(a is getattr(entry, "__func__", entry) and agrees, "Independent entry/terminal disagrees")
            sample["aliasVerified"] = True
        inspect.signature(entry, follow_wrapped=False).bind(*positional, **keywords)
        if callback:
            check_default(entry, positional, keywords)
    result = None
    try:
        invoking = True
        if monitor and not fixture:
            output = monitor.run(owner, entry, positional, keywords, arguments, loop)
        else:
            output = entry(*positional, **keywords)
        if inspect.isawaitable(output):
            output = loop.run_until_complete(output)
        result = output
        outcome = "ok"
    except CaptureError:
        raise
    except Exception as error:
        if callback:
            handoff["exception"] = type(error).__name__
        status = (monitor.failure(error) if monitor else None) or getattr(error, "outcome", None) or getattr(error, "kind", None)
        if fixture:
            if failures:
                raise CaptureError("reference could not execute: " + failures[0]) from error
            if isinstance(error, FixtureError):
                raise
            if not fixture.invoked:
                raise CaptureError("fixture setup did not reach entry: " + str(error)) from error
            names = [type(error).__name__, *(key for key in fixture.config.get("errors", {})
                     if fixture.matches(error, key))]
            status = next((fixture.config["errors"][k] for k in names
                           if k in fixture.config.get("errors", {})), status)
            if isinstance(error, ExternalError) and not status:
                status = "transport"
        if status:
            check(status in ("condition", "parse", "transport", "recovery"), "unknown reference outcome")
            outcome = status
        elif isinstance(error, (AssertionError, RuntimeError)):
            outcome = "condition"
        elif isinstance(error, (KeyError, ValueError, TypeError, IndexError)):
            outcome = "parse"
        elif direct and monitor.events and monitor.events[-1]["completed"] and not failures and not isinstance(
                error, (OSError, FixtureError)):
            name = type(error).__module__ + "." + type(error).__qualname__
            source_file = getattr(sys.modules.get(type(error).__module__), "__file__", None)
            if source_file and Path(source_file).resolve().is_relative_to(root):
                raise CaptureError("Unclassified native exception after a completed process: " + name
                                   + ". Read the actual raise site. Reprobe with boundary.errors only for a "
                                     "single source-supported outcome; never map a setup or import failure.") from error
            raise
        else:
            raise
    finally:
        invoking = False
        loop.close()
    check(not failures, "source swallowed a capture failure (invalid wire binding or I/O): " + str(failures[:1]))
    if fixture:
        check(fixture.invoked and not fixture.failures, "fixture failure " + str(fixture.failures[:1]))
    if monitor:
        result = monitor.finish(outcome, result)
        calls, phases, replies, trace = monitor.calls, monitor.phases, monitor.replies, monitor.trace
    elif len(terminals) > 1:
        sample['terminals'] = terminal_names
    if "phase" in spec or fixture:
        sample["phases"] = phases
    if sample.get("_experiment"):
        sample["replies"] = replies
        sample.pop("_recovery", None)
    if not monitor and len(calls) != len(sample["replies"]):
        raise ValueError("reply count mismatch for %s, captured %d, outcome %s, last %s" %
                         (sample["id"], len(calls), outcome, calls[-1:] or "no call"))
    files = {}
    for filename in sorted(resources):
        digest = hashlib.sha256()
        with filename.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024*1024), b""):
                digest.update(chunk)
        files[filename.relative_to(root).as_posix()] = digest.hexdigest()
    print(json.dumps(dict(sample, calls=calls, trace=trace, result=result, outcome=outcome, files=files)))


if __name__ == "__main__":
    import subprocess
    parser = argparse.ArgumentParser()
    for key in ("project", "entry", "boundary"):
        parser.add_argument("--"+key, required=True)
    parser.add_argument("--vectors")
    parser.add_argument("--single", action="store_true")
    parser.add_argument("--dependencies", help=argparse.SUPPRESS)
    parser.add_argument("--wire-dir", help=argparse.SUPPRESS)
    parser.add_argument("--scratch-dir", help=argparse.SUPPRESS)
    parser.add_argument("--private-copy", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.single:
        try:
            record(args, json.load(sys.stdin))
        except MissingTool as missing:
            print(json.dumps({"missingTool": missing.args[0]}))
            sys.exit(45)
    else:
        samples = json.load(sys.stdin) if args.vectors == "-" else json.loads(Path(args.vectors).read_text(encoding="utf8"))
        runs = []
        for sample in samples:
            command = [sys.executable, "-I", "-B", "-S", "-X", "utf8", __file__, *sys.argv[1:], "--single"]
            proc = launch(command, sample)
            if proc.returncode:
                sys.exit("capture " + sample["id"] + ": " + proc.stderr.decode("utf-8","replace")[-850:])
            runs.append(json.loads(proc.stdout.splitlines()[-1]))
        print(json.dumps({"entry": args.entry, "boundary": args.boundary, "samples": runs}))
