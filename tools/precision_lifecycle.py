"""Invoke only already-loaded project types and native lifecycle methods."""
import enum
import functools
import hashlib
import inspect
import json
import sys
from pathlib import Path

from precision_adapter import FixtureError, ensure, parts


def local(obj, root):
    try:
        file = Path(inspect.getfile(obj)).resolve(strict=True)
    except (TypeError, OSError, ValueError) as error:
        raise FixtureError("project source unavailable") from error
    ensure(file.is_relative_to(root) and file.suffix == ".py", "project Python source required")
    return file.relative_to(root).as_posix()


def project_class(module, name, root):
    names = parts(name)
    ensure(len(names) <= 8, "constructor path too long")
    obj = module
    for key in names:
        ensure(inspect.ismodule(obj) or inspect.isclass(obj), "constructor path crosses a descriptor")
        local(obj, root)
        obj = inspect.getattr_static(obj, key, None)
    ensure(type(obj) is type, "constructor must be a visible ordinary project class")
    local(obj, root)
    return obj


def inputs_digest(values):
    """Fingerprint resolved arguments without exporting them or invoking custom repr."""
    def encode(value, depth=0):
        cls = type(value)
        if cls in (str, int, bool, float, type(None)):
            return value
        if depth < 12 and cls in (tuple, list):
            return [cls.__name__, [encode(v, depth + 1) for v in value]]
        if depth < 12 and cls is dict:
            return ["dict", [[encode(k, depth + 1), encode(v, depth + 1)]
                             for k, v in value.items()]]
        # Project objects are identified by their type and separate construction
        # evidence. Never traverse their caches, properties or connections.
        return ["object", cls.__module__, cls.__qualname__]

    return hashlib.sha256(json.dumps(encode(values), ensure_ascii=True).encode()).hexdigest()


def bound_digest(fn, args, kwargs):
    actual = inspect.signature(fn).bind(*args, **kwargs)
    actual.apply_defaults()
    return inputs_digest(actual.arguments)


def forwarding_probe(monitor, code, stage):
    """Record just the two requested native definitions in a sealed comparison."""
    other = monitor.options.get("forward")
    if not other or stage["role"] not in ("entry", "acquire"):
        return None
    target = (str(monitor.root / other[0]), other[1])
    calls = stage["nativeCalls"] = []
    previous = sys.getprofile()
    ensure(previous is None, "cannot prove forwarding under another profiler")

    def profile(frame, event, arg):
        obj = frame.f_code
        if event != "call" or (obj is not code and (obj.co_filename, obj.co_firstlineno) != target):
            return
        ensure(len(calls) < 128, "too many nested or resumed native invocations")
        count = obj.co_argcount + obj.co_kwonlyargcount
        count += bool(obj.co_flags & inspect.CO_VARARGS) + bool(obj.co_flags & inspect.CO_VARKEYWORDS)
        data = frame.f_locals
        actual = {k: data[k] for k in obj.co_varnames[:count]}
        evidence = {"file": local(obj, monitor.root), "line": obj.co_firstlineno,
                    "inputs": inputs_digest(actual)}
        # A module wrapper and a direct bound method can reach the same
        # configured singleton. Require identity at the actual native call.
        if obj.co_argcount:
            receiver = data[obj.co_varnames[0]]
            evidence["initializedBy"] = [i for i, (_, value) in
                                         enumerate(getattr(monitor, "setup_receivers", ())) if value is receiver]
            if type(receiver).__module__ != "builtins":
                evidence["aliases"] = inputs_digest(sorted(key for key, value in frame.f_globals.items()
                                                          if isinstance(key, str) and value is receiver))
        calls.append(evidence)

    sys.setprofile(profile)
    return profile


def construct(monitor, cls, binding, args, kwargs):
    file = local(cls, monitor.root)
    nested = "$new" in binding
    if nested:
        ensure(type(cls) is type, "custom constructor metaclass unsupported")
        # Reject an inherited foreign constructor even if the class itself
        # resides in the project. Dataclasses generate __init__ dynamically.
        for key in ("__init__", "__new__"):
            fn = inspect.getattr_static(cls, key)
            if isinstance(fn, staticmethod):
                fn = fn.__func__
            if fn is getattr(object, key):
                continue
            code = getattr(fn, "__code__", None)
            if key == "__init__" and code and code.co_filename == "<string>" and "__dataclass_fields__" in vars(cls):
                continue
            ensure(code and Path(code.co_filename).is_relative_to(monitor.root),
                   "constructor implementation must be local")
    record = {"kind": "argument" if nested else "owner", "file": file,
              "class": cls.__module__ + "." + cls.__qualname__, "binding": binding, "phase": monitor.phase}
    monitor.proof["constructors"].append(record)
    begin = len(monitor.events)
    try:
        record["inputs"] = bound_digest(cls, args, kwargs)
        obj = cls(*args, **kwargs)
    except Exception as error:
        # Keep the supervisor's reason visible even when the caller only
        # sees the last lines of a deeply nested initialization failure.
        reason = str(error) if isinstance(error, PermissionError) else ""
        detail = " " + reason[:320] if reason.startswith("unexpected ") else ""
        raise FixtureError("project constructor failed: " + record["class"] + " " + type(error).__name__ + detail) from error
    ensure(type(obj) is cls, "constructor returned a substitute implementation")
    record["events"] = list(range(begin, len(monitor.events)))
    ensure(not nested or not record["events"], "nested constructor attempted an external command")
    return obj


def native_method(obj, name, root, instance):
    if instance:
        ensure(not inspect.isclass(obj) and not inspect.ismodule(obj), "expected a returned project instance")
        local(type(obj), root)
    source = type(obj) if instance else obj
    descriptor = inspect.getattr_static(source, name, None)
    if inspect.isfunction(descriptor):
        if inspect.ismodule(obj):
            return descriptor
        if not inspect.isclass(obj):
            return descriptor.__get__(obj, type(obj))
    if not instance and isinstance(descriptor, (classmethod, staticmethod)):
        return getattr(obj, name)
    raise FixtureError("lifecycle requires an original bound method: " + name)


def run(monitor, owner, entry, positional, keywords, arguments, loop):
    proof = monitor.proof
    lifecycle = monitor.spec.get("lifecycle", {})
    receiver = lifecycle.get("receiver", "owner")
    ensure(receiver in ("owner", "result", "context"), "invalid lifecycle receiver")
    proof["receiver"] = receiver

    def invoke(method, args, kwargs, role, read=None):
        code = getattr(inspect.unwrap(method), "__code__", None)
        ensure(code and Path(code.co_filename).is_relative_to(monitor.root), "original project method required")
        try:
            inputs = bound_digest(method, args, kwargs)
        except (TypeError, ValueError) as exc:
            raise FixtureError("invalid invocation for " + code.co_name) from exc
        stage = {"inputs": inputs, "role": role, "name": code.co_name, "file": local(code, monitor.root),
                 "line": code.co_firstlineno, "phase": monitor.phase}
        if "receiverSource" in proof:
            stage["onReceiver"] = getattr(method, "__self__", None) is owner
        proof["stages"].append(stage)
        proof["invocations"].append([monitor.phase, code.co_name, code.co_firstlineno])
        monitor.active = code
        probe = forwarding_probe(monitor, code, stage)
        try:
            output = read() if read else method(*args, **kwargs)
            if inspect.isawaitable(output):
                ensure(role not in ("enter", "exit"), "async context protocol unsupported")
                output = loop.run_until_complete(output)
            stage["status"] = "returned"
            return output
        except BaseException as error:
            stage.update(status="raised", exception=type(error).__name__)
            raise
        finally:
            monitor.active = None
            if probe:
                intact = sys.getprofile() is probe
                sys.setprofile(None)
                ensure(intact, "forwarding probe interrupted")

    def read_property(obj, path):
        # Run the project's actual getter under the same call-site monitor as
        # a method. A trailing path can only select existing data, never call
        # another descriptor, import a module, or supply a transformed result.
        keys = parts(path)
        ensure(len(keys) <= 8 and all(not key.startswith("_") for key in keys),
               "only public property paths are supported")
        local(type(obj), monitor.root)
        prop = inspect.getattr_static(type(obj), keys[0], None)
        ensure(type(prop) in (property, functools.cached_property), "original project property required")
        getter = prop.fget if type(prop) is property else prop.func
        ensure(inspect.isfunction(getter), "original getter required")
        value = invoke(getter.__get__(obj, type(obj)), (), {}, "property", lambda: getattr(obj, keys[0]))
        stage = proof["stages"][-1]
        stage["property"] = path
        for key in keys[1:]:
            try:
                if type(value) is dict:
                    value = value[key]
                elif isinstance(value, enum.Enum) and key in ("name", "value"):
                    value = object.__getattribute__(value, "_" + key + "_")
                else:
                    value = inspect.getattr_static(value, key)
                    ensure(not inspect.isroutine(value) and not inspect.isdatadescriptor(value)
                           and not inspect.ismodule(value) and not inspect.isclass(value), "property tail must be data")
            except (KeyError, AttributeError) as exc:
                raise FixtureError("missing data field in original result") from exc
        return value

    def additional(obj, item, role):
        if "property" in item:
            ensure(role == "use" and set(item) == {"property"}, "invalid lifecycle property")
            return read_property(obj, item["property"])
        try:
            method_name = parts(item["method"])
            ensure(len(method_name) == 1, "use a single bound receiver method")
            method = native_method(obj, method_name[0], monitor.root, receiver != "owner")
            args, kwargs = arguments(item.get("invoke", {}))
        except (AttributeError, KeyError, TypeError, ValueError, IndexError) as exc:
            raise FixtureError("invalid lifecycle binding") from exc
        return invoke(method, args, kwargs, role)

    def use(obj):
        result = acquired
        for item in lifecycle.get("use", []):
            result = additional(obj, item, "use")
        return result

    acquired = invoke(entry, positional, keywords, "acquire" if lifecycle else "entry")
    if not lifecycle:
        return acquired
    if receiver == "context":
        ensure("cleanup" not in lifecycle, "native context cannot have manual cleanup")
        # __exit__ does not run when __enter__ raises. A real project may
        # explicitly release a partial acquisition before propagating failure.
        for name in monitor.spec.get("cleanupFrames", []):
            ensure(len(parts(name)) == 1, "expected a native context cleanup method")
            method = native_method(acquired, name, monitor.root, True)
            monitor.codes.add(inspect.unwrap(method).__code__)
        enter = native_method(acquired, "__enter__", monitor.root, True)
        exit_method = native_method(acquired, "__exit__", monitor.root, True)

        class RecordedContext:
            # Let Python pass through the real exception and traceback.
            def __enter__(self):
                return invoke(enter, (), {}, "enter")

            def __exit__(self, typ, value, tb):
                monitor.phase = "cleanup"
                proof["exitException"] = typ.__name__ if typ else None
                decision = invoke(exit_method, (typ, value, tb), {}, "exit")
                ensure(decision is None or decision is False, "unproven context exception suppression")
                monitor.phase = "worker"
                return False

        with RecordedContext() as active:
            return use(active)

    current = acquired if receiver == "result" else owner
    try:
        return use(current)
    finally:
        monitor.phase = "cleanup"
        failed = None
        for item in reversed(lifecycle.get("cleanup", [])):
            try:
                additional(current, item, "cleanup")
            except Exception as exc:
                failed = exc
        if failed:
            raise failed
        monitor.phase = "worker"
