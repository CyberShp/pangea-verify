"""Local Python preparation for process capture.

The agent binds source objects and invokes the project's own initialization.
The actual business invocation, replies, lifecycle and result stay with the
capture host. No generated adapter or original module runs on a member.
"""
import ast
import hashlib
import importlib
import inspect

from precision_adapter import ensure
from precision_lifecycle import bound_digest, construct, local, native_method


def identifier(name):
    ensure(name.isidentifier() and not name.startswith("__"), "invalid preparation name")
    return name


class Guards(ast.NodeTransformer):
    """Compile the adapter, never parse or rewrite the automation project."""

    allowed = (ast.Module, ast.Assign, ast.Expr, ast.Name, ast.Constant, ast.List,
               ast.Tuple, ast.Dict, ast.Load, ast.Store, ast.If, ast.IfExp, ast.Compare,
               ast.Eq, ast.NotEq, ast.Is, ast.IsNot, ast.BoolOp, ast.And, ast.Or,
               ast.UnaryOp, ast.Not, ast.USub, ast.keyword)

    def generic_visit(self, node):
        ensure(isinstance(node, self.allowed), "unsupported preparation syntax: " + type(node).__name__)
        return super().generic_visit(node)

    def visit_Name(self, node):
        identifier(node.id)
        if isinstance(node.ctx, ast.Store):
            ensure(node.id not in ("api", "topo", "request"), "cannot replace a preparation input")
        return node

    def visit_Dict(self, node):
        ensure(all(node.keys), "explicit data keys required")
        return self.generic_visit(node)

    def visit_Assign(self, node):
        ensure(len(node.targets) == 1 and isinstance(node.targets[0], ast.Name),
               "preparation may assign only a local context variable")
        return self.generic_visit(node)

    @staticmethod
    def guard(node, name, *args, keywords=None):
        return ast.copy_location(ast.Call(ast.Name("__" + name, ast.Load()),
                                          list(args), keywords or []), node)

    def visit_Call(self, node):
        ensure(all(k.arg and identifier(k.arg) for k in node.keywords), "explicit keyword arguments required")
        return self.guard(node, "invoke", self.visit(node.func),
                          *(self.visit(arg) for arg in node.args),
                          keywords=[self.visit(k) for k in node.keywords])

    def visit_Attribute(self, node):
        return self.guard(node, "field", self.visit(node.value), ast.Constant(identifier(node.attr)))

    def visit_Subscript(self, node):
        return self.guard(node, "select", self.visit(node.value), self.visit(node.slice))

    def bind_import(self, node, binding, module, attribute=None):
        target = self.visit(ast.Name(binding, ast.Store()))
        value = self.guard(node, "module", ast.Constant(module), ast.Constant(attribute))
        return ast.copy_location(ast.Assign([target], value), node)

    def visit_Import(self, node):
        return [self.bind_import(node, alias.asname or alias.name.split(".")[0], alias.name,
                                 None if alias.asname else "") for alias in node.names]

    def visit_ImportFrom(self, node):
        ensure(not node.level and node.module, "use an absolute project import")
        return [self.bind_import(node, alias.asname or alias.name, node.module, identifier(alias.name))
                for alias in node.names]


def member(obj, key, root):
    """Do not invoke a foreign descriptor or follow a module outside the project."""
    if inspect.ismodule(obj) or inspect.isclass(obj):
        local(obj, root)
    else:
        local(type(obj), root)
    value = inspect.getattr_static(obj, key)
    if isinstance(value, (classmethod, staticmethod)) or (
            inspect.isfunction(value) and not inspect.ismodule(obj)):
        return native_method(obj, key, root, False)
    return value


def select(obj, key):
    ensure(type(obj) in (list, tuple, dict) and type(key) in (str, int), "expected a data selector")
    return obj[key]


def prepare(monitor, module, source, inputs):
    code = monitor.spec.get("prepare")
    if code is None:
        return {}
    ensure(isinstance(code, str) and code.strip() and len(code) <= 8192, "invalid preparation source")
    root = monitor.root
    monitor.setup_receivers = []
    record = monitor.proof["setup"] = {"digest": hashlib.sha256(code.encode()).hexdigest(),
                                       "imports": [], "calls": []}

    def load(name, attr):
        parts = [identifier(key) for key in name.split(".")]
        stem = source.joinpath(*parts)
        filename = stem / "__init__.py" if stem.is_dir() else stem.with_suffix(".py")
        ensure(filename.is_file() and filename.resolve() == filename,
               "preparation must import a project file: " + name)
        obj = importlib.import_module(name)
        ensure(local(obj, root) == filename.relative_to(root).as_posix(), "import is not the stated project file")
        record["imports"].append({"module": name, "file": local(obj, root)})
        if attr is None:
            return obj
        if not attr:
            return importlib.import_module(parts[0])
        if inspect.getattr_static(obj, attr, None) is None and (
                (stem / attr).with_suffix(".py").is_file() or (stem / attr / "__init__.py").is_file()):
            return load(name + "." + attr, None)
        return member(obj, attr, root)

    def check_argument(value):
        if type(value) in (str, int, float, bool, type(None)):
            return
        if type(value) in (list, tuple, dict):
            if type(value) is dict:
                ensure(all(type(k) in (str, int) for k in value), "only data keys in preparation")
                value = value.values()
            for item in value:
                check_argument(item)
            return
        ensure(not callable(value) and not inspect.ismodule(value), "preparation cannot inject a provider")
        local(type(value), root)

    def invoke(fn, /, *args, **kwargs):
        check_argument(args)
        check_argument(kwargs)
        calls = record["calls"]
        ensure(len(calls) < 32, "preparation call limit")
        if inspect.isclass(fn):
            calls.append({"role": "construct", "file": local(fn, root), "name": fn.__qualname__})
            return construct(monitor, fn, {"$new": fn.__qualname__}, args, kwargs)
        ensure(inspect.ismethod(fn) or inspect.isfunction(fn), "preparation requires a project function")
        code_obj = fn.__code__
        calls.append({"role": "initialize", "file": local(code_obj, root), "inputs": bound_digest(fn, args, kwargs),
                      "line": code_obj.co_firstlineno, "name": fn.__qualname__})
        if inspect.ismethod(fn):
            monitor.setup_receivers.append((calls[-1], fn.__self__))
        ensure(not (inspect.iscoroutinefunction(fn) or inspect.isgeneratorfunction(fn)
                    or inspect.isasyncgenfunction(fn)), "preparation must finish synchronously")
        result = fn(*args, **kwargs)
        ensure(not inspect.isawaitable(result), "preparation must finish synchronously")
        return result

    tree = ast.parse(code, filename="<preparation>")
    ensure(sum(1 for _ in ast.walk(tree)) <= 512, "preparation syntax budget exceeded")
    program = compile(ast.fix_missing_locations(Guards().visit(tree)), "<preparation>", "exec")
    # Internal names cannot occur in source, all calls are wrapped. Original
    # code still runs in the same isolated, audited reference interpreter.
    helpers = {"__builtins__": {}, "__invoke": invoke, "__module": load,
               "__field": lambda obj, key: member(obj, key, root), "__select": select}
    scope = {"api": module, "topo": inputs["$topo"], "request": inputs["$request"]}
    beginning = len(monitor.events)
    monitor.preparing = True
    try:
        exec(program, helpers, scope)
    finally:
        monitor.preparing = False
    ensure(beginning == len(monitor.events), "preparation attempted external operations")
    return {k: v for k, v in scope.items() if k not in ("api", "topo", "request")}


def context(prepared, key, root):
    ensure(isinstance(key, str) and key in prepared, "missing prepared argument")
    obj = prepared[key]
    ensure(not callable(obj) and not inspect.ismodule(obj), "prepared argument cannot be a provider")
    local(type(obj), root)
    return obj


def receiver(monitor, owner, named, prepared):
    """Prefer the existing receiver. A factory must return the declared class."""
    if "client" in prepared:
        ensure("init" not in monitor.spec and named, "client replaces only class initialization")
        value = prepared["client"]
        ensure((inspect.isclass(owner) and type(value) is owner) or value is owner,
               "prepared client does not match the declared entry owner")
        kind = "prepared" if inspect.isclass(owner) else "shared"
        owner = value
    elif inspect.isclass(owner) or not named:
        return owner
    else:
        kind = "shared"
    ensure(not inspect.isclass(owner) and not inspect.ismodule(owner) and "init" not in monitor.spec,
           "do not reconstruct a shared entry object")
    cls = type(owner)
    for call, obj in getattr(monitor, "setup_receivers", ()):
        call["onReceiver"] = obj is owner
    monitor.proof["receiverSource"] = {"kind": kind, "file": local(cls, monitor.root),
                                        "class": cls.__module__ + "." + cls.__qualname__}
    return owner
