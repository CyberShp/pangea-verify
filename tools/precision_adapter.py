"""Private, declarative fixture for an existing Python entry with missing dependencies.

Only functions compiled from project bytes may form the scenario. No candidate
code, command templates, result expressions or expected outcomes execute here.
The fixture is trusted like the project itself and never shipped to a reader.
"""
import __future__
import ast
import copy
import contextlib
import inspect
import importlib
import sys
import types


class FixtureError(Exception):
    """A missing test fixture must never be scored as a business failure."""


def ensure(condition, message):
    if not condition:
        raise FixtureError(message)


def parts(path):
    ensure(isinstance(path, str) and 0 < len(path) <= 512 and
           all(k.isidentifier() and not k.startswith('__') for k in path.split('.')), 'invalid fixture name')
    return path.split('.')


def child(obj, key):
    if isinstance(obj, (list, tuple)) and isinstance(key, int):
        return obj[key]
    ensure(isinstance(key, str) and not key.startswith('__'), 'invalid fixture attribute')
    return obj[key] if isinstance(obj, dict) else getattr(obj, key)


def pick(obj, keys):
    for key in keys:
        obj = child(obj, key)
    return obj


def put(obj, key, value):
    elements = parts(key)
    for field in elements[:-1]:
        if not hasattr(obj, field):
            setattr(obj, field, types.SimpleNamespace())
        obj = getattr(obj, field)
    ensure(not inspect.ismodule(obj) and not inspect.isclass(obj), 'cannot mutate imported modules or types')
    setattr(obj, elements[-1], value)


class LocalOverlay:
    """Read original attributes, replacing terminals only in the compiled fixture."""
    def __init__(self, source):
        self.__wrapped_source = source

    def __getattr__(self, name):
        return getattr(self.__wrapped_source, name)


def install_global(scope, path, handler):
    # Shadow e.g. a filesystem dependency for this project only. Never
    # monkey-patch os.path, builtins, or any object in sys.modules.
    if len(path) == 1:
        scope[path[0]] = handler
        return
    obj = scope.get(path[0])
    if not isinstance(obj, LocalOverlay):
        obj = scope[path[0]] = LocalOverlay(obj)
    for field in path[1:-1]:
        child = getattr(obj, field, None)
        if not isinstance(child, LocalOverlay):
            child = LocalOverlay(child)
            setattr(obj, field, child)
        obj = child
    setattr(obj, path[-1], handler)


class InlineThread:
    """Deterministic scheduling for concurrency-free reference replay only."""
    def __init__(self, group=None, target=None, name=None, args=(), kwargs=None, **options):
        self.work = target, args, kwargs or {}

    def start(self):
        target, args, kwargs = self.work
        target(*args, **kwargs)

    def join(self, timeout=None):
        pass

    def is_alive(self):
        return False


class PlaceholderContext(contextlib.nullcontext):
    def __call__(self, *args, **kwargs):
        return contextlib.nullcontext()


class ExternalError(Exception):
    def __init__(self, *args, **kwargs):
        super().__init__(*args)
        self.__dict__.update(kwargs)


def ignore(*args, **kwargs):
    pass


def identity(x, *args, **kwargs):
    return x


class Adapter:
    def __init__(self, entry, root, file, sample):
        self.spec = sample['_binding']
        self.config = self.spec['adapter']
        self.root = root
        self.file = file
        self.module = self.spec.get('entryModule') or entry.rsplit('.', 1)[0]
        self.entry = entry[len(self.module)+1:]
        self.phase = 'worker'
        self.failures = []
        self.env = {'$topo': copy.deepcopy(sample['topo']), '$request': copy.deepcopy(sample['request'])}
        self.globals = types.SimpleNamespace()
        self.proof = {'module': self.module, 'entry': self.entry, 'ignored': [], 'invocations': []}
        self.counter = 0
        sample['fixture'] = self.proof
        self.active = None
        self.invoked = False
        self.process = False

    def expand(self, value, depth=0):
        try:
            return self._expand(value, depth)
        except (TypeError, AttributeError, KeyError, IndexError, ValueError) as exc:
            raise FixtureError("invalid fixture reference " + str(exc)) from exc

    def _expand(self, value, depth):
        ensure(depth < 32, 'fixture nesting limit')
        sub = lambda v: self.expand(v, depth + 1)
        if isinstance(value, list):
            return [sub(v) for v in value]
        if isinstance(value, dict):
            if len(value) == 1:
                key, arg = next(iter(value.items()))
                if key == '$path':
                    return pick(self.env, arg)
                if key == '$attrs':
                    obj = types.SimpleNamespace()
                    for name, item in arg.items():
                        put(obj, name, sub(item))
                    return obj
                if key == '$and':
                    return all(sub(x) for x in arg)
                if key == '$or':
                    return any(sub(x) for x in arg)
                if key == '$not':
                    return not sub(arg)
                if key == '$eq':
                    return sub(arg[0]) == sub(arg[1])
                if key == '$in':
                    return sub(arg[0]) in sub(arg[1])
                if key in ('$return', '$sequence'):
                    n = 0
                    def respond(*args, **kwargs):
                        nonlocal n
                        old = self.env
                        self.env = dict(old, **{'$args': args, '$kwargs': kwargs})
                        try:
                            if key == '$return':
                                return sub(arg)
                            ensure(n < len(arg), 'fixture sequence exhausted')
                            n += 1
                            return sub(arg[n-1])
                        except Exception as exc:
                            self.failures.append(str(exc))
                            raise FixtureError('invalid fixture response') from exc
                        finally:
                            self.env = old
                    return respond
            return {k: sub(v) for k, v in value.items()}
        if isinstance(value, str) and value.startswith('$'):
            if value == '$exception':
                return type('ExternalFailure', (ExternalError,), {})
            if value == '$logger':
                return types.SimpleNamespace(**{f: ignore for f in
                    'debug info warning warn error exception critical log trace'.split()})
            if value == '$context':
                return PlaceholderContext()
            if value == '$clock':
                return types.SimpleNamespace(sleep=ignore)
            if value in ('$thread', '$identity', '$noop', '$base'):
                return {'$thread': InlineThread, '$identity': identity, '$noop': ignore, '$base': object}[value]
            ensure(value in self.env, 'unavailable fixture input '+value)
            return self.env[value]
        return value

    def load(self, module, filename, names):
        # Keep original function bodies, defaults, control flow and source
        # locations. Suppress package startup, external imports, logging
        # initializers and explicitly listed framework decorators. Record
        # omitted setup for review; never swallow a missing business symbol.
        tree = ast.parse(filename.read_bytes(), filename=str(filename))
        scope = {'__name__': module, '__file__': str(filename), '__package__': module.rpartition('.')[0], **names}
        strip = set(self.config.get('strip', []))
        def keep(stmt):
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                decorators = []
                for deco in stmt.decorator_list:
                    name = ast.unparse(deco.func if isinstance(deco, ast.Call) else deco)
                    if name in strip:
                        self.proof['ignored'].append([module, deco.lineno, 'decorator '+name])
                    else:
                        decorators.append(deco)
                stmt.decorator_list = decorators
                if isinstance(stmt, ast.ClassDef):
                    stmt.body = [s for s in stmt.body if keep(s)] or [ast.copy_location(ast.Pass(), stmt)]
                return True
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                modules = [stmt.module or ''] if isinstance(stmt, ast.ImportFrom) else [n.name for n in stmt.names]
                imported = {n.asname or n.name.partition('.')[0] for n in stmt.names}
                if self.process and (getattr(stmt, 'level', 0) or any(
                        (self.root / m.partition('.')[0]).is_dir() or
                        (self.root / m.partition('.')[0]).with_suffix('.py').is_file() for m in modules)):
                    ensure(imported.isdisjoint(names), 'cannot replace project dependencies')
                    return True
                if not getattr(stmt, 'level', 0) and imported.isdisjoint(names) and all(
                        m.partition('.')[0] in getattr(sys, 'stdlib_module_names', sys.modules) and
                        m.partition('.')[0] not in names for m in modules):
                    return True
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                fields = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                # Never let a dependency binding replace a real definition.
                # A logger factory may require application startup; only a
                # non-returning logger mock may substitute this side effect.
                keys = {n.id for t in fields for n in ast.walk(t)
                        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
                collision = keys.intersection(names)
                if not collision:
                    return True
                field = next(iter(collision))
                ensure(len(keys) == 1 and isinstance(stmt.value, ast.Call) and
                       self.config.get('globals', {}).get(field) == '$logger',
                       'cannot override source assignment '+field)
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                return True
            self.proof['ignored'].append([module, stmt.lineno, type(stmt).__name__])
            return False
        tree.body = [s for s in tree.body if keep(s)]
        exec(compile(tree, str(filename), 'exec', flags=__future__.annotations.compiler_flag,
                     dont_inherit=True), scope)
        return types.SimpleNamespace(**{k:v for k,v in scope.items() if not k.startswith('__')})

    def prepare(self, stubs, process=False):
        self.process = process
        for field, v in self.config.get('globals', {}).items():
            if isinstance(v, dict) and '$source' in v:
                p = self.root.joinpath(*parts(v['$source']))
                file = p / '__init__.py' if p.is_dir() else p.with_suffix('.py')
                ensure(file.is_file() and file.resolve() == file, 'unavailable fixture source')
                obj = self.load(v['$source'], file, vars(self.globals))
                if 'member' in v:
                    obj = pick(obj, parts(v['member']))
            else:
                obj = self.expand(v)
            put(self.globals, field, obj)
        if process and not self.config.get('strip') and not self.config.get('globals'):
            scope = importlib.import_module(self.module)
            ensure(scope.__file__ == str(self.file), 'invalid original fixture module')
        else:
            scope = self.load(self.module, self.file, vars(self.globals))
        entry = parts(self.entry)
        cls = pick(scope, entry[:-1])
        if len(entry) > 1:
            ensure(inspect.isclass(cls), 'expected original class')
            if process and 'init' in self.spec:
                self.obj = cls(*self.expand(self.spec['init'].get('args', [])),
                               **self.expand(self.spec['init'].get('kwargs', {})))
            else:
                self.obj = object.__new__(cls)
            for key, val in self.config.get('instance', {}).items():
                field = parts(key)[0]
                ensure(not callable(getattr(cls, field, None)), 'cannot mock original method '+key)
                ensure(not any(field in c.__dict__ for c in cls.__mro__),
                       'cannot override original class attribute '+key)
                put(self.obj, key, self.expand(val))
        else:
            self.obj = cls
        self.method = entry[-1]
        for k in ('setup', 'teardown'):
            for item in self.config.get(k, []):
                ensure(item['path'] != self.method, 'fixture must not re-invoke entry')
                if 'save' in item:
                    ensure(item['save'] not in ('topo', 'request', 'success', 'result', 'item', 'args', 'kwargs'),
                           'reserved fixture input name')
        for terminal, stub in zip([self.spec, *self.spec.get('extra', [])], stubs):
            path = parts(terminal['path'])
            ensure(path[0] != self.method, 'cannot intercept entry')
            if len(entry) > 1 and terminal.get('scope') != 'global':
                put(self.obj, terminal['path'], stub)
            else:
                ensure(path[0] != entry[0], 'cannot intercept entry owner')
                globals_ = inspect.unwrap(getattr(self.obj, self.method)).__globals__
                install_global(globals_, path, stub)
        self.cleanup_frames = set()
        for name in self.config.get('cleanupFrames', []):
            fn = inspect.unwrap(pick(self.obj, parts(name)))
            code = getattr(fn, '__code__', None)
            ensure(code and code.co_filename == str(self.file), 'invalid cleanup method')
            self.cleanup_frames.add(code)
        if not process and 'init' in self.spec:
            ensure(inspect.isclass(cls), 'constructor requires original class')
            self.obj.__init__(*self.expand(self.spec['init'].get('args', [])),
                              **self.expand(self.spec['init'].get('kwargs', {})))

    def check_wire(self):
        # Fixture cannot initiate actions. Each command comes directly from
        # an original project frame under the currently executing entry.
        frame = sys._getframe(1)
        while frame and frame.f_code.co_filename != str(self.file):
            frame = frame.f_back
        ensure(self.active is not None and frame is not None, 'wire outside original method')
        phase = self.phase
        while frame and frame.f_code is not self.active:
            if frame.f_code in self.cleanup_frames:
                phase = 'cleanup'
            frame = frame.f_back
        ensure(frame is not None, 'wire missing original invocation')
        return phase

    def process_error(self, fields, raw):
        process = self.config.get('process')
        if not process:
            return None
        expected = fields['kwargs'].get(process.get('check'), True)
        if expected is False:
            return None
        if expected is True:
            expected = [0]
        if type(expected) is int:
            expected = [expected]
        if raw['exit_code'] in expected:
            return None
        error = pick(self.globals, parts(process['error']))
        ensure(isinstance(error,type) and issubclass(error, ExternalError), 'use $exception for process.error')
        return error(cmd=fields['args'], exit_code=raw['exit_code'], stdout=raw['stdout'], stderr=raw['stderr'])

    def invoke(self, name, binding):
        try:
            method = pick(self.obj, parts(name))
        except (TypeError, AttributeError, KeyError, IndexError) as err:
            raise FixtureError('invalid source method '+name) from err
        actual = inspect.unwrap(method)
        code = getattr(actual, '__code__', None)
        ensure(code and code.co_filename == str(self.file), 'require original source for '+name)
        args = self.expand(binding.get('args', []))
        kwargs = self.expand(binding.get('kwargs', {}))
        try:
            inspect.signature(method).bind(*args, **kwargs)
        except (ValueError,TypeError) as exc:
            raise FixtureError('invalid source invocation '+name+': '+str(exc)) from exc
        self.counter += 1
        ensure(self.counter <= 256, 'fixture invocation limit')
        self.proof['invocations'].append([self.phase, name, code.co_firstlineno])
        self.active = code
        if name == self.method:
            self.invoked = True
        try:
            return method(*args, **kwargs)
        finally:
            self.active = None

    def additional(self, key):
        self.phase = 'cleanup' if key == 'teardown' else 'worker'
        for spec in self.config.get(key, []):
            items = self.expand(spec['each']) if 'each' in spec else [None]
            ensure(isinstance(items,(tuple,list)) and len(items)<=128, 'expected bounded items')
            for item in items:
                self.env['$item'] = item
                if self.expand(spec.get('when', True)):
                    value = self.invoke(spec['path'], spec)
                    if 'save' in spec:
                        self.env['$'+spec['save']] = value
        self.env.pop('$item', None)

    def run(self):
        self.env['$success'] = False
        self.additional('setup')
        try:
            result = self.invoke(self.method, self.spec.get('invoke', {'args':['$topo','$request']}))
            self.env.update({'$success':True, '$result':result})
        finally:
            if self.invoked:
                self.additional('teardown')
        ensure(not self.failures, str(self.failures))
        return result if isinstance(result, dict) else {'value': result}

    def matches(self, error, name):
        try:
            return isinstance(error, pick(self.globals, parts(name)))
        except (AttributeError, TypeError):
            return False
