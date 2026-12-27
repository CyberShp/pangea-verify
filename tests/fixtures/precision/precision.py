"""Read-only partial evaluator for a restricted Python automation dialect.

All unknowns fail closed. No import of, eval of, or execution of project code.
Only the selected deployment is specialized. Resource values stay symbolic.
"""
import ast
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path


class Gap(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Gap(reason)


def checked_file(root, path):
    p = path.resolve(strict=True)
    require(p.is_relative_to(root) and p == path.absolute() and p.is_file(), "文件越界或经过链接")
    require(p.stat().st_size <= 1024 * 1024, "源文件过大")
    return p


@dataclass
class Expr:
    data: list


@dataclass
class Symbol:
    module: str
    name: str


@dataclass
class Instance:
    cls: Symbol
    fields: dict


def encode(value):
    if isinstance(value, Expr):
        return value.data
    if isinstance(value, dict):
        return {key: encode(child) for key, child in value.items()}
    require(type(value) in (str, int, bool), "该值不能成为操作输入或输出")
    return value


class Slice:
    def __init__(self, root, deployment, boundary):
        self.root, self.deployment, self.boundary = root, deployment, boundary
        self.modules, self.globals, self.files = {}, {}, {}
        self.flow, self.locations, self.stack, self.calls = [], [], [], []
        self.cleanups = None
        self.budget = 12000

    def module(self, name):
        if name in self.modules:
            return self.modules[name]
        require(re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", name), "无效模块名")
        require(len(self.modules) < 128, "引用模块过多")
        p = checked_file(self.root, self.root.joinpath(*name.split(".")).with_suffix(".py"))
        raw = p.read_bytes()
        self.files[str(p.relative_to(self.root).as_posix())] = hashlib.sha256(raw).hexdigest()
        nodes = ast.parse(raw, filename=p.name).body
        table = self.modules[name] = {}
        for n in nodes:
            if isinstance(n, ast.ImportFrom) and n.level == 0:
                for alias in n.names:
                    require(alias.name != "*", "不能静态确定星号导入")
                    key = alias.asname or alias.name
                    require(key not in table, "导入名称冲突")
                    table[key] = Symbol(n.module, alias.name)
                continue
            if isinstance(n, ast.Import):
                for a in n.names:
                    require("." not in a.name or a.asname, "多级模块请使用别名")
                    key = a.asname or a.name
                    require(key not in table, "导入名称冲突")
                    table[key] = Symbol(a.name, "")
                continue
            if isinstance(n, (ast.FunctionDef, ast.ClassDef)):
                key = n.name
            elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                key = n.targets[0].id
                n = n.value
            elif isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant):
                continue
            else:
                raise Gap(f"{name}:{n.lineno} 模块初始化不在静态支持范围")
            require(key not in table, f"{name} 重复定义 {key}")
            table[key] = n
        return table

    def resolve(self, module, key):
        item = self.module(module).get(key)
        require(item is not None, f"{module} 无法定位 {key}")
        if isinstance(item, Symbol):
            if not item.name or item.module == "json":
                return item
            if item.module+"."+item.name == self.boundary or (not self.boundary and item.name in ("ssh_exec", "exec_command", "send_command")):
                return item
            return self.resolve(item.module, item.name)
        if isinstance(item, (ast.FunctionDef, ast.ClassDef)):
            return Symbol(module, key)
        cache = (module, key)
        if cache not in self.globals:
            self.globals[cache] = self.expr(module, {}, item)
        return self.globals[cache]

    def emit(self, item, n):
        require(self.cleanups is None, "清理阶段只支持可提前确定的命令")
        idx = len(self.flow)
        require(idx < 180, "操作过长，请缩小入口")
        self.flow.append(item)
        self.locations.append({"step": idx, "line": n.lineno, "calls": self.stack.copy()})
        return Expr(["ref", idx])

    def call(self, fn, args, n):
        require(isinstance(fn, Symbol), "无法定位动态调用")
        full = fn.module + "." + fn.name
        if not self.boundary and fn.name in ("ssh_exec", "exec_command", "send_command"):
            self.boundary = full
        if full == self.boundary:
            require(len(args) == 2, "发送边界需要目标与命令两个参数")
            item = {"op": "send", "target": encode(args[0]), "builder": encode(args[1])}
            if self.cleanups is not None:
                self.cleanups.append(item)
                return None
            return self.emit(item, n)
        if full == "json.loads" and len(args) == 1:
            return Expr(["json", encode(args[0])])
        require(len(self.stack) < 40 and full not in self.stack, "递归或调用层级过深")
        table = self.module(fn.module)
        if "." in fn.name:
            owner, method = fn.name.split(".")
            cls = table[owner]
            methods = [v for v in cls.body if isinstance(v, ast.FunctionDef) and v.name == method]
            require(len(methods) == 1, "无法定位类方法 " + full)
            node = methods[0]
        else:
            node = table.get(fn.name)
        if isinstance(node, ast.ClassDef):
            require(not node.bases and not node.decorator_list and not node.keywords and
                    all(isinstance(v, ast.FunctionDef) for v in node.body), "暂不支持此类继承或初始化")
            obj = Instance(fn, {})
            if any(v.name == "__init__" for v in node.body):
                self.call(Symbol(fn.module, fn.name + ".__init__"), [obj, *args], n)
            else:
                require(not args, "构造参数不匹配")
            return obj
        require(isinstance(node, ast.FunctionDef) and not node.decorator_list, "无法静态绑定 " + full)
        spec = node.args
        require(not (spec.kwarg or spec.vararg or spec.kwonlyargs or spec.posonlyargs or spec.defaults)
                and len(spec.args) == len(args), "参数无法对齐 " + full)
        self.stack.append(full)
        self.calls.append(full)
        env = dict(zip([a.arg for a in spec.args], args))
        try:
            return self.block(fn.module, env, node.body)
        finally:
            self.stack.pop()

    def expr(self, m, env, n):
        self.budget -= 1
        require(self.budget > 0, "超出学习步数上限")
        ev = lambda x: self.expr(m, env, x)
        if isinstance(n, ast.Constant) and type(n.value) in (str, int, bool):
            return n.value
        if isinstance(n, ast.Name):
            return env[n.id] if n.id in env else self.resolve(m, n.id)
        if isinstance(n, ast.Dict):
            result = {}
            for key, val in zip(n.keys, n.values):
                k = ev(key)
                require(isinstance(k, str) and k not in result, "字典键不明确")
                result[k] = ev(val)
            return result
        if isinstance(n, ast.Attribute):
            obj = ev(n.value)
            if isinstance(obj, Symbol) and not obj.name:
                return Symbol(obj.module, n.attr)
            require(isinstance(obj, Instance), "未知对象属性 " + n.attr)
            return obj.fields[n.attr]
        if isinstance(n, ast.Subscript):
            obj, key = ev(n.value), ev(n.slice)
            require(type(key) in (str, int), "动态键无法绑定")
            if isinstance(obj, dict):
                return obj[key]
            require(isinstance(obj, Expr), "下标对象不明确")
            if obj.data == ["topo"] and key == "deployment":
                return self.deployment
            if obj.data[0] in ("topo", "request"):
                return Expr([*obj.data, key])
            return Expr(["get", encode(obj), key])
        if isinstance(n, ast.JoinedStr):
            parts = []
            for v in n.values:
                if isinstance(v, ast.FormattedValue):
                    require(not v.format_spec and v.conversion == -1, "不支持格式化修饰符")
                    parts.append(encode(ev(v.value)))
                else:
                    parts.append(encode(ev(v)))
            return Expr(["format", *parts])
        if isinstance(n, ast.BinOp) and type(n.op) in (ast.Add, ast.Mult):
            return Expr(["add" if isinstance(n.op, ast.Add) else "mul", encode(ev(n.left)), encode(ev(n.right))])
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            op = {ast.Eq: "eq", ast.NotEq: "ne", ast.Gt: "gt", ast.GtE: "ge", ast.Lt: "lt", ast.LtE: "le"}.get(type(n.ops[0]))
            require(op, "不支持的比较条件")
            a, b = ev(n.left), ev(n.comparators[0])
            if type(a) is str and type(b) is str and op in ("eq", "ne"):
                return (a == b) == (op == "eq")
            return Expr([op, encode(a), encode(b)])
        if isinstance(n, ast.Call) and not n.keywords:
            if isinstance(n.func, ast.Name) and n.func.id in ("int", "str") and len(n.args) == 1:
                require(n.func.id not in env and n.func.id not in self.module(m), "内建函数被覆盖")
                return Expr([n.func.id, encode(ev(n.args[0]))])
            if isinstance(n.func, ast.Attribute):
                obj, attr = ev(n.func.value), n.func.attr
                args = [ev(x) for x in n.args]
                if isinstance(obj, Instance):
                    return self.call(Symbol(obj.cls.module, obj.cls.name + "." + attr), [obj, *args], n)
                if isinstance(obj, Symbol) and not obj.name:
                    return self.call(Symbol(obj.module, attr), args, n)
                if attr in ("split", "strip", "lower", "upper") and len(args) == int(attr == "split"):
                    return Expr([attr, encode(obj), *map(encode, args)])
                raise Gap("未识别的方法 " + attr)
            return self.call(ev(n.func), [ev(a) for a in n.args], n)
        raise Gap("表达式暂不支持 " + type(n).__name__)

    def block(self, m, env, body):
        ev = lambda x: self.expr(m, env, x)
        for i, n in enumerate(body):
            try:
                if isinstance(n, ast.Assign) and len(n.targets) == 1:
                    target = n.targets[0]
                    value = ev(n.value)
                    if isinstance(target, ast.Name):
                        if isinstance(value, Expr) and value.data[0] not in ("ref", "topo", "request", "format") and self.cleanups is None:
                            value = self.emit({"op": "parse", "parser": encode(value)}, n)
                        env[target.id] = value
                    elif isinstance(target, ast.Attribute) and isinstance((obj := ev(target.value)), Instance):
                        obj.fields[target.attr] = value
                    elif isinstance(target, ast.Subscript) and isinstance((obj := ev(target.value)), dict):
                        key = ev(target.slice)
                        require(isinstance(key, str), "无法绑定写入键")
                        obj[key] = value
                    else:
                        raise Gap("无法追踪写入")
                elif isinstance(n, ast.Expr):
                    ev(n.value)
                elif isinstance(n, ast.Return):
                    require(self.cleanups is None or len(self.stack) > self.cleanup_depth, "清理中不能返回")
                    return ev(n.value) if n.value else None
                elif isinstance(n, ast.Assert):
                    self.emit({"op": "check", "test": encode(ev(n.test))}, n)
                elif isinstance(n, ast.If):
                    condition = ev(n.test)
                    if isinstance(condition, bool):
                        return self.block(m, env, (n.body if condition else n.orelse) + body[i+1:])
                    require(len(n.body) == 1 and isinstance(n.body[0], ast.Raise) and not n.orelse,
                            "运行时分支未解析，不能只保留成功路径")
                    self.emit({"op": "check", "test": ["not", encode(condition)]}, n)
                elif isinstance(n, ast.Try):
                    require(n.finalbody and not n.handlers and not n.orelse and i == len(body)-1 and
                            not any(x["op"] == "arm" for x in self.flow), "需要单一末尾 try/finally")
                    cleanup = []
                    self.emit({"op": "arm", "cleanup": cleanup}, n)
                    result = self.block(m, env, n.body)
                    self.cleanups = cleanup
                    self.cleanup_depth = len(self.stack)
                    self.block(m, env, n.finalbody)
                    self.cleanups = None
                    require(cleanup, "没有找到清理动作")
                    return result
                else:
                    raise Gap("语句暂不支持 " + type(n).__name__)
            except (KeyError, Gap, TypeError) as ex:
                raise Gap(f"{m}:{n.lineno} {ex}") from ex

    def compile(self, entry):
        mod, name = entry.rsplit(".", 1)
        out = self.call(Symbol(mod, name), [Expr(["topo"]), Expr(["request"])], None)
        require(isinstance(out, dict) and out, "入口必须返回有字段的结果")
        return {"format": "pangea.precise/1", "deployment": self.deployment, "steps": self.flow, "outputs": encode(out)}


def main():
    args = json.load(sys.stdin)
    root = Path(args["project"]).resolve(strict=True)
    scope = root / args["scripts"]
    require(scope.resolve(strict=True) == scope and scope.is_dir() and scope.is_relative_to(root), "脚本目录超出工程或经过链接")
    require(args["deployment"] in ("集中式", "分布式"), "Topo 需标明 deployment")
    tool = Slice(root, args["deployment"], args["boundary"])
    candidates = []
    for i, f in enumerate(scope.rglob("*.py")):
        require(i < 800, "脚本范围过大，请缩小范围")
        f = checked_file(root, f)
        mod = ".".join(f.relative_to(root).with_suffix("").parts)
        for n in ast.parse(f.read_bytes(), filename=f.name).body:
            if isinstance(n, ast.FunctionDef) and (n.name.startswith("test_") or mod+"."+n.name == args.get("entry")):
                candidates.append(mod+"."+n.name)
    entry = args.get("entry") or (candidates[0] if len(candidates) == 1 else "")
    require(entry in candidates, "请指定唯一用例入口，可选 " + "、".join(candidates[:20]))
    plan = tool.compile(entry)
    print(json.dumps({"plan": plan, "analysis": {"entry": entry, "boundary": tool.boundary,
                      "files": tool.files, "calls": list(dict.fromkeys(tool.calls)), "locations": tool.locations}},
                     ensure_ascii=True, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(str(error)[:1200], file=sys.stderr)
        sys.exit(1)
