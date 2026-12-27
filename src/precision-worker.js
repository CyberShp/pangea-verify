import { execFile, spawn } from 'node:child_process'
import { performance } from 'node:perf_hooks'
import {accessSync,constants} from 'node:fs'

// The interpreter, bootstrap and execution policy are one versioned contract.
// Never use the workspace, a PATH lookup or an environment override here.
export const PY_ABI = 'darwin-arm64-cpython-3.14.6-isolated/1'
const prefix = '/opt/homebrew/Cellar/python@3.14/3.14.6/Frameworks/Python.framework/Versions/3.14'
const interpreter = prefix + '/Resources/Python.app/Contents/MacOS/Python'
const profile = [
  '(version 1)(deny default)(import "dyld-support.sb")',
  '(allow file-read* file-map-executable file-test-existence',
  '  (subpath (param "LIB")) (subpath "/System/Library") (subpath "/usr/lib"))',
  '(allow process-exec (literal (param "EXE")))(allow sysctl-read)',
].join('\n')
// Exposed as immutable launch arguments so tests can probe the OS policy
// independently of the Python language checks.
export const ISOLATED_PYTHON = Object.freeze([
  '/usr/bin/sandbox-exec','-D','LIB='+prefix,'-D','EXE='+interpreter,'-p',profile,
  interpreter,'-ISB','-X','utf8','-c',
])
export function pythonAvailability() {
  if(process.platform==='darwin'&&process.arch==='arm64') {
    try {
      for(const bin of [ISOLATED_PYTHON[0],interpreter])accessSync(bin,constants.X_OK)
      return {available:true,abi:PY_ABI}
    } catch { /* Never fall back to a Python found on PATH. */ }
  }
  return {available:false,abi:PY_ABI,reason:'本机缺少受支持的隔离环境。此模块需 Apple 芯片的 macOS 和指定的 CPython 3.14.6。仍可阅读指南。'}
}
const env = Object.freeze({LC_ALL:'C', HOME:'/var/empty'})
const maxRSS = 128 * 1024 * 1024
const maxFrame = 256 * 1024
const maxActions = 128
const computeTimeMs = 4000
const driver = String.raw`
import ast, builtins, json, math, resource, sys, types
if sys.version_info[:3] != (3,14,6):
    raise SystemExit(10)
for kind, value in ((resource.RLIMIT_CORE,0), (resource.RLIMIT_FSIZE,0),
                    (resource.RLIMIT_CPU,3), (resource.RLIMIT_NPROC,0),
                    (resource.RLIMIT_NOFILE,32)):
    resource.setrlimit(kind, (value, value))
rss_limit = int(sys.argv[1])
frame_limit = int(sys.argv[2])
action_limit = int(sys.argv[3])

# Allow imports of selected pure operations, never hand over a module's
# globals. This check is additional to OS isolation and host action checks.
exports = {
    'json':'loads dumps JSONDecodeError',
    'math':'*',
    're':'compile search match fullmatch split findall finditer sub subn escape ASCII IGNORECASE MULTILINE DOTALL VERBOSE A I M S X error',
    'decimal':'Decimal InvalidOperation ROUND_HALF_UP ROUND_HALF_EVEN ROUND_DOWN ROUND_UP',
    'fractions':'Fraction',
    'statistics':'mean fmean median mode multimode stdev pstdev variance pvariance quantiles',
    'datetime':'datetime date time timezone timedelta UTC',
    'ipaddress':'ip_address ip_interface ip_network IPv4Address IPv6Address IPv4Network IPv6Network',
    'collections':'Counter defaultdict deque OrderedDict',
    'itertools':'*',
    'functools':'reduce partial cache lru_cache cmp_to_key',
    'struct':'pack unpack pack_into unpack_from calcsize iter_unpack error',
    'base64':'b64encode b64decode urlsafe_b64encode urlsafe_b64decode b32encode b32decode',
    'binascii':'hexlify unhexlify crc32 crc_hqx Error',
    'bisect':'bisect bisect_left bisect_right insort insort_left insort_right',
    'heapq':'heappop heappush heapify nlargest nsmallest merge',
    'copy':'copy deepcopy',
}
loaded = {}
def safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level or name not in exports:
        raise ImportError('Unsupported import: ' + name)
    if name not in loaded:
        module = __import__(name)
        keys = exports[name].split() if exports[name] != '*' else [k for k in dir(module) if not k.startswith('_')]
        loaded[name] = types.SimpleNamespace(**{k:getattr(module,k) for k in keys})
    return loaded[name]

def check_data(obj, depth=0):
    if depth > 32:
        raise SystemExit(21)
    kind = type(obj)
    if kind is dict:
        for key, val in obj.items():
            if type(key) is not str or key in ('__proto__','prototype','constructor'):
                raise SystemExit(22)
            check_data(val, depth+1)
    elif kind is list or kind is tuple:
        for val in obj:
            check_data(val, depth+1)
    elif kind is int:
        if abs(obj) > (1<<53)-1:
            raise SystemExit(23)
    elif kind is float:
        if not math.isfinite(obj) or (obj.is_integer() and abs(obj) > (1<<53)-1):
            raise SystemExit(24)
    elif kind is not str and kind is not bool and obj is not None:
        raise SystemExit(25)

def emit(frame):
    check_data(frame)
    payload = json.dumps(frame, allow_nan=False, separators=(',',':'))
    if len(payload) > frame_limit or resource.getrusage(resource.RUSAGE_SELF).ru_maxrss > rss_limit:
        raise SystemExit(26)
    print(payload, flush=True)

seq = 0
def action(name, /, **kwargs):
    global seq
    seq += 1
    if seq > action_limit:
        raise SystemExit(27)
    emit(['action',seq,name,kwargs])
    reply = json.loads(sys.stdin.buffer.readline())
    if reply[0] != seq or type(reply[1]) not in (str, dict):
        raise SystemExit(28)
    return reply[1]

class RecoveryError(Exception):
    pass

def prepare(source, mode):
    names = """abs all any ascii bin bool bytearray bytes callable chr dict divmod
               enumerate filter float format frozenset hex int isinstance
               issubclass iter len list map max min next oct ord pow range repr
               reversed round set slice sorted str sum tuple zip
               Exception AssertionError RuntimeError ValueError TypeError KeyError ConnectionError
               ArithmeticError LookupError IndexError OverflowError StopIteration
               ZeroDivisionError UnicodeError""".split()
    safe = {key:getattr(builtins,key) for key in names}
    safe['__import__'] = safe_import
    if mode == 'flow':
        safe['RecoveryError'] = RecoveryError
    safe['type'] = lambda value: type(value)
    ctx = {'__builtins__':safe}
    tree = ast.parse(source, filename='<module>')
    # Loading a definition may itself run arbitrary expressions in defaults,
    # decorators or assignment targets. Only literal initialization is allowed.
    def literal(node):
        try:
            ast.literal_eval(node)
        except (ValueError,TypeError):
            raise SyntaxError('Module constants and defaults must be literals') from None
    for stmt in tree.body:
        if isinstance(stmt,(ast.Import,ast.ImportFrom)):
            continue
        if isinstance(stmt,ast.FunctionDef):
            if stmt.decorator_list or stmt.type_params or stmt.name.startswith('__'):
                raise SyntaxError('Require plain functions at module level')
            for val in stmt.args.defaults + stmt.args.kw_defaults:
                if val is not None:
                    literal(val)
            continue
        if isinstance(stmt,(ast.Assign,ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt,ast.Assign) else [stmt.target]
            if not all(isinstance(t,ast.Name) for t in targets) or stmt.value is None:
                raise SyntaxError('Expected a named module constant')
            literal(stmt.value)
            continue
        if not (isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Constant) and isinstance(stmt.value.value,str)):
            raise SyntaxError('Only imports, definitions and constants are allowed at module level')
    for n in ast.walk(tree):
        if isinstance(n,(ast.ClassDef, ast.Global, ast.Nonlocal, ast.AsyncFunctionDef, ast.Yield, ast.YieldFrom)):
            raise SyntaxError('Unsupported construct ' + type(n).__name__)
        if isinstance(n,ast.Attribute) and (n.attr.startswith('_') or n.attr in ('now','today','utcnow')):
            raise SyntaxError('Private attribute or implicit clock')
        if isinstance(n,ast.Name) and (n.id.startswith('__') or n.id in
                ('open','input','eval','exec','compile','globals','locals','getattr','setattr','delattr','vars','print','breakpoint')):
            raise SyntaxError('Unsupported name ' + n.id)
        if isinstance(n,ast.alias) and n.asname and n.asname.startswith('__'):
            raise ImportError('Private import alias')
        if isinstance(n,ast.ImportFrom) and (n.level or n.module not in exports or any(x.name.startswith('_') or x.name == '*' for x in n.names)):
            raise ImportError('Unsupported import from ' + str(n.module))
        if isinstance(n,ast.Import) and any(x.name not in exports for x in n.names):
            raise ImportError('Unsupported import: ' + ','.join(x.name for x in n.names))
    exec(compile(tree,'<module>','exec'),ctx,ctx)
    fn = ctx.get('compute' if mode == 'compute' else 'run')
    if (not isinstance(fn,types.FunctionType) or fn.__code__.co_argcount != (1 if mode == 'compute' else 3)
        or fn.__code__.co_kwonlyargcount != len(fn.__kwdefaults__ or {})):
        raise SyntaxError('Expected compute(inputs) or run(topo, request, act)')
    return fn

job = json.loads(sys.stdin.buffer.readline())
try:
    fn = prepare(job['source'], job['mode'])
except Exception as exc:
    emit(['error','invalid',type(exc).__name__ + ' ' + str(exc)[:240]])
else:
    if job.get('validateOnly'):
        emit(['done',True])
        raise SystemExit(0)
    try:
        result = fn(job['inputs']) if job['mode']=='compute' else fn(job['topo'],job['request'],action)
    except Exception as exc:
        category = 'recovery' if type(exc) is RecoveryError else 'transport' if type(exc) is ConnectionError else 'condition' if type(exc) in (AssertionError,RuntimeError) else (
            'parse' if isinstance(exc,(KeyError,IndexError,ValueError,TypeError,ArithmeticError)) else 'invalid')
        emit(['error',category,type(exc).__name__ + ' ' + str(exc)[:240]])
    else:
        emit(['done',result])
`

function need(ok, detail) {
  if (!ok) throw new Error(detail)
}

export function validateModule(source) {
  need(typeof source==='string' && source.trim() && !source.includes('\0') &&
    Buffer.byteLength(source)<=64*1024 && /^def[ \t]+(?:run|compute)[ \t]*\(/m.test(source),
    'Python 模块缺少入口、包含空字符或超过 64 KiB')
  return true
}

function encode(obj, limit) {
  const line = JSON.stringify(obj, (key, value) => {
    need(!['__proto__','constructor','prototype'].includes(key), '无效的 Python 数据字段')
    if (typeof value==='number') need(Number.isFinite(value) && (!Number.isInteger(value)||Number.isSafeInteger(value)), 'Python 数据含不安全数值')
    return value
  })
  need(Buffer.byteLength(line)<=limit, 'Python 输入过长')
  return line+'\n'
}

// One process per computation or business flow. A worker can have at most
// one admitted host action. Always await that action before returning an
// error to the owner of the recovery stack, even if Python is already dead.
export async function runWorker({source, mode, topo, request, inputs, action, signal, onSpawn, validateOnly=false}) {
  validateModule(source)
  need(process.platform==='darwin' && process.arch==='arm64','当前平台缺少受支持的 Python 隔离环境')
  need(typeof validateOnly==='boolean','无效的 Python 预检选项')
  need(mode==='compute' || (mode==='flow' && (validateOnly || typeof action==='function')), '无效的 Python 模式或缺少动作处理器')
  const input=encode(validateOnly ? {source,mode,validateOnly} : mode==='compute' ? {source,mode,inputs:inputs??null} : {source,mode,topo:topo??{},request:request??{}}, 1024*1024)
  signal?.throwIfAborted()
  const child=spawn(ISOLATED_PYTHON[0],[
    ...ISOLATED_PYTHON.slice(1),driver,String(maxRSS),String(maxFrame),String(maxActions),
  ],{env:{...env},cwd:'/',stdio:['pipe','pipe','pipe']})
  let failure, timeout, monitor, expired=false, awaiting=false
  const fail = err => {
    if (!failure) failure = err
    if (!expired && child.pid) child.kill('SIGKILL')
  }
  const abort=()=>fail(signal.reason)
  const closed=new Promise(resolve=>{
    child.once('error',fail)
    child.once('exit',()=>{ expired=true })
    child.once('close',(code,signal)=>{ expired=true; resolve({code,signal}) })
    child.stdin.on('error',err=>fail(err))
    child.stderr.on('data',()=>fail(new Error('Python 隔离环境或运行环境异常')))
    child.stderr.on('error',fail)
  })
  let remaining=computeTimeMs, started, frames=0, checking=false
  const resume=()=>{
    started=performance.now()
    timeout=setTimeout(()=>fail(new Error('Python 运行超时')), remaining)
  }
  const pause=()=>{
    clearTimeout(timeout)
    remaining-=performance.now()-started
    need(remaining>0,'Python 运行超时')
  }
  // Darwin does not provide a useful hard address-space cap for this
  // interpreter. Enforce an RSS watchdog as well as checking peak RSS
  // before every emitted frame. Keep the CPU cap while waiting for I/O.
  const checkMemory=()=>{
    if(checking || expired || awaiting || !child.pid) return
    checking=true
    execFile('/bin/ps',['-o','rss=','-p',String(child.pid)],{env:{...env},cwd:'/',timeout:1000,maxBuffer:1024},(err,rss)=>{
      checking=false
      if(expired) return
      if(!err && Number(rss)*1024 > maxRSS) fail(new Error('Python 超过内存限制'))
      else if((err || !Number(rss)) && !expired) {
        // ps also reports an empty result during a normal child exit.
        setTimeout(()=>{if(!expired) fail(new Error('Python 内存监视失败'))},100).unref()
      }
    })
  }
  let result
  try {
    signal?.addEventListener('abort',abort,{once:true})
    if(child.pid) onSpawn?.(child.pid)
    resume()
    monitor=setInterval(checkMemory,50)
    child.stdin.write(input)
    let pending=''
    child.stdout.setEncoding('utf8')
    for await (const data of child.stdout) {
      if(failure) throw failure
      pending+=data
      need(!result && Buffer.byteLength(pending)<=maxFrame+1,'Python 输出过长或重复回复')
      if(!pending.includes('\n')) continue
      need(pending.indexOf('\n')===pending.length-1, 'Python 响应帧不完整或批量动作')
      const msg=JSON.parse(pending)
      pending=''
      need(Array.isArray(msg),'Python 响应协议错误')
      if(msg[0]==='action'){
        need(!validateOnly && mode==='flow' && msg.length===4 && msg[1]===++frames && frames<=maxActions &&
          typeof msg[2]==='string' && /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(msg[2]) &&
          msg[3] && typeof msg[3]==='object' && !Array.isArray(msg[3]),'Python 动作请求无效')
        pause()
        awaiting=true
        const reply=await action(msg[2],msg[3])
        awaiting=false
        if(failure) throw failure
        const receipt=reply&&typeof reply==='object'&&!Array.isArray(reply)&&Object.keys(reply).length===3&&
          typeof reply.stdout==='string'&&typeof reply.stderr==='string'&&Number.isInteger(reply.exit_code)&&
          reply.exit_code>=0&&reply.exit_code<=255
        need(!expired && (typeof reply==='string'||receipt),'Python 进程已退出或宿主回显无效')
        resume()
        child.stdin.write(encode([frames,reply],maxFrame))
      } else {
        need((msg.length===2 && msg[0]==='done') || (msg.length===3 && msg[0]==='error' &&
          ['parse','condition','invalid','transport','recovery'].includes(msg[1]) && typeof msg[2]==='string'),'Python 结果格式无效')
        result=msg
        child.stdin.end()
      }
    }
    need(!pending,'Python 回执截断')
  } catch (err) {
    fail(err)
  } finally {
    const {code,signal:exitSignal}=await closed
    clearInterval(monitor)
    clearTimeout(timeout)
    signal?.removeEventListener('abort',abort)
    if(failure) throw failure
    need(code===0 && result, 'Python 隔离进程异常退出 '+String(exitSignal||code))
  }
  if(result[0]==='error') throw Object.assign(new Error('Python '+result[2]),{outcome:result[1]})
  if(validateOnly) need(result[1]===true,'Python 预检未确认')
  return result[1]
}

