import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { setTimeout as sleep } from 'node:timers/promises'
import { existsSync } from 'node:fs'
import { PY_ABI, runWorker, validateModule, ISOLATED_PYTHON } from '../src/precision-worker.js'

const local = process.platform==='darwin' && process.arch==='arm64' &&
  existsSync(ISOLATED_PYTHON[0]) && existsSync(ISOLATED_PYTHON.at(-5))
const run = local ? test : test.skip
const compute = (source, inputs, options) => runWorker({mode:'compute',source,inputs,...options})
const flow = (source, action, options) => runWorker({mode:'flow',source,action,...options})
const unusable = err => !['condition','parse'].includes(err.outcome)
const simple = 'def compute(inputs): return inputs'

test('unsupported runtimes do not fall back to the shell or user Python', async ()=>{
  assert.match(PY_ABI,/isolated/)
  for(const src of [null,'',simple+'\x00',simple+' '.repeat(65536),'print("ok")'])
    assert.throws(()=>validateModule(src))
  if(!local) await assert.rejects(compute(simple,42), unusable)
})

run('the actual OS policy denies user files, writes, new processes and sockets even outside the AST guard', ()=>{
  // Execute a separate probe using the exact same pinned binary and policy.
  const probe=String.raw`
import os, socket, sys
def blocked(fn):
    try: fn()
    except PermissionError: return True
    return False
def fork():
    pid = os.fork()
    if not pid: os._exit(0)
    os.waitpid(pid,0)
print([blocked(f) for f in [
    lambda:open(sys.argv[1],'r'),
    lambda:open('/dev/null','w'),
    lambda:socket.socket().bind(('127.0.0.1',0)),
    fork,
]])
`
  const output=execFileSync(ISOLATED_PYTHON[0],[...ISOLATED_PYTHON.slice(1),probe,import.meta.filename],
    {encoding:'utf8',cwd:'/',env:{},timeout:3000})
  assert.equal(output.trim(),'[True, True, True, True]')
})

run('compute accepts structured JSON and approved library functions, not shell access',async()=>{
  const v=await compute(String.raw`
import json, re
from decimal import Decimal
from statistics import mean
def extract(row):
    return Decimal(re.search(r'v=([-\d.]+)',row).group(1))
def compute(inputs):
    values = [extract(r) for r in json.loads(inputs["rows"])]
    return {"value":float(mean(values)), "marker":inputs["marker"]}
`, {rows:'["v=0.25","v=-0.50"]',marker:'原始输入'})
  assert.deepEqual(v,{value:-0.125,marker:'原始输入'})
  assert.equal(await compute("def compute(inputs): return None",{}),null)
  for(const source of [
    'import os\ndef compute(inputs): return 1',
    'def compute(inputs): return open(inputs)',
    'def compute(inputs): return inputs.__class__',
    'def compute(inputs): return float("nan")',
    'def compute(inputs): return 2**64',
    'def run(topo, request, act): return 1',
    'def compute(n): return "A"*300000',
  ]) await assert.rejects(compute(source,1),unusable)
})

run('flow dispatches serially and parses only actual action responses',async()=>{
  const calls=[]
  const result = await flow(String.raw`
import json
def run(topo, request, act):
    out = []
    for n in topo["items"]:
        raw = act('inspect', node=n, scale=request['scale'])
        out.append(json.loads(raw)['value'])
    return {'values':out}
`, async(name,args)=>{
    calls.push([name,args])
    return JSON.stringify({value:args.scale*args.node})
  },{topo:{items:[2,4]},request:{scale:3}})
  assert.deepEqual(calls,[['inspect',{node:2,scale:3}],['inspect',{node:4,scale:3}]])
  assert.deepEqual(result,{values:[6,12]})
  await assert.rejects(flow('def run(t,r,act): return act("invalid name")',()=>assert.fail()),/动作请求/)
})

run('distinguishes parser errors, business refusals and host faults',async()=>{
  await assert.rejects(compute('def compute(i): return i["missing"]',{}),e=>e.outcome==='parse')
  await assert.rejects(compute('def compute(i): raise RuntimeError("mismatch")',{}),e=>e.outcome==='condition')
  const refused=new Error('host denied this write')
  let calls=0
  await assert.rejects(flow(String.raw`
def run(t,r,act):
    try:
        act('mutate')
    except Exception:
        return act('inspect')
`,async()=>{calls++; throw refused}), e=>e===refused)
  assert.equal(calls,1)
})

run('a killed worker must not release the host until its in-flight action settles',async()=>{
  let pid, finished=false
  await assert.rejects(flow('def run(t,r,act): return act("change")',async()=>{
    process.kill(pid,'SIGKILL')
    await sleep(60)
    finished=true
    return 'changed'
  },{onSpawn:p=>{pid=p}}),unusable)
  assert.equal(finished,true)
  assert.throws(()=>process.kill(pid,0),{code:'ESRCH'})
})

run('abort, runaway CPU and excessive resident memory are infrastructure errors',{timeout:12000},async()=>{
  const ctrl=new AbortController()
  const runaway='def compute(inputs):\n    while True: pass'
  setTimeout(()=>ctrl.abort(),100)
  await assert.rejects(compute(runaway,null,{signal:ctrl.signal}),e=>e.name==='AbortError')
  await assert.rejects(compute('def compute(i):\n    v = b"x" * (145 * 1024 * 1024)\n    return len(v)',{}),unusable)
  await assert.rejects(compute(runaway,null),unusable)
})

run('preflight uses the real sandbox without invoking the entry point or exposing actions',async()=>{
  const prepare=(mode,source)=>runWorker({mode,source,validateOnly:true})
  assert.equal(await prepare('flow','def run(t,r,act): return act("change")'),true)
  assert.equal(await prepare('compute',String.raw`
import json
STEPS = [1,2,3]
def helper(v, scale=2):
    return v*scale
def compute(data):
    raise RuntimeError("must never run")
`),true)
  for(const source of [
    'def compute(a,b): return 0',
    'def compute(a, *, b): return 0',
    'def compute(a): return (',
    'def run(t,r,act): return 0',
    'import socket\ndef compute(a): return 0',
    'def prepare(): return 1\nVALUE=prepare()\ndef compute(a): return VALUE',
    'def prepare(): return 1\ndef compute(a=prepare()): return a',
    'def wrapper(f): return f\n@wrapper\ndef compute(a): return a',
    'import math\nmath.pi=1\ndef compute(a): return math.pi',
    'exec("pass")\ndef compute(a): return a',
    'def compute(a): return eval(a)',
  ]) await assert.rejects(prepare('compute',source),e=>e.outcome==='invalid')
})

