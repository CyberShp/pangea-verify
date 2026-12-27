import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { captureBinding, captureEntryFile, validateCapture } from '../src/precision-capture-spec.js'

const capture = fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url))
const runtime = process.env.PANGEA_PYTHON || (process.platform==='win32'?'python':'python3')
const binding = {
  module:'port', path:'Channel.send',
  target:['end','dst-key'], command:{parts:[['op'],['args']]},
  entryModule:'scene.job',
  init:{args:[{$new:'Frame',args:['$topo']}]},
  invoke:{kwargs:{form:{options:'$request'}}},
  reply:['$status',{body:'$bytes'}]
}
const base = {id:'case',topo:{name:'north'},request:{code:'delta'},replies:['37'],_binding:binding}
async function setup(t){
  const dir=await mkdtemp(path.join(tmpdir(),'pv-handoff-'))
  t.after(()=>rm(dir,{recursive:true,force:true}))
  await mkdir(path.join(dir,'scene'))
  await writeFile(path.join(dir,'port.py'), `
class Channel:
    @classmethod
    async def send(cls, end, op, *args):
        raise OSError("no real transport")
def route(peer, wire):
    raise OSError("no real transport")
`)
  await writeFile(path.join(dir,'scene/job.py'), `
from port import Channel, route
class Frame:
    def __init__(self, inventory):
        self.name = inventory.pop("name")
class Assignment:
    def __init__(self, frame):
        self.frame = frame
    async def begin(self, *, form):
        code = form["options"].pop("code")
        rc, message = await Channel.send({"dst-key":self.frame.name}, b"report", "query", code)
        if rc or not message["body"]:
            raise RuntimeError("empty reply")
        return {"total":float(message["body"])}
def old(topo, request):
    return route(topo["name"], "report show " + request["code"])
def direct(host, *, code):
    return route(host, "report query " + code)
def swallow(*, inventory, details):
    try:
        return route(inventory["name"], b"report show")
    except Exception:
        raise RuntimeError("invalid project")
def net(topo, request):
    import socket
    socket.socket()
`)
  return runner(dir,'scene.job.')
}

function runner(dir,prefix=''){
  return function run(entry,samples,boundary='port.Channel.send') {
    return new Promise((resolve,reject)=>{
      const child=execFile(runtime,['-I','-S','-B',capture,'--project',dir,'--entry',prefix+entry,
        '--boundary',boundary,'--vectors','-'],{timeout:15000},(error,out)=>{
          if(error)reject(error)
          else resolve(JSON.parse(out).samples)
        })
      child.stdin.on('error',()=>{})
      child.stdin.end(JSON.stringify(samples))
    })
  }
}

test('class + wrapped context + asynchronous tuple wire retain raw inputs, call order and failure classes',async t=>{
  assert.equal(captureEntryFile('scene.job.Assignment.begin',binding),'scene/job.py')
  validateCapture(binding)
  const run=await setup(t)
  const rows=await run('Assignment.begin',['0.125','','not-a-number'].map((raw,i)=>({...base,id:'probe'+i,replies:[raw]})))
  assert.deepEqual(rows.map(r=>r.outcome),['ok','condition','parse'])
  assert.deepEqual(rows[0].result,{total:0.125})
  for(const row of rows) {
    assert.deepEqual(row.calls,[{target:'north',command:'report query delta'}])
    assert.deepEqual(row.topo,base.topo)
    assert.deepEqual(row.request,base.request)
    assert.deepEqual(Object.keys(row.files).sort(),['port.py','scene/job.py'])
    assert.equal(row.trace[0][0][0],'scene/job.py')
  }
})

test('legacy two-argument transport and keyword entry still support structured replies',async t=>{
  const run=await setup(t)
  assert.equal(captureEntryFile('scene.job.old',{}),'scene/job.py')
  const [_legacy]=await run('old',[{...base,_binding:undefined}],'port.route')
  assert.deepEqual(_legacy.calls,[{target:'north',command:'report show delta'}])
  const spec=validateCapture({module:'port',path:'route',keywords:['inventory','details'],
    target:['peer'],command:['wire'],reply:'mapping'})
  const [row]=await run('swallow',[{...base,_binding:spec}],'port.route')
  assert.deepEqual(row.result,{stdout:'37',stderr:'',exit_code:0})
  const paths=validateCapture({module:'port',path:'route',target:['peer'],command:['wire'],
    invoke:{args:[{$path:['$topo','name']}],kwargs:{code:{$path:['$request','code']}}}})
  const [direct]=await run('direct',[{...base,_binding:paths}],'port.route')
  assert.deepEqual(direct.calls,[{target:'north',command:'report query delta'}])
})

test('bad wire paths and missing inputs never masquerade as project rejections',async t=>{
  const run=await setup(t)
  const spec={module:'port',path:'route',target:['peer'],command:['wire','missing'],keywords:['inventory','details']}
  await assert.rejects(run('swallow',[{...base,_binding:spec,replies:[]}],'port.route'),/invalid wire binding/)
  await assert.rejects(run('swallow',[{...base,_binding:{...spec,command:['wire']},replies:[]}],'port.route'),/missing reply/)
  await assert.rejects(run('net',[{...base,_binding:undefined,replies:[]}],'port.route'),/unexpected external I\/O/)
})

test('capture descriptors deny injected values, synthetic wire fragments, private names and arbitrary code',()=>{
  for(const patch of [
    {command:{parts:[['peer'],'fixed']}},
    {command:{parts:[['peer']],join:'|'}},
    {target:['end','__class__']},
    {reply:{body:'pretend'}},
    {reply:['$status']},
    {invoke:{args:['literal']}},
    {invoke:{args:[{$path:['$request','__globals__']}]}},
    {init:{args:[{$new:'outside.Module'}]}},
    {keywords:['a','b']},{code:'pass'}
  ])assert.throws(()=>validateCapture({...binding,...patch}),/Reference binding/)
  assert.throws(()=>captureEntryFile('outside.job.Assignment.begin',binding),/prefix/)
})

const callback={callback:true,async:true,invoke:{args:['$topo','$wire'],kwargs:{params:'$request'}},
  target:['args',0,'name'],command:['kwargs','cmd'],phase:['kwargs','stage']}
const payload=Buffer.from([0,255,65])

async function packageProject(t){
  const sandbox=await mkdtemp(path.join(tmpdir(),'pv-package-'))
  t.after(()=>rm(sandbox,{recursive:true,force:true}))
  const dir=path.join(sandbox,'project')
  await writeFile(path.join(sandbox,'private.txt'),'outside')
  const resources={
    'camp/__init__.py': 'from .scenes import exported, adapted as start, Task, Context, inspect_value, change\n',
    'camp/port/__init__.py': `
def exchange(node, text, stage="worker"):
    raise OSError("real wire must not run")
`,
    'camp/scenes.py': `
import os
from functools import wraps
from pathlib import Path
from .port import exchange as transmit

def exported(topo, request):
    token = Path("data/buffer.dat").read_bytes()[2:]
    prefix = Path("options.conf").read_text(encoding="utf8")
    return transmit(topo["name"], prefix + token.decode() + request["code"])

def decorate(fn):
    @wraps(fn)
    def caller(inventory, callback, *, params):
        return fn(callback, inventory, params["code"])
    return caller

@decorate
async def adapted(send, host, value):
    try:
        first = await send(host, cmd=value, stage="worker")
    finally:
        last = await send(host, cmd=value, stage="cleanup")
    return [first, last]

class Context:
    def __init__(self, *, io):
        self.io = io

class Task:
    def __init__(self, context):
        self.io = context.io
    def run(self, *, params):
        return self.io.send(self.io.node, params["code"])

class Marked(ValueError):
    pass

def inspect_value(*, fn, request):
    value = fn(request["code"], "lookup")
    if value == "unmarked":
        raise LookupError("unmapped error")
    failure = Marked()
    failure.outcome = value
    raise failure

def change(topo, request):
    try:
        if request["code"] == "truncate":
            os.open("options.conf", os.O_RDWR | os.O_TRUNC)
        elif request["code"] == "external":
            return Path("../private.txt").read_text()
        else:
            os.unlink("options.conf")
    except PermissionError:
        pass
`,
    'options.conf':'原文=',
    'data/buffer.dat':payload,
    'unused.config':'unused'
  }
  for(const [name,contents] of Object.entries(resources)){
    const location=path.join(dir,name)
    await mkdir(path.dirname(location),{recursive:true})
    await writeFile(location,contents)
  }
  const files=new Map(Object.entries(resources).map(([name,v])=>[name,createHash('sha256').update(v).digest('hex')]))
  const invoke=runner(dir)
  return {dir,files,run(entry,binding,samples=[base]){
    const {terminal}=captureBinding(entry,binding,files)
    return invoke(entry,samples.map(s=>({...s,_binding:binding})),terminal)
  }}
}

test('package imports intercept direct aliases before re-export and hash actual project reads',async t=>{
  const {files,run}=await packageProject(t)
  const spec={module:'camp.port',path:'exchange',target:['node'],command:['text'],phase:['stage']}
  assert.deepEqual(captureBinding('camp.exported',spec,files),
    {entryFile:'camp/__init__.py',endpoint:'camp/port/__init__.py',terminal:'camp.port.exchange'})
  const [row]=await run('camp.exported',spec,[{...base,_identity:['camp.scenes.exported','camp.scenes.transmit']}])
  assert.equal(row.aliasVerified,true)
  assert.deepEqual(row.calls,[{target:'north',command:'原文=Adelta'}])
  assert.deepEqual(row.phases,['worker'])
  assert.equal(row.trace[0][0][0],'camp/scenes.py')
  assert.deepEqual(row.files,Object.fromEntries([...files].filter(([k])=>k!=='unused.config')))
})

test('decorated package entry preserves callback arguments, phases and distinct recovery replies',async t=>{
  const {files,run}=await packageProject(t)
  assert.deepEqual(captureBinding('camp.start',callback,files),
    {entryFile:'camp/__init__.py',endpoint:'camp/__init__.py',terminal:'camp.start.callback'})
  const sample={...base,_experiment:true,_identity:['camp.scenes.adapted','camp.scenes.adapted.callback'],
    _recovery:[{target:'north',command:'delta',reply:'restored'}]}
  const [row]=await run('camp.start',callback,[sample])
  assert.equal(row.aliasVerified,true)
  assert.deepEqual(row.phases,['worker','cleanup'])
  assert.deepEqual(row.result,['37','restored'])
  assert.deepEqual(row.replies,row.result)
  assert.deepEqual(row.calls,Array(2).fill({target:'north',command:'delta'}))
  await assert.rejects(run('camp.start',callback,[{...sample,_identity:['camp.start','camp.port.exchange']}]),/disagrees/)
  await assert.rejects(run('camp.start',{...callback,phase:callback.command},[sample]),/invalid wire phase/)
})

test('nested class, attribute context, callback keyword and explicit exception outcomes',async t=>{
  const {run}=await packageProject(t)
  const wire={callback:true,target:['args',0],command:['args',1]}
  const [row]=await run('camp.Task.run',{...wire,entryModule:'camp',
    init:{args:[{$new:'Context',kwargs:{io:{$attrs:{node:{$path:['$topo','name']},send:'$wire'}}}}]},
    invoke:{kwargs:{params:'$request'}}})
  assert.deepEqual(row.calls,[{target:'north',command:'delta'}])
  assert.equal(row.result,'37')
  assert.equal(Object.hasOwn(row,'phases'),false)
  const runValues=(...values)=>run('camp.inspect_value',{...wire,invoke:{kwargs:{fn:'$wire',request:'$request'}}},
    values.map((v,i)=>({...base,id:'value'+i,replies:[v]})))
  const outcomes=['condition','parse','transport','recovery']
  assert.deepEqual((await runValues(...outcomes)).map(r=>r.outcome),outcomes)
  await assert.rejects(runValues('ok'),/unknown reference outcome/)
  await assert.rejects(runValues('unmarked'),/unmapped error/)
})

test('external reads and project writes fail capture even when the source suppresses the I/O exception',async t=>{
  const {dir,run}=await packageProject(t)
  for(const code of ['truncate','remove','external']){
    await assert.rejects(run('camp.change',{module:'camp.port',path:'exchange',target:['node'],command:['text']},
      [{...base,request:{code},replies:[]}]),code==='external'?/read outside reference project/:/unexpected file write/)
    assert.equal(await readFile(path.join(dir,'options.conf'),'utf8'),'原文=')
  }
})

test('Unicode package exports can use the isolated Python standard library',async t=>{
  const {dir,files,run}=await packageProject(t)
  await mkdir(path.join(dir,'样例'))
  const source=`
from fractions import Fraction
def 读取(*, 发送):
    return str(Fraction(发送(主机="local", 命令="read")))
`
  await writeFile(path.join(dir,'样例/__init__.py'),source)
  files.set('样例/__init__.py',createHash('sha256').update(source).digest('hex'))
  const [row]=await run('样例.读取',{callback:true,invoke:{kwargs:{发送:'$wire'}},
    target:['kwargs','主机'],command:['kwargs','命令']})
  assert.deepEqual(row.files,{'样例/__init__.py':files.get('样例/__init__.py')})
  assert.deepEqual(row.calls,[{target:'local',command:'read'}])
  assert.equal(row.result,'37')
})

test('callback descriptions require explicit injection, safe context names and real argument paths',()=>{
  for(const patch of [
    {module:'camp',path:'send'}, {callback:false}, {async:'True'}, {target:['host']},
    {phase:['kwargs','__class__']}, {command:['args','cmd']}, {phase:['kwargs']}, {invoke:{}},
    {invoke:{args:[{$path:['$request','$wire']}]}}, {invoke:{args:[{$attrs:{__class__:'$wire'}}]}},
    {invoke:{args:[{$attrs:{send:'$wire'},extra:'$topo'}]}}
  ])assert.throws(()=>validateCapture({...callback,...patch}),/Reference binding/)
  assert.throws(()=>validateCapture({...binding,invoke:{args:['$wire']}}),/Reference binding/)
})
