import test from 'node:test'
import {createHash} from 'node:crypto'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,rm,realpath} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {extract,compareOperation} from '../src/precision.js'
import {compileCandidate} from '../src/precision-agent.js'
import {captureBinding,validateCapture} from '../src/precision-capture-spec.js'
import {validateExternal,certifyExternal} from '../src/precision-proof.js'
import {verifyReturnedEffects,verifyEntryFailures} from '../src/precision-evidence.js'

const tool=fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url))
const base={process:true,target:['$topo','host']}
const refusal={stdout:'',stderr:'rejected',exit_code:12}
const guarded={effect:'change',state:{},undo:{}}
const read={effect:'query'}
async function project(t,files){
  const root=await realpath(await mkdtemp(join(tmpdir(),'resource-replay-')))
  t.after(()=>rm(root,{recursive:true,force:true}))
  for(const [name,text] of Object.entries(files))await writeFile(join(root,name),text)
  const capture=(vectors,analysis)=>extract(vectors,undefined,tool,
    ['--project',root,'--entry',analysis.entry,'--boundary',analysis.boundary,'--vectors','-'])
  return async (binding,replies,entry='app.open_item',request={key:'seed'})=>{
    const {terminal}=captureBinding(entry,binding,new Set(Object.keys(files)))
    const analysis={entry,boundary:terminal,files:Object.fromEntries(Object.entries(files).map(([k,v])=>[k,createHash('sha256').update(v).digest('hex')]))}
    const reference=await capture([{id:'run',topo:{host:'leaf',deployment:'集中式'},request,replies,_binding:binding}],analysis)
    validateExternal(reference.samples,root)
    const audit={}
    return {sample:reference.samples[0],audit,again:(plan,extra=[])=>certifyExternal({analysis,reference:{...reference,samples:[...reference.samples,...extra]},
        capture,audit,plan}),
      compare:plan=>compareOperation(plan,analysis,reference,{partial:true})}
  }
}

test('local data objects and nested imports use the original constructors and tracked source bytes',async t=>{
  const run=await project(t,{'options.py':`from dataclasses import dataclass
@dataclass(frozen=True)
class Name:
    value: str
class Settings:
    def __init__(self, *, label):
        self.name = label.value.upper()
`,
    'app.py':`import options, subprocess
from options import Settings
class Reader:
    def __init__(self, config):
        self.config=config
    def read(self, *, query):
        return subprocess.check_output(['render',self.config.name,query.value],text=True)
`})
  const binding={...base,entryModule:'app',init:{args:[{$new:'Settings',kwargs:{
    label:{$new:'options.Name',args:[{$path:['$topo','host']}]}}}]},
    invoke:{kwargs:{query:{$new:'options.Name',kwargs:{value:{$path:['$request','key']}}}}}}
  const {sample,again}=await run(binding,['printed'],'app.Reader.read')
  assert.equal(sample.result,'printed')
  assert.deepEqual(sample.wire.events[0].argv,['render','LEAF','seed'])
  assert.deepEqual(sample.wire.constructors.map(x=>[x.kind,x.class,x.file]),[
    ['argument','options.Name','options.py'],['argument','options.Settings','options.py'],
    ['owner','app.Reader','app.py'],['argument','options.Name','options.py']])
  assert.equal(await again(),1)
})

test('constructor validation rejects foreign lookups, expression values, side effects and excessive nesting',async t=>{
  const run=await project(t,{'app.py':`import pathlib, subprocess
class Fires:
    def __init__(self):
        subprocess.check_call(['hidden'])
def open_item(value):
    return subprocess.check_output(['inspect'],text=True)
`})
  const binding=x=>({...base,invoke:{args:[x]}})
  for(const value of [{$new:'pathlib.Path'},{$new:'unknown.Class'},{$new:'open_item'}])
    await assert.rejects(run(binding(value),['ok']),/project|constructor/)
  await assert.rejects(run(binding({$new:'Fires'}),['','ok']),/nested constructor attempted/)
  for(const value of [{$new:'__import__'},{$new:'Fires()',args:[]},{$new:'Fires',eval:'x'},
    Array.from({length:17},()=>({$new:'Fires'})),{$new:'Fires',args:[[[[[[[[[['x']]]]]]]]]]}])
    assert.throws(()=>validateCapture(binding(value)),/constructor|deep|fields/)
})

const returned={...base,invoke:{args:[{$path:['$request','key']}]},lifecycle:{receiver:'result',
  use:[{method:'inspect'},{method:'inspect'}],cleanup:[{method:'close'}]}}
test('manual release uses the returned instance once, including on failed use, and distinguishes repeated methods',async t=>{
  const run=await project(t,{'app.py':`from subprocess import check_call,check_output
class Bundle:
    def __init__(self,name):
        self.name=name
        self.counter=0
    def inspect(self):
        self.counter+=1
        return check_output(['read',self.name,str(self.counter)],text=True)
    def close(self):
        check_call(['close',self.name])
def open_item(name):
    check_call(['open',name])
    return Bundle(name)
`})
  const {sample,again}=await run(returned,['','prior','second',''])
  assert.equal(sample.result,'second')
  assert.deepEqual(sample.wire.events.map(e=>e.invocationIndex),[0,1,2,3])
  assert.deepEqual(sample.calls.map(c=>c.command),['open seed','read seed 1','read seed 2','close seed'])
  verifyReturnedEffects(sample,[guarded,read,read])
  assert.throws(()=>verifyReturnedEffects(sample,[guarded,guarded,read]),/read-only/)
  assert.throws(()=>verifyReturnedEffects(sample,[read,read,read]),/exactly one/)
  await assert.rejects(again(),/guarded flow/)
  const broken=structuredClone(sample)
  broken.wire.events[2].invocationIndex=1
  assert.throws(()=>validateExternal([broken]),/incomplete native/)
  const denied=await run(returned,[refusal])
  assert.equal(denied.sample.outcome,'transport')
  assert.deepEqual(denied.sample.phases,['worker'])
  const interrupted=await run(returned,['',refusal,''])
  assert.equal(interrupted.sample.outcome,'transport')
  assert.deepEqual(interrupted.sample.calls.map(c=>c.command),['open seed','read seed 1','close seed'])
  const failed=await run(returned,['',refusal,refusal])
  assert.equal(failed.sample.outcome,'recovery')
})

const native={...base,invoke:{args:['$request']},lifecycle:{receiver:'context',use:[{method:'measure'}]}}
const context=`import subprocess
class Handle:
    def __init__(self,request):
        self.request=request
    def measure(self):
        return subprocess.check_output(['measure',self.request['key']],text=True)
class Scope:
    def __init__(self,request):
        self.request=request
    def __enter__(self):
        if self.request.get('entry_fails'):
            raise RuntimeError('failed entry')
        if not self.request.get('early'):
            subprocess.check_call(['attach',self.request['key']])
        return Handle(self.request)
    def __exit__(self,typ,value,tb):
        if typ is not None:
            assert typ is subprocess.CalledProcessError and value.returncode==12 and tb
        if self.request.get('extra'):
            subprocess.check_call(['second'])
        subprocess.check_call(['detach',self.request['key']])
        return self.request.get('suppress',False)
def open_item(request):
    if request.get('early'):
        subprocess.check_call(['attach',request['key']])
    return Scope(request)
`
test('context enter can return a different object and exit receives the actual exception and traceback',async t=>{
  const run=await project(t,{'app.py':context})
  for(const early of [false,true]){
    const request={key:'q',early}
    const {sample}=await run(native,['','8',''],'app.open_item',request)
    assert.equal(sample.result,'8')
    assert.equal(sample.wire.receiver,'context')
    assert.equal(sample.wire.exitException,null)
    assert.deepEqual(sample.phases,['worker','worker','cleanup'])
    assert.deepEqual(sample.wire.events.map(e=>e.invocationIndex),[early?0:1,2,3])
    assert.deepEqual(sample.wire.stages.map(s=>s.name),['open_item','__enter__','measure','__exit__'])
    verifyReturnedEffects(sample,[guarded,read])
    const rejected=await run(native,['',refusal,''],'app.open_item',request)
    assert.equal(rejected.sample.wire.exitException,'CalledProcessError')
    assert.equal(rejected.sample.outcome,'transport')
    assert.deepEqual(rejected.sample.calls.map(c=>c.command),['attach q','measure q','detach q'])
    const cleanup=await run(native,['','7',refusal],'app.open_item',request)
    assert.equal(cleanup.sample.outcome,'recovery')
  }
  const before=await run(native,[refusal])
  assert.equal(before.sample.outcome,'transport')
  assert.deepEqual(before.sample.phases,['worker'])
})

test('no alternate cleanup, exception suppression, extra exit action or failed enter after acquisition',async t=>{
  const run=await project(t,{'app.py':context})
  const capture=(flags,replies)=>run(native,replies,'app.open_item',{key:'trial',...flags})
  await assert.rejects(capture({suppress:true},['',refusal,'']),/suppression/)
  await assert.rejects(capture({extra:true},['','1','','']),/exactly one external cleanup/)
  await assert.rejects(capture({early:true,entry_fails:true},['']),/unpaired acquisition/)
  for(const patch of [{receiver:'context',cleanup:[]},{receiver:'result',cleanup:[]},
    {receiver:'fallback'},{use:[{method:'__exit__'}]}])
    assert.throws(()=>validateCapture({...native,lifecycle:{...native.lifecycle,...patch}}),/Reference binding/)
})

test('native context executes a guarded flow and independent process certification against the same recovery',async t=>{
  const run=await project(t,{'app.py':`import subprocess
class Session:
    def __init__(self,key):
        self.key=key
    def __enter__(self):
        subprocess.check_call(['tablet','borrow',self.key])
        return self
    def measure(self):
        return {'note':subprocess.check_output(['tablet','note',self.key],text=True)}
    def __exit__(self,typ,value,tb):
        subprocess.check_call(['tablet','return',self.key])
def open_item(request):
    key=request['key']
    if subprocess.check_output(['tablet','state',key],text=True)!='free':
        raise RuntimeError('already held')
    return Session(key)
`})
  const plan=compileCandidate({
    flow:`def run(topo,request,act):
    if act("state")!="free":
        raise RuntimeError("already held")
    act("borrow")
    return {"note":act("note")}
`,
    actions:[
      {name:'state',command:'tablet state {request.key}',target:'topo.host',effect:'query',after:['start'],max:1},
      {name:'borrow',command:'tablet borrow {request.key}',target:'topo.host',effect:'change',after:['state'],max:1,
        baseline:'state',claim:{absentText:['free']},state:{after:'held'},undo:'tablet return {request.key}'},
      {name:'note',command:'tablet note {request.key}',target:'topo.host',effect:'query',after:['borrow'],max:1,finish:true},
    ]},'集中式')
  const result=await run(native,['free','','ink',''])
  assert.deepEqual((await result.compare(plan))[0].differences,[])
  const interrupted=await run(native,['free',refusal])
  assert.equal(interrupted.sample.outcome,'transport')
  assert.deepEqual(interrupted.sample.phases,['worker','worker'])
  await assert.rejects(interrupted.again(plan),/unproven or mutating prefix/)
  assert.equal(await result.again(plan,[interrupted.sample]),6)
  const rows=structuredClone(result.audit.external.lifecycleEffects)
  assert.deepEqual(rows[0].effects,['query','change','query'])
  rows[0].effects[0]='change'
  assert.throws(()=>verifyEntryFailures([interrupted.sample],rows),/mutating prefix/)
  const moved=structuredClone(interrupted.sample)
  moved.wire.events[0].sites[0][1]+=1
  assert.throws(()=>verifyEntryFailures([moved],result.audit.external.lifecycleEffects),/unproven/)
  assert.deepEqual(result.audit.external.composition,{acquire:'app.open_item',receiver:'context',use:['measure'],cleanup:['__exit__']})
  const rejected=await run(native,['held'])
  assert.equal(rejected.sample.outcome,'condition')
  assert.deepEqual((await rejected.compare(plan))[0].differences,[])
})
