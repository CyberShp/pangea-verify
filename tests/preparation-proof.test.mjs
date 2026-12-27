import test from 'node:test'
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {mkdir,mkdtemp,writeFile,rm,realpath} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {dirname,join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {extract,compareOperation} from '../src/precision.js'
import {compileCandidate} from '../src/precision-agent.js'
import {captureBinding,validateCapture} from '../src/precision-capture-spec.js'
import {validateExternal,certifyExternal,counterexamples} from '../src/precision-proof.js'
import {resolveProcessLayout,probeEvidence} from '../src/precision-entry.js'
import {verifyEntryFailures,verifyReturnedEffects} from '../src/precision-evidence.js'

const tool=fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url))
const base={process:true,entryModule:'portal',target:['$topo','host']}
const refusal={stdout:'',stderr:'unavailable',exit_code:18}
const files={
  'portal/__init__.py':`from engine import Cabinet, Label
station = Cabinet()
def configure(region):
    station.enable(region)
`,
  'engine.py':`from library.io import exchange
class Label:
    def __init__(self, text):
        self.text = text.lower()
class Cabinet:
    def enable(self, region):
        self.region = region.upper()
    def borrow(self, label):
        self.label = label
        self.code = exchange(self.region, 'borrow', label.text).strip()
    def read(self, label):
        assert label is self.label
        return {'value': exchange(self.region, 'read', label.text, self.code).strip()}
    def release(self):
        exchange(self.region, 'release', self.label.text, self.code)
    def transact(self, key):
        try:
            return {'value': exchange(self.region, 'put', key).strip()}
        except Exception:
            if exchange(self.region, 'status', key).strip()=='held':
                self.discard(key)
            raise
    def discard(self, key):
        exchange(self.region, 'discard', key)
`,
  'library/__init__.py':'',
  'library/io.py':`import os, subprocess
def exchange(*args):
    env = dict(os.environ, LC_MESSAGES='POSIX', LANG='C')
    return subprocess.check_output(['filestore', *args], env=env, text=True)
`,
  'library/profile.py':`from engine import Cabinet
def create(region):
    station = Cabinet()
    station.enable(region)
    return station
`,
}
const shared={...base,prepare:`api.station.enable(topo['region'])`,invoke:{args:[{$path:['$request','item']}]},
  cleanupFrames:['discard']}
const factory={...base,prepare:`from library.profile import create
client = create(topo['region'])
tag = api.Label(request['item'])`,invoke:{args:[{$prepared:'tag'}]},
  lifecycle:{use:[{method:'read',invoke:{args:[{$prepared:'tag'}]}}],cleanup:[{method:'release',invoke:{}}]}}
const prefix='env LANG=C LC_MESSAGES=POSIX filestore EAST '

async function project(t,entry='portal.station.transact',sources=files){
  const root=await realpath(await mkdtemp(join(tmpdir(),'prepared-')))
  t.after(()=>rm(root,{recursive:true,force:true}))
  const analysis={entry,boundary:'subprocess.Popen',files:{}}
  for(const [name,code] of Object.entries(sources)){
    await mkdir(dirname(join(root,name)),{recursive:true})
    await writeFile(join(root,name),code)
    analysis.files[name]=createHash('sha256').update(code).digest('hex')
  }
  async function capture(vectors){
    for(const sample of vectors)captureBinding(entry,sample._binding,new Set(Object.keys(sources)))
    const ref=await extract(vectors,undefined,tool,['--project',root,'--entry',entry,
      '--boundary',analysis.boundary,'--vectors','-'])
    validateExternal(ref.samples,root)
    return ref
  }
  const run=async (binding,replies,item='NORTH',id='sample')=>(await capture([{id,topo:{host:'local',region:'east',
    deployment:'集中式'},request:{item},replies,_binding:binding}])).samples[0]
  return {capture,analysis,run,root}
}

test('shared native receiver, failure-only probe and cleanup survive independent challenge and replay',async t=>{
  const {capture,analysis,run}=await project(t)
  const ok=await run(shared,['  filed\n'])
  const lost=await run(shared,[refusal,'held',''])
  assert.deepEqual(ok.result,{value:'filed'})
  assert.deepEqual(ok.calls,[{target:'local',command:prefix+'put NORTH'}])
  assert.deepEqual(ok.wire.receiverSource,{kind:'shared',class:'engine.Cabinet',file:'engine.py'})
  assert.equal(ok.wire.setup.calls[0].onReceiver,true)
  assert.equal(ok.wire.stages[0].onReceiver,true)
  assert.deepEqual(ok.wire.events[0].portableArgv,['filestore','EAST','put','NORTH'])
  assert.deepEqual(probeEvidence([ok])[0].process[0].env,{LANG:'C',LC_MESSAGES:'POSIX'})
  assert.equal(lost.outcome,'transport')
  assert.deepEqual(lost.phases,['worker','worker','cleanup'])
  assert.deepEqual(lost.calls.map(c=>c.command),['put NORTH','status NORTH','discard NORTH'].map(s=>prefix+s))
  const reference={samples:[ok,lost]},audit={}
  assert.equal(await certifyExternal({analysis,reference,capture,audit}),4)
  const boundary={...shared,prepare:"user = api.station\nuser.enable(topo['region'])"}
  const trial=await run(boundary,['shelf'],'SOUTH','challenge-0')
  const answer={boundary,sample:{request:trial.request,replies:trial.replies},challenges:[
    {request:{item:'WEST'},replies:[refusal,'vacant'],reason:'unowned on failure'},
  ]}
  const compare=async (_plan,_analysis,ref)=>{
    assert.deepEqual(ref.samples[1].phases,['worker','worker'])
    assert.equal(ref.samples[1].outcome,'transport')
    return [{differences:[]}]
  }
  assert.equal(await counterexamples({answer,capture,analysis,reference,audit,trial,compare}),1)
  const changed={...answer,boundary:{...boundary,prepare:"api.station.enable('unknown')"}}
  await assert.rejects(counterexamples({answer:changed,capture,analysis,reference,audit,trial,compare}),/invocations disagree/)
})

test('factory imports, repeated identity arguments and native cleanup use the same instance',async t=>{
  const {run,capture,analysis}=await project(t,'portal.Cabinet.borrow')
  const sample=await run(factory,['39\n','blue\n',''])
  assert.deepEqual(sample.result,{value:'blue'})
  assert.deepEqual(sample.wire.setup.imports,[{file:'library/profile.py',module:'library.profile'}])
  assert.deepEqual(sample.wire.setup.calls.map(c=>c.name),['create','Label'])
  assert.deepEqual(sample.wire.stages.map(c=>[c.name,c.onReceiver]),[['borrow',true],['read',true],['release',true]])
  assert.deepEqual(sample.calls.map(c=>c.command),['borrow north','read north 39','release north 39'].map(s=>prefix+s))
  assert.deepEqual(sample.phases,['worker','worker','cleanup'])
  assert.equal(await certifyExternal({analysis,reference:{samples:[sample]},capture,audit:{}}),3)
  const failure=await run(factory,['41',refusal,''])
  assert.equal(failure.calls[2].command,prefix+'release north 41')
  assert.equal(failure.outcome,'transport')
  for(const corrupt of [s=>delete s.files['library/profile.py'],s=>s._binding.prepare+='\n',
    s=>s.wire.events[0].env.LANG='en_US',s=>s.wire.events[0].env.PATH='/other',
    s=>s.wire.events[0].env.LC_MESSAGES='C --',s=>s.wire.events[0].env.BASH_ENV='attack',
    s=>s.wire.events[0].envExplicit=false,s=>s.wire.events[1].invocation=null]){
    const forged=structuredClone(sample)
    corrupt(forged)
    assert.throws(()=>validateExternal([forged]),/evidence|environment|invocation/i)
  }
})

test('preparation cannot patch, import foreign modules, launch processes or replace results',async t=>{
  const {run}=await project(t)
  for(const [prepare,reason] of [
    ['import os',/project file/],
    ['api.station.transact = api.configure',/local context variable/],
    ["api.station.enable('east')\napi.station.transact('sneak')",/preparation cannot launch/],
    ["client = api.Cabinet()",/declared entry owner/],
    ['api.station.__class__',/invalid preparation name/],
    ['api.configure(api.station.transact)',/cannot inject a provider/],
    ['fn = lambda: 0',/unsupported preparation syntax/],
  ])await assert.rejects(run({...shared,prepare},['x']),reason)
  const ok=await run({...shared,prepare:"api.configure(topo['region'])\nresult = {'value':'fake'}"},['real'])
  assert.deepEqual(ok.result,{value:'real'})
  assert.throws(()=>validateCapture({...factory,prepare:undefined}),/prepared context name/)
  await assert.rejects(run({...shared,init:{}},['x']),/reconstruct a shared entry/)
  await assert.rejects(run({...shared,prepare:"tag = api.station.enable",invoke:{args:[{$prepared:'tag'}]}},['x']),/cannot be a provider/)
})

test('resolve a cross-directory owner only if the file is both authorized and read',()=>{
  const entry='portal.station.transact'
  const source={prefix:'handlers/',files:new Set(Object.keys(files))}
  const read=new Set(Object.keys(files)),exposed=new Set(['portal/__init__.py'])
  const candidate={entry,boundary:{process:true}}
  resolveProcessLayout(candidate,source,read)
  assert.equal(candidate.boundary.entryModule,undefined)
  resolveProcessLayout(candidate,source,new Set(),exposed)
  assert.equal(candidate.boundary.entryModule,undefined)
  resolveProcessLayout(candidate,source,read,exposed)
  assert.equal(candidate.boundary.entryModule,'portal')
})

test('context cannot hide an unreviewed probe or cleanup after a failed original __enter__',async t=>{
  const {run}=await project(t,'portal.session',{'portal.py':`import subprocess
def io(*words):
    return subprocess.check_output(['catalog',*words], text=True)
class Lease:
    def __init__(self, key):
        self.key = key
    def __enter__(self):
        try:
            io('check-out', self.key)
        except subprocess.CalledProcessError:
            if io('status', self.key)==self.key:
                self.release()
            raise
        return self
    def inspect(self):
        return {'stock':io('inventory', self.key)}
    def release(self):
        io('check-in', self.key)
    def __exit__(self, *exc):
        self.release()
def session(request):
    io('status',request['item'])
    return Lease(request['item'])
`})
  const binding={...base,invoke:{args:['$request']},cleanupFrames:['release'],
    lifecycle:{receiver:'context',use:[{method:'inspect',invoke:{}}]}}
  const ok=await run(binding,['free','','three',''])
  const rows=[verifyReturnedEffects(ok,[{effect:'query'},{effect:'change',undo:{},state:{}},{effect:'query'}])]
  const owned=await run(binding,['free',refusal,'NORTH',''],'NORTH','owned')
  const free=await run(binding,['free',refusal,'other'],'NORTH','foreign')
  assert.deepEqual(owned.phases,['worker','worker','worker','cleanup'])
  assert.deepEqual(free.phases,['worker','worker','worker'])
  assert.equal(owned.outcome,'transport')
  assert.equal(free.outcome,'transport')
  const negative=[owned,free],plan={steps:[{effect:'query',failureOf:'acquire'}]}
  assert.throws(()=>verifyEntryFailures(negative,rows),/unverified failure query/)
  assert.throws(()=>verifyEntryFailures(negative,[],plan),/unproven or mutating prefix/)
  assert.deepEqual(verifyEntryFailures(negative,rows,plan),['owned','foreign'])
  assert.throws(()=>validateCapture({...binding,cleanupFrames:['lease.release']}),/native context/)
  const wrong=structuredClone(owned)
  wrong.wire.events[2].phase=wrong.phases[2]='cleanup'
  assert.throws(()=>validateExternal([wrong]),/unexpected cleanup/)
})

test('a verified portable operation reproduces the original read after the source project is removed',async t=>{
  const {capture,analysis,run,root}=await project(t,'portal.station.lookup',{
    'portal.py':`from common import Desk
station = Desk()
def connect(host):
    station.open(host)
`,
    'common.py':`import os, subprocess
class Desk:
    def open(self, host):
        self.host = host
    def lookup(self, key):
        env = {**os.environ, 'LANG':'C'}
        row = subprocess.check_output(['catalog','lookup',self.host,key], text=True, env=env)
        return {'note': row.strip()}
`,
  })
  const binding={...base,prepare:"api.connect(topo['host'])",invoke:{args:[{$path:['$request','item']}]}}
  const samples=[await run(binding,['  blue\n']),await run(binding,[refusal],'OTHER','refused')]
  const reference={...analysis,samples}
  assert.equal(await certifyExternal({analysis,reference,capture,audit:{}}),2)
  const plan=compileCandidate({
    flow:`def run(topo, request, act):
    return {"note": act("lookup").strip()}
`,
    actions:[{name:'lookup',effect:'query',target:'topo.host',after:['start'],max:1,finish:true,
      argv:['env','LANG=C','catalog','lookup','{topo.host}','{request.item}']}],
  },'集中式')
  assert.doesNotMatch(JSON.stringify(plan),/portal|connect|prepare|common\.py/)
  await rm(root,{recursive:true,force:true})
  const result=await compareOperation(plan,analysis,reference,{partial:true})
  assert.deepEqual(result.map(x=>x.differences),[[],[]])
  const wrong=structuredClone(plan)
  wrong.steps[0].argv[1]='LANG=POSIX'
  wrong.steps[0].command=wrong.steps[0].argv.join(' ')
  await assert.rejects(compareOperation(wrong,analysis,reference,{partial:true}),/target\/command\/order/)
})
