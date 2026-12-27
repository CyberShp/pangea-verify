import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,rm} from 'node:fs/promises'
import path from 'node:path'
import {tmpdir} from 'node:os'
import {fileURLToPath} from 'node:url'
import {extract,compareOperation} from '../src/precision.js'
import {compileFlow} from '../src/precision-flow.js'
import {inspectOperation,runOperation} from '../src/precise-runtime.js'
import {captureBinding} from '../src/precision-capture-spec.js'
import {safeObservationWire, renderWire} from '../src/precision-observe.js'

const tool=fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url))
const topo={deployment:'集中式',host:'west'}
const take=async(t,entry,binding,files,replies)=>{
  const root=await mkdtemp(path.join(tmpdir(),'multi-observe-'))
  t.after(()=>rm(root,{recursive:true,force:true}))
  for(const [file,body] of Object.entries(files))await writeFile(path.join(root,file),body)
  const {terminal}=captureBinding(entry,binding,new Set(Object.keys(files)))
  const sample={_binding:binding,topo,id:'read',request:{item:'air2'},replies}
  const validation=await extract([sample],undefined,tool,['--project',root,'--entry',entry,'--boundary',terminal,'--vectors','-'])
  const analysis={entry,boundary:terminal,files:validation.samples[0].files}
  return {sample:validation.samples[0],validation,analysis}
}
function plan(actions,body){
  return compileFlow({actions:actions.map((a,i)=>({max:1,effect:'query',target:'topo.host',
    after:[i?actions[i-1].name:'start'],finish:i===actions.length-1,...a})),
    flow:'def run(topo,request,act):\n    '+body.join('\n    ')},topo.deployment)
}

test('the actual helper and two transport modules preserve aliases, stdin, methods, ordering and trace',async t=>{
  const files={'engine.py':[
    'from exchange import ask as first, Bits',
    'from coordinator import last',
    'def collect(topo,request):',
    '    x = first(topo["host"], ["meter", "read", request["item"]], data="6 8")',
    '    y = Bits.forward(topo["host"], "meter clear", data="")',
    '    z = last(topo["host"])',
    '    return {"answers":[x,y,z]}'
  ].join('\n'),'exchange.py':[
    'def ask(node, tokens, data=None): raise AssertionError()',
    'class Bits:',
    '    @staticmethod',
    '    def forward(node, text, **kw): raise AssertionError()',
  ].join('\n'),'coordinator.py':[
    'from receiver import Reader',
    'def last(node): return Reader(node).send("meter info")',
  ].join('\n'),'receiver.py':[
    'class Reader:',
    '    def __init__(self,node): self.name = node',
    '    def send(self,msg): raise AssertionError()',
  ].join('\n')}
  const binding={module:'exchange',path:'ask',target:['node'],command:['tokens'],stdin:['data'],extra:[
    {module:'exchange',path:'Bits.forward',target:['node'],command:['text'],stdin:['kw','data']},
    {module:'receiver',path:'Reader.send',target:['self','name'],command:['msg']},
  ]}
  const {analysis,validation,sample}=await take(t,'engine.collect',binding,files,['a','b','c'])
  assert.deepEqual(sample.calls.map(x=>x.command),["printf %s '6 8' | meter read air2","printf %s '' | meter clear","meter info"])
  assert.deepEqual(sample.terminals,[0,1,2])
  assert.deepEqual(sample.trace[2],[['coordinator.py',2],['engine.py',6]])
  assert.equal(Object.keys(sample.files).length,4)
  const candidate=plan([
    {name:'first',command:'meter read {request.item}',stdin:'{left} {right}'},
    {name:'middle',command:'meter clear',stdin:''},
    {name:'last',command:'meter info'},
  ],['return {"answers":[act("first",left=6,right=8),act("middle"),act("last")]}'])
  await compareOperation(candidate,analysis,validation,{partial:true})
  const corrupt=structuredClone(candidate)
  delete corrupt.steps[1].stdin
  await assert.rejects(compareOperation(corrupt,analysis,validation,{partial:true}),/target\/command\/order/)
})

test('a terminal cannot silently discard separately supplied standard input',async t=>{
  const files={'probe.py':'def run(topo,request): return {"value": deliver(topo["host"],"gauge",stdin="")}'}
  const spec={adapter:{},target:['args',0],command:['args',1],path:'deliver'}
  await assert.rejects(take(t,'probe.run',spec,files,['ok']),/missing standard input binding/)
  const {sample}=await take(t,'probe.run',{...spec,stdin:['kwargs','stdin']},files,['ok'])
  assert.deepEqual(sample.calls,[{target:'west',command:"printf %s '' | gauge"}])
})

const service=[
  'import os, glob',
  'class Station:',
  '    def read(self,request):',
  '        base=os.path.join("/sys/class/thermal",request["item"])',
  '        tag=self.command("sensor", "tag", request["item"])',
  '        if not os.path.exists(base): return {"found":False}',
  '        with open(base+"/label", encoding="utf8") as f: label=f.read().strip()',
  '        return {"tag":tag,"label":label,"entries":os.listdir(base),',
  '                "source":os.readlink(base+"/source"),"matches":glob.glob(base+"/port*"),',
  '                "order":self.metadata.lookup("sensor order")}',
].join('\n')
const extras=[['os.path.exists','exists','boolean'],['open','read','file'],['os.listdir','list','lines'],
  ['os.readlink','readlink','link'],['glob.glob','glob','lines']].map(([path,observe,reply])=>({
    scope:'global',target:['$topo','host'],command:['args',0],path,observe,reply,
  }))
const fixture={adapter:{},entryModule:'station',invoke:{args:['$request']},path:'command',target:['$topo','host'],
  command:['args'],stdin:['kwargs','payload'],extra:[...extras,
    {path:'metadata.lookup',target:['$topo','host'],command:['args',0]}]}
const replies=['OK','','status\n','a\nz\n','../../zone\n','/sys/class/thermal/air2/port1\n','set']
const base='/sys/class/thermal/{request.item}'
test('real file API calls use an isolated overlay and can be replayed by a separate flow',async t=>{
  const {analysis,validation,sample}=await take(t,'station.Station.read',fixture,{'station.py':service},replies)
  assert.deepEqual(sample.result,{tag:'OK',entries:['a','z'],source:'../../zone',label:'status',
    matches:['/sys/class/thermal/air2/port1'],order:'set'})
  assert.deepEqual(sample.terminals,[0,1,2,3,4,5,6])
  assert.ok(sample.trace.every(rows=>rows[0][0]==='station.py'))
  assert.ok(sample.calls.slice(1,6).every(call=>safeObservationWire(call.command)))
  const candidate=plan([
    {name:'tag',command:'sensor tag {request.item}'},
    {name:'probe',command:base,observe:'exists',raw:true},
    {name:'label',command:base+'/label',observe:'read'},
    {name:'dirs',command:base,observe:'list'},
    {name:'source',command:base+'/source',observe:'readlink'},
    {name:'ports',command:base+'/port*',observe:'glob'},
    {name:'order',command:'sensor order'},
  ],['tag=act("tag")','found=act("probe")["exit_code"]==0','if not found: return {"found":False}',
    'return {"tag":tag,"label":act("label").strip(),"entries":act("dirs").splitlines(),',
    '"source":act("source").strip(),"matches":act("ports").splitlines(),"order":act("order")}'])
  await compareOperation(candidate,analysis,validation,{partial:true})
  const {sample:short}=await take(t,'station.Station.read',fixture,{'station.py':service},['OK',{exit_code:1,stdout:''}])
  assert.deepEqual(short.result,{found:false})
  await assert.rejects(take(t,'station.Station.read',fixture,{'station.py':service},['OK',{exit_code:2,stdout:''}]),
    /ambiguous observation status/)
  await assert.rejects(take(t,'station.Station.read',fixture,{'station.py':service.replace('encoding="utf8"','"w"')},replies),/read-only text/)
})

test('typed observations reject mixed declarations, disallowed roots and malformed paths before transport',async()=>{
  for(const command of ['/etc/profile','/dev/raw1','/sys/class/../hidden','/sys/class/heat/password',
    '/sys/class/heat/rom','/sys/class/heat/resource0','/sys/class/a/b && id','/sys/class/a/$X','/sys/class/a/*']){
    assert.equal(safeObservationWire('cat -- '+command),false,command)
    assert.throws(()=>inspectOperation(plan([{name:'ask',command,observe:'read'}],['return {}'])))
  }
  for(const command of ['cat -- /sys/class/heat/a','ls -1A -- /sys/bus/example','readlink -- /dev/disk/by-id/foo',
    'test -e /dev/mapper/unit','test -L /dev/mapper/unit','readlink -e -- /sys/block/disk1'])
    assert.equal(safeObservationWire(command),true,command)
  assert.equal(safeObservationWire('ls -d1 -- /sys/class/**/foo'),false)
  assert.equal(safeObservationWire('cat -- /sys/class/heat/name\n'),false)
  for(const extra of [{stdin:'a'}, {effect:'task'}, {observe:'unknown'}])
    assert.throws(()=>inspectOperation(plan([{name:'ask',command:base,observe:'read',...extra}],['return {}'])))
  for(const data of ['b;id','a|b',"a'","x\n","$(id)","z".repeat(1025)]){
    assert.throws(()=>renderWire({command:'sensor query',stdin:data},s=>s))
  }
  const q=plan([{name:'ask',command:base,observe:'read'}],['return {"reply":act("ask")}'])
  const seen=[]
  for(const item of ['../disk','group/token','group/name','unsafe name','x;id'])
    await assert.rejects(runOperation(q,{topo,request:{item},transport:{send:async item=>{seen.push(item);return {stdout:'ok'}}}}))
  assert.equal(seen.length,0)
  assert.throws(()=>captureBinding('station.Station.read',{...fixture,extra:[extras[0],extras[0]]}),/duplicate terminal/)
  assert.throws(()=>captureBinding('station.Station.read',{...fixture,stdin:['$topo','rogue']}),/standard input/)
})
