import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,realpath,rm,mkdir} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {learnPrecision} from '../src/precision.js'

async function learn(t,peer,{swap=false,init='site',author='scenes.view.fetch'}={}){
  const project=await realpath(await mkdtemp(path.join(tmpdir(),'entry-proof-')))
  t.after(()=>rm(project,{recursive:true,force:true}))
  const src={
    'scenes/view.py':`from api import read
def fetch(item):
    return read(item)
def divergent(item):
    value=read(item)
    return {"value": "wrong"} if item == 'second' else value
def reject_empty(item):
    current=read(item)
    return current if current["value"] else {"value":"empty"}
def swallow(item):
    try:
        return read(item)
    except Exception:
        return {"value":"hidden"}
def reorder(item):
    return read(item, reverse=True)
def unrelated(item):
    return raw(item)
from base import raw, device, unused
def shared(item):
    return device.lookup(item)
def wrong_instance(item):
    return unused.lookup(item)
`,
    'api/__init__.py':'from base import observe as read',
    'base.py':`import subprocess
def raw(item):
    return {"value":subprocess.check_output(["display", "value", item],text=True).strip()}
def observe(item, reverse=False):
    return raw(item)
def initialize(site="site"):
    pass
class Source:
    def configure(self,site):
        self.site=site
    def lookup(self,item):
        return raw(item)
device=Source()
unused=Source()
`
  }
  for(const [file,content] of Object.entries(src)){
    await mkdir(path.dirname(path.join(project,file)),{recursive:true})
    await writeFile(path.join(project,file),content)
  }
  const binding=site=>({process:true,target:['$topo','host'],prepare:author==='base.device.lookup'?
    'from base import device\ndevice.configure("'+site+'")':'from base import initialize\ninitialize("'+site+'")',
    invoke:{args:[{$path:['$request','key']}]}})
  const sample=(key,v)=>({id:key,request:{key},replies:[v]})
  const bad={stdout:'',stderr:'absent',exit_code:7}
  const proposal={action:'submit',entry:swap?peer:author,boundary:binding('site'),
    guide:'查询指定的显示值并校验失败分支。',samples:[sample('first','14\n'),sample('second',' 2'),sample('third',bad)],
    actions:[{name:'read',target:'topo.host',effect:'query',argv:['display','value','{request.key}'],max:1,after:['start'],finish:true}],
    flow:'def run(topo,request,act):\n    return {"value":act("read").strip()}'}
  const reason='Only a scalar display identifier is supplied to a read-only display command with a fixed action.'
  const review={entry:swap?author:peer,terminal:'subprocess.Popen',boundary:binding(init),
    sample:sample('fourth',' 04\n'),selectors:[],risks:[],
    challenges:[{...sample('fifth',bad),reason:'Nonzero exit rejects a missing display identifier.'}],
    effects:['query'],effectEvidence:reason,safety:{file:'base.py',excerpt:'subprocess.check_output',reason,completeEffects:true,fixedEffects:true}}
  let count=0
  const result=await learnPrecision({project,scripts:'scenes',topo:{deployment:'集中式',host:'lab'},
    topic:'查看显示值',trustedComparison:true},{turn:async({session,prompt})=>{
      const judge=session==='judge'||prompt.startsWith('Independent')
      if(judge){
        count++
        assert.ok(!prompt.includes(proposal.entry))
      }
      return {protocol:'external/1',session:judge?'judge':'writer',
        tools:Object.keys(src).map(file=>({tool:'read',file,status:'completed'})),answer:JSON.stringify(judge?review:proposal)}
    }})
  assert.equal(count,1,'the independent answer is sealed before checking the candidate')
  return result
}
for(const [peer,swap] of [['base.observe',false],['api.read',true]]){
  test('sealed forwarding through public re-exports in both directions: '+peer,async t=>{
    const result=await learn(t,peer,{swap})
    assert.equal(result.audit.equivalence?.count,5+result.audit.suites[0].samples.length,result.audit.error)
    assert.ok(result.audit.equivalence.variants>0)
    assert.equal(result.quality.approved,true,result.audit.error)
    const examples=result.audit.challenges
    assert.notDeepEqual(examples.independent[0]._binding,examples.original[0]._binding)
    assert.notDeepEqual(examples.independent[0].trace,examples.original[0].trace)
    assert.doesNotMatch(JSON.stringify(result.plan),/nativeCalls|initialize|base.py/)
  })
}
test('an existing shared object can be used directly or through its public wrapper',async t=>{
  const result=await learn(t,'scenes.view.shared',{author:'base.device.lookup'})
  assert.equal(result.quality.approved,true,result.audit.error)
})
test('the package export and original definition retain the same native frames',async t=>{
  const result=await learn(t,'api.read',{author:'base.observe'})
  assert.equal(result.quality.approved,true,result.audit.error)
  const {independent,original}=result.audit.challenges
  assert.deepEqual(independent[0].trace,original[0].trace)
})
for(const [what,entry,options] of [
  ['a different instance of the same type','scenes.view.wrong_instance',{author:'base.device.lookup'}],
  ['another path to the same transport','scenes.view.unrelated',{}],
  ['changed input unused by the process','scenes.view.reorder',{author:'base.observe'}],
  ['altered initialization','base.observe',{init:'other'}],
  ['altered training input behavior','scenes.view.divergent',{author:'base.observe'}],
  ['host-only empty reply divergence','scenes.view.reject_empty',{author:'base.observe'}],
  ['lost exception','scenes.view.swallow',{author:'base.observe'}]
])test('cannot establish equivalence with '+what,async t=>{
  const result=await learn(t,entry,options)
  assert.equal(result.quality.approved,false)
  assert.match(result.audit.error,/invocations disagree/)
  if(what==='altered initialization')assert.match(result.audit.error,/setup\[0\]\.inputs/)
  assert.ok(result.audit.blind.lock)
})

test('package initializer re-exports require the actual package in the import chain',async t=>{
  const {resolveProcessLayout}=await import('../src/precision-entry.js')
  const {importTrails}=await import('../src/precision-scope.js')
  const base=await realpath(await mkdtemp(path.join(tmpdir(),'export-proof-')))
  t.after(()=>rm(base,{recursive:true,force:true}))
  const src={'jobs/test.py':'import pkg.report as report','src/pkg/report.py':'',
    'src/pkg/__init__.py':'from .native import query as public','src/pkg/native.py':'def query(): pass'}
  for(const [file,text] of Object.entries(src)){
    await mkdir(path.dirname(path.join(base,file)),{recursive:true})
    await writeFile(path.join(base,file),text)
  }
  const files=new Map(Object.entries(src).map(([file,text])=>[file,text.length]))
  const source={files,prefix:'jobs/',base}
  const read=new Set(files.keys())
  read.delete('src/pkg/__init__.py')
  assert.ok(!(await importTrails(source,read)).has('src/pkg/native.py'))
  read.add('src/pkg/__init__.py')
  const trails=await importTrails(source,read)
  assert.deepEqual(trails.get('src/pkg/native.py').map(x=>x.file),['jobs/test.py','src/pkg/__init__.py','src/pkg/native.py'])
  const response={entry:'pkg.public',boundary:{process:true,root:'./src/',entryModule:'pkg.__init__'}}
  resolveProcessLayout(response,source,read,trails)
  assert.deepEqual(response.boundary,{process:true,root:'src',entryModule:'pkg'})
})

test('independent diagnostics locate the disagreement without revealing an original value',async()=>{
  const {differenceLocation}=await import('../src/precision-equivalence.js')
  const a={workspace:[{kind:'file',path:'hidden-name'}],events:[{}, {stdin:'hidden-reply'}],result:{'hidden-field':1},calls:[{}]}
  const b={workspace:[{kind:'file',path:'changed'}],events:[{}, {stdin:'other'}],result:{},calls:[]}
  const note=differenceLocation(a,b)
  assert.match(note,/workspace\[0\]\.path, events\[1\]\.stdin, result, calls\[0\]\.count/)
  assert.doesNotMatch(note,/hidden|changed|other/)
  assert.equal(differenceLocation(a,structuredClone(a)),'')
})
