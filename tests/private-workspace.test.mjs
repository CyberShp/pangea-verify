import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,mkdir,readFile,symlink,realpath,readdir,rm,lstat} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {extract,learnPrecision,compareOperation} from '../src/precision.js'
import {validateProcess} from '../src/precision-evidence.js'
import {validateCapture} from '../src/precision-capture-spec.js'
import {setupRecord} from '../src/precision-transcript.js'
import {inspectOperation,runOperation} from '../src/precise-runtime.js'
import {describeRehearsal,rehearseOperation} from '../src/precision-rehearsal.js'

const privateHost={skip:process.platform!=='darwin'}
const tool=path.join(import.meta.dirname,'../tools/precision_capture.py')
const topo={deployment:'集中式',machine:'unit'}
const entry='records.Collection.read'
const file='records.py'
const boundary={process:true,workspace:'private',entryModule:'records',target:['$topo','machine'],
  invoke:{args:[{$path:['$request','inputs']}]}}
const sample=(id,inputs,reply)=>({id,request:{inputs},replies:[reply]})
const fail={stdout:'',stderr:'not available',exit_code:10}
const init=['folder = Path("staging/一组")','folder.mkdir(parents=True,exist_ok=True)',
  'self.marker = folder / "empty"','self.marker.touch()']
const use=['assert self.marker.read_bytes()==b""','out=subprocess.run(["collate",*inputs],check=True,capture_output=True,text=True)',
  'return out.stdout.strip()']
const program=(init,read)=>['from pathlib import Path','import subprocess, os','class Collection:',
  '    def __init__(self):',...init.map(s=>'        '+s),'    def read(self, inputs):',...read.map(s=>'        '+s)].join('\n')
async function project(t){
  const tmp=await realpath(await mkdtemp(path.join(tmpdir(),'stage-proof-')))
  t.after(()=>rm(tmp,{recursive:true,force:true}))
  const folder=path.join(tmp,'work')
  await mkdir(folder)
  await writeFile(path.join(tmp,'outside'),"private")
  await writeFile(path.join(folder,'existing.bin'),'trusted')
  await writeFile(path.join(folder,file),program(init,use))
  return folder
}
function capture(folder,b=boundary,n=1){
  const inputs=Array.from({length:n},(_,i)=>({...sample('call'+i,['first'],'top'),_binding:b,topo}))
  return extract(inputs,undefined,tool,['--project',folder,'--entry',entry,'--boundary','subprocess.Popen','--vectors','-'])
}
const expected=[
  {path:'staging',kind:'directory',after:0},
  {path:'staging/一组',kind:'directory',after:0},
  {path:'staging/一组/empty',kind:'file',after:0}
]
test('a workspace is an isolated supervisor option, not paths, code or a file fixture',()=>{
  assert.doesNotThrow(()=>validateCapture(boundary))
  for(const workspace of [false,[],true,'shared',{read:'admin'},'a',42]){
    assert.throws(()=>validateCapture({...boundary,workspace}))
  }
})

test('each setup uses a new clone and is anchored to original files',privateHost,async t=>{
  const folder=await project(t)
  const {workspace,...readOnly}=boundary
  await assert.rejects(capture(folder,readOnly),/file write during reference/)
  const runs=await capture(folder,boundary,3)
  assert.equal(runs.samples.length,3)
  for(const s of runs.samples){
    assert.equal(s.result,'top')
    assert.deepEqual(setupRecord(s),expected)
    assert.deepEqual(Object.keys(s.files),[file])
    assert.equal(s.wire.root,folder)
    assert.equal(s.wire.events[0].cwdResolved,folder)
    assert.equal(s.wire.events[0].cwd,folder)
    assert.doesNotThrow(()=>validateProcess(s,folder,true))
    assert.throws(()=>validateProcess(s,folder,false),/private workspace/)
    const fake=structuredClone(s)
    fake.wire.workspace[0].site=['unseen.py',7]
    assert.throws(()=>setupRecord(fake),/site/)
    fake.wire.workspace=undefined
    assert.throws(()=>validateProcess(fake,folder,true),/workspace/)
  }
  assert.deepEqual((await readdir(folder)).sort(),['existing.bin',file])
})

test('reject existing files, stateful writes, escape, swallowed errors, links and changes in the entry itself',privateHost,async t=>{
  const folder=await project(t)
  const existing=path.join(folder,'existing.bin')
  const stamp=(await lstat(existing,{bigint:true})).mtimeNs
  for(const [setup,body,reason] of [
    [['open("existing.bin","a").close()'],['return 1'],/unexpected file write/],
    [['Path("existing.bin").touch()'],['return 1'],/unexpected file write/],
    [['Path("new").write_text("content")'],['return 1'],/empty initialization/],
    [['Path("..\/other").touch()'],['return 1'],/unexpected file write/],
    [['os.symlink("existing.bin","new")'],['return 1'],/unexpected file write/],
    [['try: Path("existing.bin").unlink()','except PermissionError: pass'],['return 1'],/swallowed/],
    [['pass'],['open("late","a").close()','return 1'],/unexpected file write/],
    [['for n in range(17): Path(str(n)).touch()'],['return 1'],/unexpected file write/],
  ]){
    await writeFile(path.join(folder,file),program(setup,body))
    await assert.rejects(capture(folder),reason)
    assert.deepEqual((await readdir(folder)).sort(),['existing.bin',file])
    assert.equal((await lstat(existing,{bigint:true})).mtimeNs,stamp)
    assert.equal(await readFile(existing,'utf8'),'trusted')
    assert.equal(await readFile(path.join(folder,'../outside'),'utf8'),'private')
  }
  await symlink('../outside',path.join(folder,'linked'))
  await assert.rejects(capture(folder),/links or special files/)
})

test('full reference, variable argv, expert-only evidence, independent challenge and source-free review',privateHost,async t=>{
  const folder=await project(t)
  const answer={action:'submit',entry,boundary,channel:'transcript',
    guide:'将提供的多个数据片段按原顺序一次传给工具，返回去除首尾空格后的统计结果。',
    actions:[{name:'read',effect:'query',target:'topo.machine',argv:['collate','{request.inputs}'],
      record:{cwd:'.',stdin:'inherit',stdout:'pipe',stderr:'pipe'},params:{'request.inputs':{type:'spread'}},
      max:1,after:['start'],finish:true}],
    flow:'def run(topo,request,act):\n    return {"value":act("read").strip()}',
    samples:[sample('one',['alpha'],' first \n'),sample('many',['beta','乙 丙'],'second'),sample('failure',['none'],fail)]}
  const reason='A single process keeps all positional fields, the caller checks status and returns trimmed output.'
  const review={entry,terminal:'subprocess.Popen',boundary,sample:sample('more',['one','two','three'],' third \n'),
    challenges:[{...sample('other',['trial'],fail),reason:'A failing checked process reaches the exception route.'}],
    effectEvidence:reason,effects:['query'],risks:[],selectors:[],safety:{fixedEffects:true,completeEffects:false,
      file,excerpt:'["collate",*inputs]',reason}}
  const learned=await learnPrecision({project:folder,scripts:'.',topo,topic:'汇总输入',trustedComparison:true},
    {turn:async({session,prompt})=>{
      const judge=session==='independent'||prompt.startsWith('Independent')
      return {protocol:'external/1',session:judge?'independent':'author',
        tools:[{tool:'read',file,status:'completed'}],answer:JSON.stringify(judge?review:answer)}
    }})
  assert.equal(learned.quality.approved,true,learned.audit.error)
  assert.equal(learned.quality.migration.access,'replay-only')
  assert.deepEqual(learned.plan.workspace,expected)
  for(const name of ['动态参数差分','初始化路径差分'])assert(learned.quality.checks.find(c=>c.name===name&&c.total>0))
  const plan=structuredClone(learned.plan)
  delete plan.workspace
  await assert.rejects(compareOperation(plan,learned.analysis,learned.validation),/workspace/)
  const wrong=structuredClone(learned.plan)
  wrong.workspace[0].after=3
  assert.throws(()=>inspectOperation(wrong))
  await rm(folder,{recursive:true,force:true})
  const request={inputs:['B','A','C']}
  const user={topo,request}
  await assert.rejects(runOperation(learned.plan,{...user,transport:{simulated:true}}),/内置模拟器/)
  const description=describeRehearsal(learned.plan)
  assert.deepEqual(description.workspace,expected)
  description.workspace[0].path='changed'
  const {pending,workspace}=await rehearseOperation(learned.plan,user)
  assert.deepEqual(workspace,expected)
  workspace[0].path='changed'
  assert.deepEqual(pending.process.argv,['collate','B','A','C'])
  const result=await rehearseOperation(learned.plan,{...user,answers:[{token:pending.token,reply:' mixed '}]})
  assert.deepEqual(result.workspace,expected)
  assert.deepEqual(result.result,{value:'mixed'})
})
