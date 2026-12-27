import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,mkdir,access,readFile,symlink,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {learnPrecision,compareOperation} from '../src/precision.js'
import {pathParts} from '../src/precision-path.js'
import {resolveInput} from '../src/precise-runtime.js'
import {snapshot} from '../src/precision-source.js'

async function workspace(t){
  const base=await mkdtemp(join(tmpdir(),'precision-internal-'))
  t.after(()=>rm(base,{recursive:true,force:true}))
  const project=join(base,'repository')
  await mkdir(join(project,'suite'),{recursive:true})
  return {base,project}
}
test('unmodified project materials are bounded by root, not by suffix or content',async t=>{
  const {base,project}=await workspace(t)
  await mkdir(join(project,'build'))
  await mkdir(join(project,'.metadata'))
  const outside=join(base,'elsewhere')
  await writeFile(outside,'outside-token')
  await symlink(outside,join(project,'jump'))
  const bytes=Buffer.alloc(2**20+13,77)
  bytes[0]=0
  const resource='suite/无扩展名'
  for(const file of [resource,'.metadata/data.unknown','build/.env'])await writeFile(join(project,file),bytes)
  const dir=join(base,'private')
  const snap=await snapshot(project,'suite',dir)
  assert.equal(snap.files.size,3)
  assert.deepEqual(snap.ignored,['jump'])
  for(const k of snap.files.keys())assert.deepEqual(await readFile(join(snap.base,k)),bytes)
  await assert.rejects(snap.chunk({file:'../elsewhere'}))
  await assert.rejects(snap.chunk({file:'jump'}))
  assert.equal((await snap.chunk({file:resource,length:2,encoding:'hex'})).data,'004d')
  await snap.confirm(resource)
  await writeFile(join(project,resource),'drifted')
  await assert.rejects(snap.confirm(resource),/Source changed/)
  await assert.rejects(snapshot(project,'..',join(base,'else')))
})
test('raw Topo and resources reach separate intranet sessions, relative data belongs to the reference',async t=>{
  const {base,project}=await workspace(t)
  const file='suite/level.dat'
  const data='lamp show'
  const topo={deployment:'集中式',links:{'库.房':{'站-3':'north'}},network:'192.0.2.1/27',password:'test-phrase',login:'tester',path:'d:\\run\\x'}
  await writeFile(join(project,file),data)
  await writeFile(join(project,'suite/__init__.py'),[
    'from pathlib import Path',
    'def query(t, req, *, channel):',
    '    assert t["password"]=="test-phrase" and t["network"]=="192.0.2.1/27"',
    '    kind = Path("suite/level.dat").read_bytes().decode()',
    '    val = channel(t["links"]["库.房"]["站-3"], kind + " room=" + req["room"], "worker")',
    '    assert val == req["room"]',
    '    return {"room":val}',
  ].join('\n'))
  const entry='suite.query'
  const boundary={callback:true,invoke:{args:['$topo','$request'],kwargs:{channel:'$wire'}},target:['args',0],command:['args',1],phase:['args',2]}
  const tools=['suite/__init__.py',file].map(file=>({tool:'read',file,status:'completed'}))
  const sample=(room,value=room)=>({id:room,request:{room},replies:[value]})
  const answer=(o,session='learn')=>({tools,session,answer:JSON.stringify(o)})
  let folder,seen=false
  const turn=async x=>{
    folder=x.folder
    const prompt=x.prompt
    if(prompt.startsWith('Read-only resource')){
      assert.match(prompt,/lamp show/)
      return answer({action:'submit',guide:'按房间查询灯光状态并核对返回房间。',entry,boundary,
        samples:[sample('q'),sample('t'),sample('m','oops')],
        steps:[['send','ret','topo.links["库.房"]["站-3"]','lamp show room={request.room}'],['check',['eq','$ret','$request.room']]],outputs:{room:'$ret'}})
    }
    const meta=JSON.parse(prompt.split('\n').at(-1))
    assert.deepEqual(meta.topo,topo)
    if(prompt.startsWith('Independent')){
      seen=true
      return answer({entry,terminal:entry+'.callback',selectors:[],risks:[],sample:sample('n')},'review')
    }
    assert.equal(x.session,'')
    return answer({action:'resource',file,encoding:'utf8'})
  }
  const learned=await learnPrecision({project,scripts:'suite',topo,trustedComparison:true,journalPath:join(base,'journal')},{turn})
  assert.equal(seen,true)
  assert.equal(learned.quality.approved,true)
  assert.ok(learned.analysis.files[file])
  assert.deepEqual(learned.validation.samples[0].phases,['worker'])
  learned.validation.samples[0].phases=['cleanup']
  await assert.rejects(compareOperation(learned.plan,learned.analysis,learned.validation),/phase/)
  await assert.rejects(access(folder))
})
test('literal keys, nested quoted selectors and command words have separate parsing',()=>{
  const obj={'dev[x]':{'内 网':10},'a[]':'内 网'}
  assert.equal(resolveInput(pathParts('topo["dev[x]"][topo["a[]"]]'),obj),10)
  for(const k of ['__proto__','constructor','prototype','\nx'])assert.throws(()=>pathParts('topo['+JSON.stringify(k)+']'))
})
