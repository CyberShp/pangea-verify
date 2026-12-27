import assert from 'node:assert/strict'
import test from 'node:test'
import {mkdtemp,rm,writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {learnPrecision} from '../src/precision.js'
import {checkReviewer,inspectChanges,verifyOwnership} from '../src/precision-faults.js'
import {snapshotHash} from '../src/precision-state.js'

const reply=stdout=>({exit_code:0,stdout})
const before=reply('idle'), watched=[reply('kept')], observed=reply('leased')
const call={target:'lab',command:'utility -b Q'}
const own={target:'lab',command:'utility -e Q'}
const guard={version:1,resource:'Q',probe:'utility -a Q',before:snapshotHash(before),
  after:'leased',mode:'trim',settleMs:0,dependsOn:[],
  watch:[{command:'utility -c Q',before:snapshotHash(watched[0])}],digest:'f'.repeat(64)}
const undo={...own,guard}
const example={seed:{id:'control',calls:[
  {target:'lab',command:guard.probe},{target:'lab',command:guard.watch[0].command},call,
  {target:'lab',command:guard.probe},own],replies:[before,...watched,'ok',observed,'ok']},
  sends:[{name:'read',effect:'query'},{name:'w',effect:'query'},{effect:'change',baseline:'read'},{name:'read',effect:'query'}],
  registrations:new Map([[2,undo]])}

test('guard must match original observation, baseline, exact cleanup and independent evidence',()=>{
  const data=inspectChanges(example,guard.digest,{})
  assert.equal(data[0].at,2)
  const bad=structuredClone(example)
  bad.registrations.get(2).guard.after='reassigned'
  assert.throws(()=>inspectChanges(bad,guard.digest,{}),/observed state/)
  assert.throws(()=>inspectChanges(example,'0'.repeat(64),{}),/bound guard/)
  const missing=structuredClone(example)
  missing.seed.calls[3].command='utility -a other'
  assert.throws(()=>inspectChanges(missing,guard.digest,{}),/no original readback/)
  assert.throws(()=>inspectChanges(missing,guard.digest,{postStates:[{at:2,baseline:0,stdout:'new'}]}),/disagrees/)
  assert.equal(inspectChanges(missing,guard.digest,{postStates:[{at:2,baseline:0,stdout:'leased'}]}).length,1)
  const changed=structuredClone(example)
  changed.seed.replies[0]=reply('other')
  assert.throws(()=>inspectChanges(changed,guard.digest,{}),/baseline/)
})
test('guarded writes inject before/after loss, delayed appearance, ownership races, takeover and duplicate restore',async()=>{
  const history=[]
  const count=await verifyOwnership([{seed:example.seed,records:inspectChanges(example,guard.digest,{})}],history)
  assert.equal(count,13)
  const cases=Object.fromEntries(history[0].cases.map(r=>[r.kind,r]))
  assert.equal(cases.reopen.sent,1)
  assert.equal(cases['lost-applied'].sent,1)
  assert.equal(cases['lost-unseen'].ok,false)
  assert.equal(cases.shared.sent,0)
  assert.equal(cases.takeover.sent,0)
})
test('unreviewed sources, fabricated citations and variable action modes cannot authorize changes',async()=>{
  const safety={fixedEffects:true,completeEffects:true,file:'sample.py',excerpt:'runtime',reason:'input controls identifiers only'}
  const source={files:new Map([['sample.py',20]]),confirm:async()=>{},chunk:async()=>({data:'a runtime result',bytesRead:20})}
  const audit={reviews:[{tools:[{tool:'read',file:'sample.py',status:'completed'}]}]}
  await checkReviewer({safety},source,audit)
  await assert.rejects(checkReviewer({safety},source,{reviews:[]}),/cite/)
  await assert.rejects(checkReviewer({safety:{...safety,fixedEffects:false}},source,audit),/parameter modes/)
  await assert.rejects(checkReviewer({safety:{...safety,excerpt:'invented'}},source,audit),/not found/)
})

async function exercise(t,corrupt){
  const project=await mkdtemp(join(tmpdir(),'guarded-'))
  t.after(()=>rm(project,{recursive:true,force:true}))
  const file='leases.py'
  await writeFile(join(project,file),[
    'def work(topo,request,send):',
    '    token=request["item"]',
    '    def visit(mode,phase="worker"):',
    '        return send(topo["host"],"board "+mode+" "+token,phase)',
    '    if visit("A")[1]!="idle": raise RuntimeError()',
    '    status,body,_=visit("B")',
    '    if status or body!="leased": raise RuntimeError()',
    '    try:',
    '        if visit("A")[1]!="leased": raise RuntimeError()',
    '        return {"value":token}',
    '    finally: visit("C","cleanup")'].join('\n'))
  const sample=(item,...replies)=>({id:item,request:{item},replies})
  const good=item=>sample(item,'idle','leased','leased','done')
  const entry='leases.work'
  const response={action:'submit',entry,boundary:{callback:true,invoke:{args:['$topo','$request','$wire']},
    target:['args',0],command:['args',1],phase:['args',2],reply:'tuple'},guide:'先观察资源，临时取得访问权并验证，结束后释放。',
    flow:['def run(topo,request,act):',
      '    if act("probe")!="idle":raise RuntimeError()',
      '    x=act("obtain")',
      corrupt?'    if x["stdout"] not in ("leased",""):raise RuntimeError()':
        '    if x["exit_code"] or x["stdout"]!="leased":raise RuntimeError()',
      '    if act("probe")!="leased":raise RuntimeError()',
      '    return {"value":request["item"]}'].join('\n'),
    actions:[{name:'probe',effect:'query',target:'topo.host',command:'board A {request.item}',max:2,
      after:['start','obtain'],finish:true},
      {name:'obtain',effect:'change',raw:true,target:'topo.host',command:'board B {request.item}',max:1,
        after:['probe'],baseline:'probe',claim:{absentText:['idle']},undo:'board C {request.item}',state:{after:'leased'}}],
    samples:[good('one'),good('two'),sample('three','busy'),sample('four','idle','leased','no','done')]}
  const review={entry,terminal:entry+'.callback',selectors:[],risks:[],effects:['query','change','query'],
    effectEvidence:'leases.work queries, acquires then checks the same identifier',sample:good('hidden'),
    safety:{fixedEffects:true,completeEffects:true,file,excerpt:'finally: visit("C","cleanup")',
      reason:'Only item identifiers vary, the source fixes each mode and cleans up the one resource.'}}
  const turn=async({prompt})=>{
    const other=prompt.startsWith('Independent')
    if(prompt.startsWith('Tool response: candidate rejected.'))throw Error(prompt)
    return {session:other?'review':'author',protocol:'state/1',answer:JSON.stringify(other?review:response),
      tools:[{tool:'read',status:'completed',file}]}
  }
  return learnPrecision({project,scripts:'.',topo:{deployment:'集中式',host:'lab'},trustedComparison:true},{turn})
}

test('real source injection covers unannounced refusals and separate independent state review',async t=>{
  const result=await exercise(t,false)
  assert.equal(result.quality.approved,true,result.audit.error)
  assert.ok(result.audit.writeFaults.some(row=>row.kind==='exit'&&!row.originalCleanup&&row.comparison.suppressed===1))
  assert.ok(result.audit.writeFaults.some(row=>row.kind==='refusal'&&row.hidden))
  assert.deepEqual(result.audit.ownership.map(r=>r.seed),['one','two','independent'])
  for(const name of ['变更故障注入','资源归属复核'])assert.ok(result.quality.checks.some(c=>c.name===name&&c.total>=12))
})
test('an undeclared failure cannot send another command without the original',async t=>{
  await assert.rejects(exercise(t,true),/迁移结果不一致/)
})

