import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,rm,writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {learnPrecision} from '../src/precision.js'
import {checkReviewer,inspectChanges,verifyOwnership} from '../src/precision-faults.js'
import {snapshot} from '../src/precision-source.js'
import {bindGuard} from '../src/precision-state.js'

const file='array_unit.py',entry='array_unit.job',terminal=entry+'.callback'
const excerpt='return port(host, ["unit","inspect",name], "worker")'
const reason='Only the named object is inspected. The scope is exclusive and the original operation relinquishes the named object.'
const tool={tool:'read',status:'completed',file}
const prior={file,excerpt,reason}
const watch={...prior,excerpt:'return port(host, ["unit","subscriptions",name], "worker")',
  command:'unit subscriptions P',before:'0'}
const extra={...prior,at:0,command:'unit inspect P',before:'free',after:'occupied',watch:[watch]}
const review={safety:{...prior,fixedEffects:true,completeEffects:true},entry,terminal,
  selectors:[],risks:[],sample:{request:{slot:'P'},replies:['granted','ok']},
  extraObservations:[extra],effects:['change'],effectEvidence:reason}
const topology={host:'rack',deployment:'集中式'}
const sourceText=[
  'def inspect(topo,request,port):',
  '    host,name=topo["host"],request["slot"]',
  '    '+excerpt,
  'def subscriptions(topo,request,port):',
  '    host,name=topo["host"],request["slot"]',
  '    '+watch.excerpt,
  'def job(topo,request,port):',
  '    name=request["slot"]',
  '    rc,out,err=port(topo["host"], ["unit","allocate",name], "worker")',
  '    if rc or out!="granted": raise RuntimeError("rejected")',
  '    try:',
  '        return {"name":name}',
  '    finally:',
  '        port(topo["host"], ["unit","release",name], "cleanup")'
].join('\n')

async function setup(t){
  const base=await mkdtemp(join(tmpdir(),'qual-state-'))
  t.after(()=>rm(base,{recursive:true,force:true}))
  await writeFile(join(base,file),sourceText)
  return snapshot(base,'.',join(base,'private'))
}

test('independent observations need original text, read evidence and unique original call indices',async t=>{
  const source=await setup(t)
  const check=(answer,tools=[tool])=>checkReviewer(answer,source,{reviews:[{tools}]})
  await check(review)
  await assert.rejects(check(review,[]),/cite/)
  const altered=(patch)=>check({...review,extraObservations:[{...extra,...patch}]})
  await assert.rejects(altered({at:2}),/ambiguous/)
  await assert.rejects(altered({excerpt:'return port(host, ["unit","inspect",fake], "worker")'}),/verbatim/)
  await assert.rejects(altered({watch:[watch,watch]}),/duplicate/)
  await assert.rejects(altered({after:extra.before}),/ambiguous/)
  await assert.rejects(check({...review,extraObservations:[extra,extra]}),/ambiguous/)
})

const reply=stdout=>({stdout,stderr:'',exit_code:0})
const call=command=>({target:'rack',command})
const identity='e'.repeat(64)
const guardFor=(state={after:'occupied'},before='free')=>bindGuard({s:{observer:{},state},
  sample:{reply:reply(before),command:extra.command,watch:[{command:watch.command,reply:reply(watch.before)}]},
  target:'rack',resource:'P',observed:[],registered:[],values:new Map(),render:x=>x,digest:identity})
function specimen(state,before){
  const undo={...call('unit release P'),guard:guardFor(state,before)}
  const sample={seed:{id:'case',calls:[call('unit allocate P'),call(undo.command)],replies:['granted','ok']},
    sends:[{effect:'change',observer:{},state,name:'checkout'}],registrations:new Map([[0,undo]])}
  return sample
}
test('additional reads are not business calls and cannot authorize a different target or outcome',async()=>{
  const item=specimen()
  const check=patch=>inspectChanges(item,identity,{...review,extraObservations:[{...extra,...patch}]})
  const records=check({})
  assert.equal(item.seed.calls.length,2)
  assert.throws(()=>inspectChanges(item,identity,{}),/independent observation/)
  assert.throws(()=>check({command:'unit inspect Q'}),/different independent/)
  assert.throws(()=>check({before:'absent'}),/precondition/)
  assert.throws(()=>check({after:'used'}),/postcondition/)
  assert.throws(()=>check({watch:[]}),/watch coverage/)
  assert.throws(()=>check({watch:[{...watch,before:'3'}]}),/protected observation/)
  const evidence=[]
  const total=await verifyOwnership([{...item,records}],evidence)
  assert.ok(total>=16)
  for(const kind of ['pre-existing','pre-unknown','pre-shared']){
    const result=evidence[0].cases.find(r=>r.kind===kind)
    assert.ok(result.blocked&&result.sent===0)
  }
  item.seed.calls.splice(1,0,call(extra.command))
  item.seed.replies.splice(1,0,'reassigned')
  item.sends.push({effect:'query'})
  assert.throws(()=>check({}),/contradicts/)
})

test('the examiner must agree on every field filtered out of a JSON observation',()=>{
  const prev='{"id":"P","counter":2,"phase":"empty"}',next='{"id":"P","counter":3,"phase":"taken"}'
  const item=specimen({mode:'json',identity:['id'],volatile:['counter'],after:next},prev)
  const check=(volatile)=>inspectChanges(item,identity,{...review,
    projections:volatile?[{at:0,volatile}]:[],extraObservations:[{...extra,before:prev,after:next.replace('3','5')}]})
  assert.throws(()=>check(),/ignored fields/)
  assert.throws(()=>check(['phase']),/ignored fields/)
  assert.equal(check(['counter']).length,1)
})

test('full independent qualification of a first write without business reads uses a separate channel',async t=>{
  const source=await setup(t)
  const boundary={callback:true,invoke:{args:['$topo','$request','$wire']},
    target:['args',0],command:['args',1],phase:['args',2],reply:'tuple'}
  const sample=(slot,...replies)=>({id:slot,request:{slot},replies})
  const author={entry,boundary,action:'submit',guide:'临时申请资源并返回使用的标识，退出时清理。',
    samples:[sample('T','granted','ok'),sample('Z','granted','ok'),sample('K','denied')],
    actions:[{name:'reserve',target:'topo.host',effect:'change',
      argv:['unit','allocate','{request.slot}'],undoArgv:['unit','release','{request.slot}'],raw:true,
      after:['start'],max:1,finish:true,observer:{...prior,entry:'array_unit.inspect',
        command:'unit inspect {request.slot}',before:'free',
        watch:[{...watch,entry:'array_unit.subscriptions',command:'unit subscriptions {request.slot}'}]},
      state:{after:'occupied'}}],
    flow:'def run(topo,request,act):\n    receipt=act("reserve")\n    if receipt["exit_code"] or receipt["stdout"]!="granted":raise RuntimeError()\n    return {"name":request["slot"]}'
  }
  const turn=async({prompt})=>{
    const independent=prompt.startsWith('Independent')
    if(prompt.startsWith('Tool response:'))throw Error(prompt)
    if(independent){
      const scope=JSON.parse(prompt.split('\n').at(-1))
      assert.ok(scope.stateReview&&scope.structuredReview&&scope.supplementalReview)
      assert.equal(scope.originalCalls.length,1)
      assert.ok(!JSON.stringify(scope).includes('unit inspect'))
    }
    return {session:independent?'review':'author',tools:[tool],protocol:'state/1',
      answer:JSON.stringify(independent?review:author)}
  }
  const {audit,quality,plan,results,validation}=await learnPrecision({
    project:source.base,scripts:'.',topo:topology,trustedComparison:true
  },{turn})
  assert.ok(quality.approved,audit.error)
  assert.ok(!JSON.stringify(plan).includes(file))
  assert.deepEqual(results.map(s=>s.calls),validation.samples.map(s=>s.calls))
  assert.equal(results[2].observationExperiment.channel,'simulated')
  assert.equal(results[2].suppressed,0)
  const {checks}=quality
  assert.ok(['原工程观测取证','补充观测复核','参数绑定复核','资源归属复核'].every(name=>checks.some(c=>c.name===name&&c.total>0)))
  assert.equal(audit.extraObservations[0].observer,extra.command)
  assert.equal(audit.extraObservations[0].at,0)
  assert.deepEqual(audit.observerTrials.map(row=>row.samples.length),[2,1])
  assert.equal(audit.observerTrials[0].samples[1].calls[0].command,extra.command)
  assert.ok(audit.ownership.every(item=>item.cases.some(row=>row.kind==='pre-existing'&&row.blocked)))
})
