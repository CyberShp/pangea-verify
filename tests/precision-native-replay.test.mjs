import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,realpath,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {learnPrecision} from '../src/precision.js'
import {inspectOperation,runOperation} from '../src/precise-runtime.js'
import {file,program,topo,sample,proposal,review,plan} from './native-fixture.mjs'
import {reviewEffects} from '../src/precision-quality.js'
import {rehearseOperation} from '../src/precision-rehearsal.js'


test('a native getter, further change and conditional multi-call exit retain source phases and fail closed for live use',async t=>{
  const project=await realpath(await mkdtemp(join(tmpdir(),'native-release-')))
  t.after(()=>rm(project,{recursive:true,force:true}))
  await writeFile(join(project,file),program)
  let attempts=0
  const result=await learnPrecision({project,scripts:'.',topo,topic:'印刷批次',trustedComparison:true},{turn:async({session,prompt})=>{
    const judge=session==='examiner'||prompt.startsWith('Independent')
    const independent=judge&&++attempts===1?{...review,sample:sample('x','busy')}:review
    if (judge)assert.doesNotMatch(prompt,/north|south|原有的条件释放逻辑/)
    return {protocol:'external/1',session:judge?'examiner':'author',
      tools:[{tool:'read',file,status:'completed'}],answer:JSON.stringify(judge?independent:proposal)}
  }})
  assert.equal(result.quality.approved,true,result.audit.error)
  assert.equal(attempts,2)
  assert.equal(result.quality.migration.access,'replay-only')
  assert.equal(result.audit.sourceCleanup.results.length,14)
  assert(result.audit.mutations.some(r=>r.kind==='missing-cleanup'&&r.detected))
  assert.equal(result.audit.review.trial.wire.stages.find(s=>s.role==='property').property,'summary.value')
  assert.equal(result.audit.effectReview[0].roles.length,3)
  assert.equal(result.info.sourceCleanup,2)
  let sent=0
  await assert.rejects(runOperation(result.plan,{topo,request:{ticket:'f'},transport:{send:async()=>{sent++}}}),/授权|模拟/)
  assert.equal(sent,0)
})

test('a changed scope, phase, or mixed recovery contract cannot unlock source cleanup',async()=>{
  const original=plan()
  for(const alter of [
    p=>{p.format='pangea.precise/3'},p=>{delete p.steps[1].offline},
    p=>{p.steps[1].undo={command:'pressline close {request.ticket}'}},
    p=>{p.steps[3].phase='worker'},p=>{p.steps[0].after.push('close')},p=>{p.steps[4].after=['start']},
  ]){
    const p=structuredClone(original)
    alter(p)
    assert.throws(()=>inspectOperation(p))
  }
  const answers=[]
  const run=()=>rehearseOperation(original,{topo,request:{ticket:'sample'},answers})
  for(const reply of ['ready','','ok','free']){
    const {pending}=await run()
    answers.push({token:pending.token,reply})
  }
  const output=await run()
  assert.equal(output.status,'completed')
  assert.equal(output.trace.length,4)
  assert.equal(output.trace.at(-1).phase,'cleanup')
})

test('independent classification follows actual repetitions, covers alternate actions and rejects disagreement',async()=>{
  const original=plan()
  const calls=['open','mark','read','status','close'].map(x=>({target:'lab',command:'pressline '+x+' d'}))
  const trial={...review.sample,topo,calls,phases:['worker','worker','worker','cleanup','cleanup']}
  const examples=[{seed:trial,sends:original.steps}]
  const answer={...review}
  assert.equal((await reviewEffects(original,examples,{trial,answer})).length,1)
  answer.effects=['query','change','query']
  await assert.rejects(reviewEffects(original,examples,{trial,answer}),/classification/)
})


test('an original release may do no I/O on a particular branch, while live authority remains disallowed',async()=>{
  const {verifyReturnedEffects}=await import('../src/precision-evidence.js')
  const sample={id:'already-free',_binding:{lifecycle:{release:'source'}},
    wire:{stages:[{role:'use'}],events:[{phase:'worker',portableArgv:['tool','add'],invocationIndex:0}]}}
  const step={effect:'change',offline:true}
  assert.deepEqual(verifyReturnedEffects(sample,[step]).effects,['change'])
  assert.throws(()=>verifyReturnedEffects(sample,[{...step,undo:{}}]),/isolated/)
  assert.throws(()=>verifyReturnedEffects(sample,[{effect:'change'}]),/isolated/)
  assert.throws(()=>verifyReturnedEffects(sample,[{...step,phase:'cleanup'}]),/order/)
})


test('a genuine error-only cleanup requires an independently observed failure and stays offline',async t=>{
  const project=await realpath(await mkdtemp(join(tmpdir(),'native-error-')))
  t.after(()=>rm(project,{recursive:true,force:true}))
  await writeFile(join(project,file),program.replace('if self.call("status")','if typ is not None and self.call("status")'))
  const failure={exit_code:5,stdout:'',stderr:'failure'}
  const errored=(id,status)=>({...sample(id,'ready',failure,status,...(status==='held'?['']:[])),
    effects:['change','change'],reason:'Rejected second call may have a conditional rollback.'})
  const author={...proposal,
    samples:[sample('first','ready','',' north '),sample('second','ready','',' south '),errored('third','held'),errored('fourth','free')],
    actions:proposal.actions.map(a=>a.name==='read'?{...a,finish:true}:a),
    flow:proposal.flow.replace('    finally:','    except ConnectionError:')+'        raise ConnectionError()\n'}
  const independent={...review,sample:sample('review','ready','',' value '),challenges:[errored('review_a','held'),errored('review_b','free')]}
  const result=await learnPrecision({project,scripts:'.',topo,topic:'异常释放',trustedComparison:true},{turn:async({session,prompt})=>{
    const judge=session==='examiner'||prompt.startsWith('Independent')
    return {protocol:'external/1',session:judge?'examiner':'writer',tools:[{tool:'read',file,status:'completed'}],
      answer:JSON.stringify(judge?independent:author)}
  }})
  assert.equal(result.quality.approved,true,result.audit.error)
  assert.equal(result.quality.migration.access,'replay-only')
  assert.equal(result.audit.sourceCleanup.results.length,14)
  const close=result.plan.steps.at(-1)
  const original=result.audit.challenges.original
  assert.equal(original.length,3)
  const examples=[{seed:original[1],sends:[result.plan.steps[0],result.plan.steps[1],...result.plan.steps.slice(3)],exceptionOnly:new Set([close])}]
  const proof={trial:original[0],answer:independent}
  await assert.rejects(reviewEffects(result.plan,examples,proof,[original[2]]),/exception branch/)
  const mislabel={...independent,challenges:[{...independent.challenges[0],effects:['query','query']}]}
  await assert.rejects(reviewEffects(result.plan,examples,{...proof,answer:mislabel},[original[1]]),/classification/)
})
