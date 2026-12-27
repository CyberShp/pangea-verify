import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {fileURLToPath} from 'node:url'
import {compileFlow} from '../src/precision-flow.js'
import {inspectOperation,operationDigest,runGatewayOperation} from '../src/precise-runtime.js'
import {compareOperation,extract} from '../src/precision.js'
import {verifyFailurePaths} from '../src/precision-failure.js'
import {certifyExternal,validateExternal} from '../src/precision-proof.js'
import {characterizeRecovery,qualify} from '../src/precision-quality.js'

// This local source is executed only by the isolated process recorder.
// The exceptional path invokes its own cleanup if the failed claim took
// effect. The portable worker never has a release action.
const program=`
import json
import subprocess

def send(*args):
    return subprocess.run(["benchctl", *args], capture_output=True, check=True, text=True).stdout

def release(name, old):
    send("transfer", name, old)

def loan(topo, request):
    name, ticket = request["name"], request["ticket"]
    old = json.loads(send("slot", name))
    if old != {"id":name, "holder":"free"}:
        raise RuntimeError("not available")
    try:
        send("transfer", name, ticket)
    except subprocess.CalledProcessError:
        state = json.loads(send("slot", name))
        if state == {"id":name, "holder":ticket}:
            release(name, old["holder"])
        raise
    try:
        return json.loads(send("print", name))
    finally:
        release(name, old["holder"])
`
const flow=`
import json
def run(topo,request,act):
    name = request["name"]
    old = json.loads(act("baseline"))
    if old != {"id":name, "holder":"free"}:
        raise RuntimeError("not available")
    response = act("acquire",previous=old["holder"])
    if response["exit_code"]:
        json.loads(act("failed"))
        raise ConnectionError("claim failed")
    return json.loads(act("display"))
`
const topo={deployment:'集中式',node:'peer'}
const action=(name,command,after,props={})=>({name,target:'topo.node',command,max:1,after:[after],effect:'query',...props})
function candidate(){
  const plan=compileFlow({flow,actions:[
    action('baseline','benchctl slot {request.name}','start'),
    action('acquire','benchctl transfer {request.name} {request.ticket}','baseline',{
      effect:'change',raw:true,undo:'benchctl transfer {request.name} {previous}',
      baseline:'baseline',claim:{old:'previous'},
      state:{mode:'json',identity:['id'],instance:'holder',after:'{"id":"{request.name}","holder":"{request.ticket}"}'}
    }),
    action('failed','benchctl slot {request.name}','acquire',{failureOf:'acquire'}),
    action('display','benchctl print {request.name}','acquire',{finish:true})
  ]},topo.deployment)
  plan.steps[1].undo.ack={mode:'ignore'}
  return plan
}
const binding={process:true,target:['$topo','node'],cleanupFrames:['release']}
const entry='bank.loan',boundary='subprocess.Popen'
const effects=['query','change','query']
function vectors(name,ticket){
  const request={name,ticket}
  const record=holder=>JSON.stringify({id:name,holder})
  const before=record('free'),after=record(ticket),refused={exit_code:6,stdout:'',stderr:'retry'}
  return [
    {id:'ok'+name,replies:[before,'','{"remaining":4}','']},
    {id:'active'+name,replies:[before,refused,after,'']},
    {id:'other'+name,replies:[before,refused,record('other')]},
    {id:'none'+name,replies:[before,refused,before]}
  ].map(row=>({...row,request,topo,_binding:binding}))
}
async function original(t){
  const dir=await mkdtemp(join(tmpdir(),'verify-failure-'))
  t.after(()=>rm(dir,{recursive:true,force:true}))
  const file='bank.py'
  await writeFile(join(dir,file),program)
  const capture=async questions=>{
    const reference=await extract(questions,undefined,fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url)),
      ['--project',dir,'--entry',entry,'--boundary',boundary,'--vectors','-'])
    validateExternal(reference.samples,dir)
    return reference
  }
  const reference=await capture([...vectors('first','a'),vectors('second','b')[0]])
  const analysis={entry,boundary,files:reference.samples[0].files,agent:{required:[file],evidence:'external/1'}}
  return {reference,analysis,capture,file,dir,plan:candidate(),compare:compareOperation}
}

test('rejected source call needs paired ownership evidence and exact host replay',async t=>{
  const context=await original(t)
  const {reference,analysis,plan}=context
  const results=await compareOperation(plan,analysis,reference)
  assert.deepEqual(results.slice(1,4).map(r=>[r.failureRead.state,r.recovery,r.outcome]),[
    ['owned',1,'transport'],['foreign',0,'transport'],['before',0,'transport']])
  const rows=await verifyFailurePaths(context)
  assert.equal(rows.length,2)
  const missing={...reference,samples:reference.samples.slice(0,2)}
  await assert.rejects(verifyFailurePaths({...context,reference:missing}),/missing paired/)
  await assert.rejects(verifyFailurePaths({...context,challenges:reference.samples.slice(1,3),
    answer:{challenges:[{effects},{effects:['query','change','change']}]}}),/independent effects/)
  await assert.rejects(verifyFailurePaths({...context,challenges:reference.samples.slice(1,3),
    answer:{challenges:[{effects},{effects}]},original:rows}),/distinct instance/)
  await assert.rejects(verifyFailurePaths({...context,required:[reference.samples[0].id]}),/unverified context/)
  for(const changed of [
    copy=>{copy.steps[1].state.after='{"id":"{request.name}","holder":"active"}'},
    copy=>{copy.flow=copy.flow.replace('json.loads(act("failed"))','pass')},
    copy=>{copy.steps[2].command='benchctl print {request.name}'},
    copy=>{copy.flow=copy.flow.replace('raise ConnectionError','raise ValueError')},
  ]){
    const copy=structuredClone(plan)
    changed(copy)
    await assert.rejects(compareOperation(copy,analysis,reference),/迁移结果不一致/)
  }
  const forged=structuredClone(reference)
  const wrong=forged.samples[2]
  wrong.calls.push(forged.samples[1].calls.at(-1))
  wrong.phases.push('cleanup')
  wrong.replies.push('')
  await assert.rejects(compareOperation(plan,analysis,forged),/迁移结果不一致/)
})

test('ordinary actions cannot hide behind exception-only coverage',()=>{
  for(const change of [
    plan=>{plan.steps[2].finish=true},
    plan=>{plan.steps[2].max=2},
    plan=>{plan.steps[2].effect='task'},
    plan=>{plan.steps[3].after.push('failed')},
    plan=>{plan.steps[1].undo.skipOnExit=[6]},
    plan=>{delete plan.steps[1].state.instance},
    plan=>{delete plan.steps[1].raw}
  ]){
    const plan=candidate()
    change(plan)
    assert.throws(()=>inspectOperation(plan))
  }
})

test('qualification verifies original, sealed failures, fault injection, and mutation controls',async t=>{
  const context=await original(t)
  const {file,dir,reference,plan,capture,analysis}=context
  const source={files:new Map([[file,program.length]]),
    confirm:async()=>assert.equal(await readFile(join(dir,file),'utf8'),program),
    chunk:async()=>({data:program,bytesRead:program.length})}
  const audit={suites:[],blind:{lock:'test commitment'},reviews:[{tools:[{tool:'read',status:'completed',file}]}]}
  const documentation={file,excerpt:'send("transfer", name, ticket)',reason:'Fixed transfer and restore input positions and identical resource.'}
  const [sample,active,foreign]=vectors('third','c')
  const answer={entry,terminal:boundary,selectors:[],sample,boundary:binding,risks:[],
    effects,effectEvidence:'read baseline, transfer ownership, print remaining quota',
    safety:{...documentation,fixedEffects:true,completeEffects:true},
    postStates:[{...documentation,at:1,baseline:0,stdout:active.replies[2]}],
    challenges:[active,foreign].map(row=>({...row,effects,reason:'distinguish applied and foreign'}))}
  const recoveryProbes=await characterizeRecovery(plan,analysis,reference,capture)
  await certifyExternal({...context,audit})
  const quality=await qualify({...context,source,recoveryProbes,checks:[],audit,review:fn=>fn(answer)})
  assert.equal(quality.approved,true)
  assert.equal(quality.checks.find(c=>c.name==='异常路径复核').passed,2)
  assert.equal(quality.checks.find(c=>c.name==='动作覆盖').passed,4)
  for(const kind of ['missing-failure-query','missing-conditional-cleanup','spurious-conditional-cleanup'])
    assert.ok(audit.mutations.some(c=>c.kind===kind&&c.detected&&c.source==='independent'))
  for(const state of ['before','owned'])
    assert.ok(audit.writeFaults.some(f=>f.hidden&&f.comparison.failureRead?.state===state))
})

test('gateway can replay one signed query only, and Python cannot claim success or issue other calls',async()=>{
  const {request,replies}=vectors('local','mine')[1]
  async function simulate(flowChange,patch){
    const plan=candidate()
    plan.flow=flowChange??plan.flow
    const routes=[]
    const receipt=(item,command_id,stdout,exit_code=0)=>({...item,command_id,stdout,exit_code,
      success:!exit_code,stderr:'',timed_out:false,blocked:false})
    const gateway=async(route,body)=>{
      routes.push(route)
      if(route==='/status')return {phase:'probe_readonly',registered_cleanups_count:0,semantic_receipts:1,
        state_receipts:1,observation_receipts:1,failure_probe_receipts:1,exclusive_targets:['peer'],nodes:{peer:{has_ssh:true}}}
      if(route==='/exec')return receipt(body,'a',replies[0])
      if(route==='/exec-with-cleanup'){
        assert.equal(body.failure_probe,true)
        const read=receipt({target:body.target,command:body.undo.guard.probe},'c',replies[2])
        return {...receipt(body,'b','',6),cleanup_count:1,state:'owned',failure_probe:{...read,...patch}}
      }
      if(route==='/run-cleanups')return {ok:true,status:'ok',steps:[{ok:true,guarded:true}]}
      throw Error('unexpected route')
    }
    let error
    try{await runGatewayOperation(plan,{approve:operationDigest(plan),topo,request,gateway})}
    catch(e){error=e}
    assert.ok(error)
    assert.deepEqual(routes,['/status','/exec','/exec-with-cleanup','/run-cleanups'])
    return error
  }
  assert.equal((await simulate()).outcome,'transport')
  assert.equal((await simulate(flow.replace('raise ConnectionError("claim failed")','return {}'))).outcome,'policy')
  assert.equal((await simulate(flow.replace('act("failed")','act("display")'))).outcome,'policy')
  assert.match((await simulate(null,{target:'someone_else'})).message,/命令或回执无效/)
  assert.match((await simulate(null,{stdout_truncated:true})).message,/命令或回执无效/)
  assert.match((await simulate(null,{exit_code:1,success:false})).message,/命令或回执无效/)
  assert.match((await simulate(null,{stderr:'incomplete'})).message,/诊断信息/)
  assert.match((await simulate(null,{command_id:'b'})).message,/回执重复/)
})
