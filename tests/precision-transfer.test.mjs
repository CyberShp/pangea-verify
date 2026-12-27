import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,realpath,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {learnPrecision} from '../src/precision.js'
import {inspectOperation,runOperation} from '../src/precise-runtime.js'

const topo={deployment:'集中式',host:'local'}
async function transfer(t,{risk=false,wrong=false,cleanup=false}={}) {
  const project=await realpath(await mkdtemp(path.join(tmpdir(),'migration-')))
  t.after(()=>rm(project,{recursive:true,force:true}))
  const file='publish.py'
  const call='subprocess.check_output(["dispatch", "put", item],text=True).strip()'
  const native=cleanup?'    try:\n        return '+call+'\n    finally:\n        release(item)\n':'    return '+call+'\n'
  await writeFile(path.join(project,file),'import subprocess\ndef release(item):\n    subprocess.check_call(["dispatch","drop",item])\ndef deliver(item):\n'+native)
  const entry='publish.deliver'
  const boundary={process:true,target:['$topo','host'],invoke:{args:[{$path:['$request','item']}]},
    ...(cleanup?{cleanupFrames:['release']}:{})}
  const sample=(item,v)=>({id:item,request:{item},replies:[v,...(cleanup?['']:[])]})
  const bad={stdout:'',stderr:'unavailable',exit_code:5}
  const proposal={action:'submit',entry,boundary,guide:'发送指定条目并读取处理结果。',samples:[sample('north','first\n'),sample('south',' second'),sample('east',bad)],
    actions:[{name:'sendItem',target:'topo.host',effect:'change',offline:true,argv:['dispatch',wrong?'other':'put','{request.item}'],
      ...(cleanup?{undoArgv:['dispatch','drop','{request.item}']}:{}),max:1,after:['start'],finish:true}],
    flow:'def run(topo,request,act):\n    return {"value":act("sendItem").strip()}'}
  const reason='The source places a variable scalar after a fixed operation and the target provides no ownership API.'
  const review={entry,terminal:'subprocess.Popen',boundary,sample:sample('west',' third\n'),selectors:[],
    risks:risk?['missing argument']:[],executionLimits:['Persistent effects cannot be fully enumerated.'],
    challenges:[{...sample('far',bad),reason:'Rejected transfer reports a nonzero process exit.'}],
    effects:['change'],effectEvidence:reason,safety:{file,excerpt:'subprocess.check_output',reason,completeEffects:false,fixedEffects:false,rolesPreserved:true}}
  return learnPrecision({project,scripts:'.',topo,topic:'消息分发',trustedComparison:true},{turn:async({session,prompt})=>{
    const judge=session==='independent'||prompt.startsWith('Independent')
    return {protocol:'external/1',session:judge?'independent':'writer',
      tools:[{tool:'read',file,status:'completed'}],answer:JSON.stringify(judge?review:proposal)}
  }})
}
for(const cleanup of [true,false])test('unknown external effects, paired cleanup='+cleanup,async t=>{
  const result=await transfer(t,{cleanup})
  assert.equal(result.quality.approved,true,result.audit.error)
  assert.deepEqual(result.quality.migration,{version:1,access:'replay-only',effects:'unknown',roles:'preserved'})
  const plan=result.plan
  assert.throws(()=>inspectOperation({...plan,format:'pangea.precise/3'}))
  assert.throws(()=>inspectOperation({...plan,steps:plan.steps.map(({offline,...s})=>s)}))
  let sent=0
  await assert.rejects(()=>runOperation(plan,{topo,request:{item:'local'},transport:{send:async()=>{sent++}}}),/授权|模拟/)
  assert.equal(sent,0)
})
for(const key of ['wrong','risk'])test(key+' still blocks transfer',async t=>{
  let result
  try{result=await transfer(t,{[key]:true})}catch(error){
    assert.match(error.message,key==='wrong'?/Original action differs at 0/:/unresolved isolation/)
    return
  }
  assert.equal(result.quality.approved,false)
  assert.match(result.audit.error,/unresolved isolation/)
})

