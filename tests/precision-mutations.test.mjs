import { test } from 'node:test'
import assert from 'node:assert/strict'
import { compileFlow } from '../src/precision-flow.js'
import { mutationGate } from '../src/precision-mutations.js'
import { compareOperation } from '../src/precision.js'

const deployment='集中式'
const topo={deployment,host:'h'}
const analysis={entry:'demo.main',boundary:'demo.emit',files:{'demo.py':'source'}}
const target=['topo','host']
const send=(verb)=>({op:'send',target,builder:['format','meter '+verb+' ',['request','label']]})
const check=(i,value)=>({op:'check',test:['eq',['ref',i],value]})
const call=command=>({target:'h',command})
function scenario(write=false){
  const plan={format:'pangea.precise/2',deployment,steps:[
    {...send('read'),...(!write?{effect:'query'}:{})},check(0,'free'),
    ...(write?[{...send('create'),undo:send('remove')},send('status'),check(3,'ready')]:[])
  ],outputs:{state:['ref',write?3:0]}}
  function sample(id,label,ok){
    const calls=[call('meter read '+label)]
    const replies=[ok?'free':'busy']
    const phases=['worker']
    if(ok&&write){
      calls.push(call('meter create '+label),call('meter status '+label),call('meter remove '+label))
      phases.push('worker','worker','cleanup')
      replies.push('done','ready','removed')
    }
    return {id,topo,request:{label},calls,replies,phases,files:analysis.files,
      outcome:ok?'ok':'condition',result:ok?{state:write?'ready':'free'}:null}
  }
  const reference={...analysis,samples:[sample('initial','n1',true),sample('rejected','n1',false)]}
  const audit={review:{trial:sample('external','n2',true)},suites:[{hidden:true,samples:[sample('cut','n2',false)]}]}
  return {plan,reference,audit,analysis,compare:compareOperation}
}

test('mutations replay the executable against unchanged external controls and discriminate each fault',async()=>{
  const input=scenario(true)
  const {plan,reference,audit}=input
  const original=structuredClone({plan,reference,review:audit.review,suites:audit.suites})
  const count=await mutationGate(input)
  const rows=audit.mutations
  assert.equal(count,rows.length)
  assert.ok(rows.every(r=>r.detected&&r.differences.length))
  assert.deepEqual({plan,reference,review:audit.review,suites:audit.suites},original)
  const faults=Object.fromEntries(rows.map(r=>[r.kind,r]))
  assert.equal(faults['wrong-return'].mode,'candidate')
  assert.equal(faults['wrong-return'].sample,'external')
  assert.equal(faults['wrong-exception'].sample,'cut')
  assert.deepEqual(faults['missing-cleanup'].differences,['phase','target/command/order'])
  for(const kind of ['wrong-target','missing-program','missing-argument','wrong-order'])
    assert.deepEqual(faults[kind].differences,['target/command/order'])
})

test('independent failure or comparator outage is not a detected mutation',async()=>{
  const input=scenario()
  input.audit.review.trial.files={'demo.py':'changed'}
  await assert.rejects(mutationGate(input),/依赖已改变/)
  assert.deepEqual(input.audit.mutations,[])
  const failed=scenario()
  failed.compare=(candidate,...args)=>{
    if(candidate!==failed.plan)throw Error('worker outage')
    return compareOperation(candidate,...args)
  }
  await assert.rejects(mutationGate(failed),/worker outage/)
  assert.equal(failed.audit.mutations.at(-1).detected,false)
})

test('an ignored wrong target blocks approval even if other command differences are caught',async()=>{
  const input=scenario()
  input.compare=(plan,analysis,reference,options)=>compareOperation(plan,analysis,reference,{
    ...options,mutate:observed=>{
      const change=options.mutate?.(observed)
      observed.calls[0].target='h'
      return change
    }
  })
  await assert.rejects(mutationGate(input),/Undetected migration mutation: wrong-target/)
  assert.equal(input.audit.mutations.at(-1).detected,false)
})

test('read-only operations use the frozen original rejection if there is no hidden rejection',async()=>{
  const input=scenario()
  input.audit.suites[0].samples=[structuredClone(input.audit.review.trial)]
  await mutationGate(input)
  const rows=input.audit.mutations
  assert.equal(rows.find(r=>r.kind==='wrong-exception').source,'original')
  assert.equal(rows.some(r=>r.kind==='missing-cleanup'||r.kind==='wrong-order'),false)
})

test('a command pinned to a successful author input passes that control but fails on the independent request',async()=>{
  const input=scenario()
  const seen=[]
  input.compare=(plan,analysis,reference,options)=>{
    if(plan.steps[0].builder==='meter read n1')seen.push(reference.samples[0].id)
    return compareOperation(plan,analysis,reference,options)
  }
  await mutationGate(input)
  assert.deepEqual(seen,['initial','external'])
  const pinned=input.audit.mutations.find(r=>r.kind==='frozen-command')
  assert.equal(pinned.passedControl,'initial')
  assert.equal(pinned.mode,'candidate')
  assert.deepEqual(pinned.differences,['target/command/order'])
})

test('a sealed precheck rejection without cleanup is tested separately from the completed write',async()=>{
  const input=scenario(true)
  const {audit}=input
  const refusal={...audit.suites[0].samples[0],id:'independent-refusal'}
  audit.challenges={original:[audit.review.trial,refusal]}
  assert.deepEqual(refusal.phases,['worker'])
  await mutationGate(input)
  assert.equal(audit.mutations.find(r=>r.kind==='wrong-exception').sample,'independent-refusal')
  assert.equal(audit.mutations.find(r=>r.kind==='missing-cleanup').sample,'external')
})

test('the isolated Python flow is rerun with an altered return and intact quoted argument',async()=>{
  const input=scenario()
  input.plan=compileFlow({
    flow:'def run(topo, request, act):\n    state = act("query")\n    assert state == "free"\n    return {"state": state}',
    actions:[{name:'query',target:'topo.host',argv:['meter','read','{request.label}'],
      params:{'request.label':{type:'text'}},after:['start'],finish:true,max:1,effect:'query'}]
  },deployment)
  for(const s of [input.audit.review.trial,...input.audit.suites[0].samples]){
    s.request.label='n 2'
    s.calls[0].command="meter read 'n 2'"
  }
  const commands=[]
  input.compare=(plan,analysis,reference,options)=>compareOperation(plan,analysis,reference,{
    ...options,mutate:observed=>{
      const change=options.mutate?.(observed)
      commands.push(observed.calls[0]?.command)
      return change
    }
  })
  await mutationGate(input)
  assert.ok(commands.includes('meter read'))
  assert.ok(commands.includes("read 'n 2'"))
  assert.deepEqual(input.audit.mutations.find(r=>r.mode==='candidate').differences,['result'])
})
