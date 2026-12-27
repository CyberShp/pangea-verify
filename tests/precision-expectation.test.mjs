import test from 'node:test'
import assert from 'node:assert/strict'
import { inspectOperation, operationDigest, runGatewayOperation, runOperation } from '../src/precise-runtime.js'

function scenario() {
  const target=['topo','node']
  const send=builder=>({op:'send',target,builder})
  const write=(key,value)=>({
    ...send(['format','table create name=', ['request',key]]),
    undo:{...send(['format','table delete name=', ['request',key]]),ack:{mode:'exact',value}},
  })
  const plan={
    format:'pangea.precise/2',deployment:'集中式',
    steps:[
      send('table show'),
      {op:'parse',parser:['strip',['ref',0]]},
      {op:'check',test:['eq',['ref',1],'ready']},
      write('first',['format',['topo','prefix'],':',['ref',1],':',['request','tag']]),
      write('second',['format','done:',['strip',['ref',3]]]),
      send('table query'),
      {op:'check',test:['eq',['ref',5],'done']},
    ],
    outputs:{state:['ref',5]},
  }
  const topo={node:'server',deployment:'集中式',prefix:'ack'}
  const request={first:'one',second:'two',tag:'release'}
  return {plan,topo,request}
}

test('recovery expectations are visible, use prior results, and reach the gateway only as text',async()=>{
  const {plan,topo,request}=scenario()
  const info=inspectOperation(plan)
  assert.ok(info.inputs.includes('request.tag'))
  assert.ok(info.inputs.includes('topo.prefix'))
  assert.ok(info.lines[3].includes('{topo.prefix}:{#2}:{request.tag}'))
  const answers=['ready\n','12\n','ok','done'],rules=[]
  const gateway=async(route,payload)=>{
    if(route==='/status')return {phase:'probe_readonly',registered_cleanups_count:0,nodes:{server:{has_ssh:true}}}
    if(route==='/run-cleanups')return {ok:true,status:'ok',steps:rules.map(()=>({ok:true,ack_matches:true}))}
    if(route==='/exec-with-cleanup')rules.push(payload.undo.ack)
    return {...payload,command_id:'cmd-'+answers.length,success:true,exit_code:0,stdout:answers.shift(),cleanup_count:rules.length}
  }
  plan.steps[4].undo.ack.mode='trim'
  await runGatewayOperation(plan,{topo,request,approve:operationDigest(plan),gateway})
  assert.deepEqual(rules,[{mode:'exact',value:'ack:ready:release'},{mode:'trim',value:'done:12'}])
})

test('expressions reject future or self references, unknown modes and unexpected fields',()=>{
  for(const ack of [
    {mode:'trim',value:['ref',3]}, {mode:'exact',value:['format','a',['ref',5]]},
    {mode:'ignore',value:['request','tag']},{mode:'regexp',value:['ref',1]},
    {mode:'trim',extra:true,value:['ref',1]},{mode:'trim',value:['unknown',1]},
  ]){
    const {plan}=scenario()
    plan.steps[3].undo.ack=ack
    assert.throws(()=>inspectOperation(plan))
  }
})

test('preflight validates all referenced inputs and independent expectations without changing resource identity',async()=>{
  for(const change of [
    ({request})=>delete request.tag,
    ({topo})=>delete topo.prefix,
    ({plan})=>plan.steps[4].undo.ack.value=['format','bad\nline'],
    ({plan})=>plan.steps[4].undo.ack.value=['int','42'],
    ({request})=>request.second=request.first,
  ]){
    const data=scenario()
    change(data)
    let calls=0
    await assert.rejects(runOperation(data.plan,{...data,transport:{send(){calls++}}}))
    assert.equal(calls,0)
  }
})

test('a non-string expectation from a previous reply prevents only the next write and preserves earlier recovery',async()=>{
  const data=scenario()
  data.plan.steps[4].undo.ack.value=['json',['ref',3]]
  const calls=[]
  const transport={
    send:async item=>{calls.push(item.command);return {stdout:'ready'}},
    write:async(item,undo)=>{calls.push(item.command,undo.ack.value);return {stdout:'{"value":"bad"}'}},
    cleanup:async()=>calls.push('cleanup'),
  }
  await assert.rejects(runOperation(data.plan,{...data,transport}),/恢复回显规则无效/)
  assert.deepEqual(calls,['table show','table create name=one','ack:ready:release','cleanup'])
})
