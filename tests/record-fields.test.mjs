import test from 'node:test'
import assert from 'node:assert/strict'
import {compileCandidate} from '../src/precision-agent.js'
import {inspectOperation,runGatewayOperation,runOperation,operationDigest,runHostedOperation} from '../src/precise-runtime.js'
import {rehearseOperation,describeRehearsal} from '../src/precision-rehearsal.js'
import {trackedFields,checkVariation} from '../src/precision-transcript.js'
import {observedSteps} from '../src/precision-quality.js'
import {typedValue} from '../src/precision-argv.js'

const topo={deployment:'分布式',server:'blue',alternate:'red'}
const rec={cwd:'.',stdin:'inherit',stdout:'pipe',stderr:'pipe'}
const query={name:'emit',target:'topo.server',effect:'query',argv:['combine','--','{request.parts}','tail'],
  record:rec,max:1,after:['start'],finish:true,params:{'request.parts':{type:'spread',min:0,max:6}}}
const change={name:'allocate',target:'topo.server',effect:'change',offline:true,
  argv:['catalogue','reserve','{request.slot}'],record:rec,max:2,after:['start','allocate'],raw:true}
const consumer={name:'visit',target:'topo.server',effect:'query',argv:['catalogue','inspect','{key}'],
  record:rec,max:1,after:['allocate'],finish:true,params:{key:{type:'resource',from:'allocate',field:'id'}}}
const make=(actions,flow='def run(topo,request,act):\n    return {"s":act("emit")}',extra={})=>
  compileCandidate({actions,flow,boundary:{process:true,target:['$topo','server']},channel:'transcript',...extra},topo.deployment,true)
const flow=`import json
def run(topo,request,act):
    result=act("allocate")
    key=json.loads(result["stdout"])["id"]
    return {"s":act("visit",key=key)}`
const reply=(pending,stdout,exit_code=0,stderr='')=>({token:pending.token,reply:{stdout,exit_code,stderr}})
const turn=(plan,request,answers=[])=>rehearseOperation(plan,{topo,request,answers})

test('original positional vectors preserve whitespace, empty input, order, duplicates and exact count',async()=>{
  const plan=make([query])
  assert.equal(inspectOperation(plan).varyingFields,1)
  const meta=describeRehearsal(plan)
  assert.equal(meta.recordOnly,true)
  assert.equal(meta.fields.find(f=>f.name==='request.parts').type,'spread')
  const traces=[]
  for(const parts of [[],['first'],['last','区域 东','last'],["o'neil",'b,b']]){
    const request={parts}
    const first=await turn(plan,request)
    assert.equal(first.status,'waiting',first.message)
    assert.deepEqual(first.pending.process.argv,['combine','--',...parts,'tail'])
    const response=await turn(plan,request,[reply(first.pending,'echo')])
    assert.equal(response.result.s,'echo')
    const seen=[]
    await observedSteps(plan,{request,topo,calls:[{target:'blue',command:first.pending.command}],replies:['echo']},
      new Map(),(step,bindings)=>seen.push({step,bindings}))
    traces.push(seen)
  }
  assert.deepEqual(checkVariation(trackedFields(plan.steps),traces)[0].counts,[0,1,2,3])
  for(const incomplete of [[traces[0]],[traces[1],traces[2]],[traces[0],traces[1]]]){
    assert.throws(()=>checkVariation(trackedFields(plan.steps),incomplete))
  }
})

test('a spread may neither create switches nor fragment a token, bind standard input or promote to a host',async()=>{
  const t=query.params['request.parts']
  for(const value of [null,'one,two',{},['--exec'],['../bad'],['line\nbreak'],[5],['x',''],['ok','x;who'],new Array(1),Array(7).fill('x')]){
    assert.throws(()=>typedValue(t,value))
  }
  for(const delta of [{argv:['combine','item={request.parts}']},{argv:['combine','{request.parts}','{request.parts}']},
    {params:{'request.parts':{...t,max:65}}},{params:{'request.parts':{...t,min:-1}}}, {params:{'request.parts':{...t,from:'x'}}},
    {stdin:'{request.parts}',record:{...rec,stdin:'pipe'}},{argv:['combine','{parts}'],params:{parts:t}}]){
    assert.throws(()=>make([{...query,...delta}]))
  }
  const plan=make([query])
  const {channel,...downgraded}=structuredClone(plan)
  delete downgraded.steps[0].record
  assert.throws(()=>inspectOperation(downgraded),/spread/)
  const hits=[]
  const danger=x=>hits.push(x)
  const options={gateway:danger,admit:danger,topo,request:{parts:['a','b']},onSpawn:danger,
    precisionReplay:true,approve:operationDigest(plan),transport:{send:danger,simulated:true}}
  await assert.rejects(runGatewayOperation(plan,options))
  await assert.rejects(runHostedOperation({plan,...options},options))
  await assert.rejects(runOperation(plan,options))
  assert.deepEqual(hits,[])
})

test('one successful raw receipt can supply an inert field, with no ownership inference',async()=>{
  const plan=make([change,consumer],flow)
  assert.equal(inspectOperation(plan).varyingFields,1)
  const request={slot:'box'}
  const first=await turn(plan,request)
  const tx=reply(first.pending,'{"id":"blue-37"}')
  const second=await turn(plan,request,[tx])
  assert.equal(second.status,'waiting',second.message)
  assert.deepEqual(second.pending.process.argv,['catalogue','inspect','blue-37'])
  const ok=await turn(plan,request,[tx,reply(second.pending,'ready')])
  assert.deepEqual(ok.result,{s:'ready'})
  const traces=[]
  for(const id of ['blue-37','blue-38']){
    const seen=[]
    await observedSteps(plan,{topo,request,calls:['catalogue reserve box','catalogue inspect '+id].map(command=>({target:'blue',command})),
      replies:[JSON.stringify({id}),'ready']},new Map(),(step,bindings)=>seen.push({step,bindings}))
    traces.push(seen)
  }
  const fields=trackedFields(plan.steps)
  assert.equal(checkVariation(fields,traces)[0].kind,'receipt')
  assert.throws(()=>checkVariation(fields,[traces[0],traces[0]]))
  assert.throws(()=>make([change,{...consumer,target:'topo.alternate'}],flow))
  const {channel,...degraded}=structuredClone(plan)
  for(const s of degraded.steps)delete s.record
  assert.throws(()=>inspectOperation(degraded),/query/)
})

test('unsuccessful, incomplete, forged, ambiguous or stale receipts never produce another frame',async()=>{
  const request={slot:'box'}
  const plan=make([change,consumer],flow)
  for(const [out,code,err] of [['{"id":"a"}',1],['{"id":"a"}',0,'warning'],['{"id":"a","id":"b"}',0]]){
    const first=await turn(plan,request)
    const test=await turn(plan,request,[reply(first.pending,out,code,err)])
    assert.equal(test.status,'failed')
    assert.equal(test.pending,undefined)
    assert.match(test.message,/not supported by latest complete source/)
  }
  for(const variant of [flow.replace('key=key','key="wrong"'), flow.replace('    return','    act("allocate")\n    return')]){
    const op=make([change,consumer],variant)
    const start=await turn(op,request)
    const answers=[reply(start.pending,'{"id":"a"}')]
    let got=await turn(op,request,answers)
    if(got.status==='waiting'){
      assert.equal(got.pending.command,'catalogue reserve box')
      got=await turn(op,request,[...answers,reply(got.pending,'{"id":"b"}')])
    }
    assert.equal(got.status,'failed')
    assert.equal(got.pending,undefined)
    assert.match(got.message,/not supported by latest complete source/)
  }
})
