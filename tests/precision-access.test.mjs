import test from 'node:test'
import assert from 'node:assert/strict'
import {snapshotHash} from '../src/precision-state.js'
import {mkdtemp,rm,readFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {randomBytes} from 'node:crypto'
import {startGatewaySession} from '../src/harness.js'
import {SshTransport} from '../src/transport-ssh.js'
import {operationDigest,runGatewayOperation,inspectOperation} from '../src/precise-runtime.js'
import {readJournal} from '../src/precision-journal.js'
import {PY_ABI} from '../src/precision-worker.js'

const deployment='集中式',topo={deployment,node:'lab'}
const plan={format:'pangea.precise/4',deployment,
  steps:[{op:'send',target:['topo','node'],builder:'vaultctl view',effect:'query'}],outputs:{status:['ref',0]}}
const digest=operationDigest(plan)
const replay={digest,targets:['lab']}
const liveQuery=({phase,subject,command})=>phase==='admit'?
  {binding:subject.binding,mode:'query',readOnly:true,expiresAt:Date.now()+60000}:command==='vaultctl view'
const resolvedTopology={id:'room',nodes:{lab:{id:'lab',ssh:{ip:'127.0.0.1',port:22334,username:'demo'}}}}
async function setup(t,opts={},answer=()=> 'ok'){
  const root=await mkdtemp(path.join(tmpdir(),'precision-permit-'))
  const commands=[]
  const recoveryKey=randomBytes(32)
  let session
  t.after(async()=>{
    await session?.close()
    await rm(root,{force:true,recursive:true})
  })
  t.mock.method(SshTransport.prototype,'exec',async(target,cmd)=>{
    commands.push(cmd)
    const out=answer(cmd)
    return typeof out==='string'?{success:true,exit_code:0,stdout:out,stderr:''}:out
  })
  const config={recoveryKey,resolvedTopology,transcriptPath:path.join(root,'wire.jsonl'),...opts}
  session=await startGatewaySession(config)
  const gateway=async(route,body={})=>{
    const reply=await fetch(session.gatewayUrl+route,{method:'POST',
      headers:{Authorization:'Bearer '+session.token},body:JSON.stringify(body)})
    const data=await reply.json()
    if(!reply.ok)throw new Error(data.error)
    return data
  }
  const call=(p=plan,request={})=>runGatewayOperation(p,{gateway,topo,approve:operationDigest(p),request})
  return {root,session,config,commands,gateway,call}
}

test('migration digest approval cannot open an ordinary gateway',async t=>{
  const {call,commands}=await setup(t)
  await assert.rejects(call(),/迁移证明/)
  assert.deepEqual(commands,[])
})
test('host recomputes a single admitted plan and denies raw commands, legacy and reuse',async t=>{
  const events=[]
  const {call,gateway,commands}=await setup(t,{authorizePrecision:event=>{
    events.push(event)
    return liveQuery(event)
  }})
  await assert.rejects(gateway('/exec',{target:'lab',command:'vaultctl view',effect:'query'}),/专用会话/)
  await assert.rejects(call({...plan,format:'pangea.precise/2'}))
  assert.deepEqual(commands,[])
  assert.deepEqual((await call()).result,{status:'ok'})
  await assert.rejects(call(),/已消费/)
  assert.deepEqual(commands,['vaultctl view'])
  assert.deepEqual(events.map(e=>e.phase),['admit','query'])
  assert.equal(events[0].subject.operation,digest)
  assert.deepEqual(events[0].subject.targets,['lab'])
  assert.equal(events[0].subject.binding,events[1].subject.binding)
})
for(const [name,override] of [
  ['expired',()=>({expiresAt:Date.now()-100})],
  ['different binding',()=>({binding:'x'})],
  ['wrong capability',()=>({mode:'isolated'})],
  ['revoked at send',()=>({})],
])test('zero commands when '+name,async t=>{
  const {call,commands}=await setup(t,{authorizePrecision:e=>e.phase==='admit'?{...liveQuery(e),...override()}:false})
  await assert.rejects(call())
  assert.deepEqual(commands,[])
})
test('replay requires exact digest and a loopback-only host with no jump or HTTP',async t=>{
  const {call,commands}=await setup(t,{precisionReplay:replay})
  await assert.rejects(call({...plan,outputs:{different:['ref',0]}}),/不匹配/)
  assert.deepEqual((await call()).result,{status:'ok'})
  assert.deepEqual(commands,['vaultctl view'])
})
for(const edit of [{jump_via:'proxy'},{http:{}},{ssh:{ip:'192.0.2.1',port:22334}}]){
  test('non-local replay topology is denied '+Object.keys(edit)[0],async t=>{
    const other=structuredClone(resolvedTopology)
    Object.assign(other.nodes.lab,edit)
    await assert.rejects(setup(t,{precisionReplay:replay,resolvedTopology:other}),/回环/)
  })
}
const action={op:'send',target:'topo.node',max:1}
const mutation={format:plan.format,deployment,abi:PY_ABI,
  flow:"def run(topo,request,act):\n    act('scan', key='z')\n    act('acquire', key='z')\n    return {}",
  steps:[
    {...action,name:'scan',effect:'query',command:'vaultctl peek {key}',after:['start']},
    {...action,name:'acquire',effect:'change',command:'vaultctl take {key}',after:['scan'],finish:true,
      baseline:'scan',claim:{absentText:['free']},state:{after:'mine',watch:[]},
      undo:{command:'vaultctl release {key}',ack:{mode:'trim',value:'done'}}}
  ]}
const lease=({phase,subject})=>['admit','resume'].includes(phase)?
  {binding:subject.binding,mode:'isolated',leaseId:'owner-1',exclusive:true,expiresAt:Date.now()+60000}:true
test('host requires exclusive, recoverable writes and rejects unbound shared instances',async t=>{
  const {call,commands}=await setup(t,{exclusiveTargets:['lab'],authorizePrecision:e=>({...lease(e),mode:'guarded'})})
  await assert.rejects(call(mutation),/实例/)
  assert.deepEqual(commands,[])
})
test('delayed apply and delayed restore recheck the baseline without retrying writes',async t=>{
  let state='free',ticks=0,desired
  const phases=[]
  const {call,commands,config,root,session}=await setup(t,{
    exclusiveTargets:['lab'],recoveryPoll:{attempts:3,intervalMs:1},
    authorizePrecision:e=>{phases.push(e.phase);return lease(e)}
  },cmd=>{
    if(cmd==='vaultctl peek z'){
      if(++ticks===2&&desired)state=desired
      return state
    }
    ticks=0
    desired=cmd==='vaultctl take z'?'mine':'free'
    return 'done'
  })
  assert.equal((await call(mutation)).digest,operationDigest(mutation))
  assert.equal(state,'free')
  assert.equal(commands.filter(c=>c==='vaultctl take z').length,1)
  assert.equal(commands.filter(c=>c==='vaultctl release z').length,1)
  assert.deepEqual(phases,['admit','query','observe','change','observe','observe','observe','cleanup','observe','observe'])
  const journal=await readJournal(root,session.sessionId,config.recoveryKey)
  assert.equal(journal.version,3)
  assert.equal(journal.permit.leaseId,'owner-1')
  assert.equal(journal.permit.subject.operation,operationDigest(mutation))
})
test('offline-only write is never elevated even by a permissive host',async t=>{
  const offline={...mutation,steps:[mutation.steps[0],
    {...action,effect:'change',name:'acquire',command:'vaultctl take {key}',after:['scan'],finish:true,offline:true}]}
  assert.equal(inspectOperation(offline).replayOnly,true)
  const {call,commands}=await setup(t,{exclusiveTargets:['lab'],authorizePrecision:lease})
  await assert.rejects(call(offline),/仅供隔离复演/)
  assert.deepEqual(commands,[])
})


test('a refused undo needs the original owner and fresh observation after takeover',async t=>{
  let state='free'
  const {call,commands,session,config,root}=await setup(t,{
    exclusiveTargets:['lab'],authorizePrecision:e=>e.phase==='cleanup'?false:lease(e)
  },cmd=>{
    if(cmd==='vaultctl peek z')return state
    state=cmd==='vaultctl take z'?'mine':'free'
    return 'done'
  })
  await assert.rejects(call(mutation))
  assert.equal(state,'mine')
  const {sessionId}=session
  await session.close()
  const takeover=await readJournal(root,sessionId,config.recoveryKey)
  assert.equal(takeover.complete,false)
  const restart={...config,sessionId,takeover}
  await assert.rejects(startGatewaySession({...restart,authorizePrecision:undefined}),/重新授权/)
  await assert.rejects(startGatewaySession({...restart,authorizePrecision:event=>({...lease(event),leaseId:'changed'})}),/已更换/)
  const next=await startGatewaySession({...restart,authorizePrecision:lease})
  try{
    const report=await next.resume(operationDigest(mutation))
    assert.equal(report.status,'ok')
    assert.equal(state,'free')
    assert.deepEqual(commands.slice(-3),['vaultctl peek z','vaultctl release z','vaultctl peek z'])
    assert.equal(commands.filter(c=>c==='vaultctl release z').length,1)
  }finally{
    await next.close()
  }
})
test('an unresolved write stays quarantined after the final poll, even with successful exit',async t=>{
  const {call,commands,session,config,root}=await setup(t,{
    exclusiveTargets:['lab'],authorizePrecision:lease,recoveryPoll:{attempts:2,intervalMs:0}
  },cmd=>cmd==='vaultctl peek z'?'free':'done')
  await assert.rejects(call(mutation))
  await session.close()
  assert.equal(commands.filter(c=>c==='vaultctl take z').length,1)
  assert.equal(commands.includes('vaultctl release z'),false)
  const journal=await readJournal(root,session.sessionId,config.recoveryKey)
  assert.equal(journal.complete,false)
  assert.equal(journal.entries[0].step.state,'unknown')
  assert.equal(journal.entries[0].checks.filter(c=>c.when==='post').length,2)
})
for(const clean of [false,true])test('loopback replay preserves offline operation, native cleanup='+clean,async t=>{
  const step=mutation.steps[1]
  const offline={...mutation,steps:[mutation.steps[0],{
    ...action,name:step.name,command:step.command,effect:'change',after:['scan'],finish:true,offline:true,
    ...(clean?{undo:step.undo}:{}),
  }]}
  const {call,commands}=await setup(t,{precisionReplay:{digest:operationDigest(offline),targets:['lab']}},()=> 'done')
  assert.deepEqual((await call(offline)).result,{})
  assert.deepEqual(commands,['vaultctl peek z','vaultctl take z',...(clean?['vaultctl release z']:[])])
})


for(const requested of [false,true])test('only delivered exception probes get a receipt link, requested='+requested,async t=>{
  const {gateway,config}=await setup(t,{exclusiveTargets:['lab']},cmd=>cmd==='vaultctl take z'?
    {success:false,exit_code:3,stdout:'',stderr:''}:'free')
  const guard={version:1,resource:'z',probe:'vaultctl peek z',
    before:snapshotHash({exit_code:0,stdout:'free'}),after:'mine',mode:'trim',settleMs:0,watch:[],dependsOn:[],digest}
  const result=await gateway('/exec-with-cleanup',{target:'lab',command:'vaultctl take z',failure_probe:requested,
    expected_count:0,undo:{target:'lab',command:'vaultctl release z',guard,ack:{mode:'trim',value:'done'}}})
  const rows=(await readFile(config.transcriptPath,'utf8')).trim().split('\n').map(line=>JSON.parse(line))
  const links=rows.filter(r=>r.delivered_after_failure)
  assert.equal(links.length,requested?1:0)
  if(requested){
    assert.equal(links[0].phase,'observe')
    assert.equal(links[0].command_id,result.failure_probe.command_id)
    assert.equal(links[0].delivered_after_failure,result.command_id)
  }else assert.equal(result.failure_probe,undefined)
})


test('dedicated simulator never gives the client raw access, including after a successful plan',async t=>{
  const {gateway,call,commands}=await setup(t,{precisionReplay:replay})
  const extra=()=>gateway('/exec',{target:'lab',command:'echo OUTSIDE_PLAN'})
  await assert.rejects(extra())
  const result=await call()
  assert.deepEqual(result.result,{status:'ok'})
  try { await extra() } catch {}
  assert.deepEqual(commands,['vaultctl view'])
  await assert.rejects(gateway('/precision/replay',{plan,approve:digest,topo,request:{}}))
  await assert.rejects(call())
  await assert.rejects(gateway('/register-cleanup',{items:[{target:'lab',command:'echo CLEANUP'}]}))
  await assert.rejects(gateway('/run-cleanups'))
})

