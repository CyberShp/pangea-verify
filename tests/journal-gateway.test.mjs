import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { generateKeyPairSync, randomBytes } from 'node:crypto'
import path from 'node:path'
import { tmpdir } from 'node:os'
import ssh2 from 'ssh2'
import { VerificationHarness, startGatewaySession } from '../src/harness.js'
import { snapshotHash } from '../src/precision-state.js'
import { operationDigest, runGatewayOperation } from '../src/precise-runtime.js'
import { PY_ABI } from '../src/precision-worker.js'

const {privateKey}=generateKeyPairSync('rsa',{
  modulusLength:2048,privateKeyEncoding:{type:'pkcs1',format:'pem'},
})
const digest='b'.repeat(64)
const host={exclusiveTargets:['lab'],recoveryKey:randomBytes(32)}
const target='lab'
const normal=(out,status=0)=>({out,status})

async function setup(t,handler,{gateway=true,opts=host}={}){
  const root=await mkdtemp(path.join(tmpdir(),'pv-journal-'))
  const commands=[]
  const clients=new Set()
  const server=new ssh2.Server({hostKeys:[privateKey]},client=>{
    clients.add(client)
    client.once('close',()=>clients.delete(client))
    client.on('authentication',auth=>auth.accept()).on('error',()=>{})
    client.on('ready',()=>client.on('session',accept=>{
      accept().on('exec',(open,_,{command})=>{
        const stream=open()
        commands.push(command)
        const r=command.startsWith('echo PANGEA_PREFLIGHT_OK')?
          normal('PANGEA_PREFLIGHT_OK'):handler(command)
        if(r===null)return
        if(r.out)stream.write(r.out)
        if(r.status!==undefined)stream.exit(r.status)
        stream.end()
      })
    }))
  })
  server.listen(0,'127.0.0.1')
  await once(server,'listening')
  const ssh={ip:'127.0.0.1',port:server.address().port,auth_kind:'password',username:'sample',password:'fixture'}
  const resolvedTopology={id:'isolated',name:'local',nodes:{lab:{id:'lab',ssh}}}
  const session=gateway?await startGatewaySession({...opts,resolvedTopology,transcriptPath:path.join(root,'wire.jsonl')}):null
  t.after(async()=>{
    await session?.close()
    for(const client of clients)client.end()
    await new Promise(resolve=>server.close(resolve))
    await rm(root,{recursive:true,force:true})
  })
  const post=async(route,body={},expected=200)=>{
    const reply=await fetch(session.gatewayUrl+route,{
      method:'POST',headers:{Authorization:'Bearer '+session.token,'Content-Type':'application/json'},body:JSON.stringify(body),
    })
    const data=await reply.json()
    assert.equal(reply.status,expected,JSON.stringify(data))
    return data
  }
  const put=(name='x',count=0,extra={},status=200)=>post('/exec-with-cleanup',payload(name,count,extra),status)
  const restore=()=>post('/run-cleanups')
  return {root,session,post,commands,put,restore,resolvedTopology}
}
function payload(name='x',count=0,extra={}){
  const guard={version:1,resource:name,probe:'sample '+name+' read',
    before:snapshotHash({exit_code:0,stdout:'free'}),after:'mine',mode:'trim',settleMs:0,watch:[],dependsOn:[],digest,...extra}
  return {target,command:'sample '+name+' add',expected_count:count,
    undo:{target,command:'sample '+name+' drop',guard,ack:{mode:'trim',value:'done'}}}
}

test('the worker cannot assert exclusivity, bypass the atomic registration, or arm a mutating observer',async t=>{
  const denied=await setup(t,()=>normal('free'),{opts:{}})
  await denied.post('/exec-with-cleanup',{...payload(),exclusiveTargets:['lab']},403)
  assert.deepEqual(denied.commands,[])
  const {put,post,commands}=await setup(t,()=>normal('free'))
  await post('/exec-with-cleanup',{...payload(),undo:{target,command:'example rollback'}},403)
  await post('/register-cleanup',{target,command:'example rollback'},403)
  await post('/exec',{target,command:'example free'},403)
  await put('x',0,{probe:'systemctl stop demo'},409)
  assert.deepEqual(commands,[])
})

test('state, not command status, determines whether the write had an effect',async t=>{
  const {put,restore,commands}=await setup(t,cmd=>cmd.endsWith(' read')?normal('free'):normal('declined',cmd.includes(' n ')?73:0))
  assert.equal((await put()).state,'before')
  assert.equal((await put('n',1)).state,'before')
  const report=await restore()
  assert.equal(report.status,'ok')
  assert.ok(report.steps.length===2&&report.steps.every(x=>x.skipped))
  assert.equal(commands.filter(c=>c.endsWith(' drop')).length,0)
})

test('uncertain dispatch and no visible change remains pending',async t=>{
  const {put,restore,commands}=await setup(t,cmd=>cmd.endsWith(' read')?normal('free'):{})
  assert.equal((await put()).state,'unknown')
  assert.equal((await restore()).status,'failed')
  assert.equal(commands.filter(c=>c.endsWith(' drop')).length,0)
})

test('a late effect is checked after the settlement interval before a decision',async t=>{
  let state='free'
  const {put,restore,commands}=await setup(t,cmd=>{
    if(cmd.endsWith(' read'))return normal(state)
    if(cmd.endsWith(' add')){
      setTimeout(()=>{state='mine'},20)
      return {}
    }
    state='free'
    return normal('done')
  })
  assert.equal((await put('x',0,{settleMs:100})).state,'owned')
  assert.equal((await restore()).status,'ok')
  assert.equal(state,'free')
  assert.equal(commands.filter(c=>c.endsWith(' drop')).length,1)
})

test('a new user of a child blocks removal of the child and of the parent',async t=>{
  const live=new Set()
  let refs='empty'
  const {put,commands,restore}=await setup(t,cmd=>{
    const [,name,op]=cmd.split(' ')
    if(op==='read')return normal(live.has(name)?'mine':'free')
    if(op==='refs')return normal(refs)
    if(op==='add')live.add(name)
    if(op==='drop')live.delete(name)
    return normal('done')
  })
  await put('parent')
  await put('child',1,{dependsOn:['parent'],watch:[{command:'sample child refs',before:snapshotHash({exit_code:0,stdout:'empty'})}]})
  refs='other'
  const report=await restore()
  assert.equal(report.status,'failed')
  assert.deepEqual(report.steps.map(x=>x.state),['foreign','unknown'])
  assert.equal(commands.filter(c=>c.endsWith(' drop')).length,0)
  assert.deepEqual([...live],['parent','child'])
})

test('missing acknowledgement on recovery does not trigger a second undo',async t=>{
  let state='free'
  const {put,restore,commands}=await setup(t,cmd=>{
    if(cmd.endsWith(' read'))return normal(state)
    if(cmd.endsWith(' add')){state='mine';return normal('done')}
    state='free'
    return {}
  })
  await put()
  const first=await restore()
  assert.equal(first.status,'ok')
  assert.equal(first.steps[0].reconciled,true)
  assert.equal((await restore()).status,'ok')
  assert.equal(commands.filter(c=>c.endsWith(' drop')).length,1)
})

test('a real Python worker dies before a terminal SSH response, only its owned resource is restored',
  {skip:process.platform!=='darwin'||process.arch!=='arm64'},async t=>{
    const before={kept:'live'}
    let pid,killed=false,interrupted
    const state={...before}
    const {post,commands,root,session}=await setup(t,cmd=>{
      const [,name,op]=cmd.split(' ')
      if(op==='read')return normal(state[name]||'free')
      if(op==='add'){
        state[name]='mine'
        interrupted={...state}
        killed=process.kill(pid,'SIGKILL')
        return {}
      }
      if(op==='drop')delete state[name]
      return normal('done')
    })
    const base={op:'send',target:'topo.node',max:1}
    const plan={format:'pangea.precise/3',abi:PY_ABI,deployment:'集中式',
      flow:"def run(topo,request,act):\n    act('guarded')\n    act('base',item='x')\n    act('change',item='x')\n    act('final',item='x')\n    return {}",
      steps:[
        {...base,name:'guarded',effect:'query',command:'sample kept read',after:['start']},
        {...base,name:'base',effect:'query',command:'sample {item} read',after:['guarded']},
        {...base,name:'change',effect:'change',command:'sample {item} add',baseline:'base',claim:{absentText:['free']},
          state:{after:'mine',watch:['guarded']},undo:{command:'sample {item} drop',ack:{mode:'trim',value:'done'}},after:['base']},
        {...base,name:'final',effect:'query',command:'sample {item} read',after:['change'],finish:true},
      ]}
    await assert.rejects(runGatewayOperation(plan,{approve:operationDigest(plan),gateway:post,
      topo:{node:'lab',deployment:plan.deployment},request:{},onSpawn:n=>{pid=n}}))
    assert.equal(killed,true)
    assert.throws(()=>process.kill(pid,0),{code:'ESRCH'})
    const report=await post('/run-cleanups')
    assert.equal(report.status,'ok')
    await session.close()
    const wire=(await readFile(path.join(root,'wire.jsonl'),'utf8')).trim().split('\n').map(r=>JSON.parse(r))
    assert.equal(wire.find(c=>c.command==='sample x add').exit_code==null,true)
    assert.equal(wire.filter(c=>c.phase==='cleanup').length,1)
    assert.deepEqual(state,before)
    assert.deepEqual(interrupted,{...before,x:'mine'})
    const journal=JSON.parse(await readFile(path.join(root,'recovery-v1.json')))
    assert.equal(journal.data.complete,true)
    t.diagnostic(JSON.stringify({before,interrupted,after:state,pid,signal:'SIGKILL',commands,checks:journal.data.entries[0].checks}))
  })


// The SSH peer cuts off a real host process while the operation is in flight.
// Data root, issued digest and trusted host key are the only handoff.
for(const cut of ['add','drop'])test('process restart after '+cut+' cannot redirect or replay a write',{timeout:25000}, async t=>{
  const state={kept:'live'}
  let child, killed=false
  const {root,resolvedTopology,commands}=await setup(t,cmd=>{
    const [,name,op]=cmd.split(' ')
    if(op==='read')return normal(state[name]||'free')
    if(op==='add')state[name]='mine'
    if(op==='drop')delete state[name]
    if(!killed&&op===cut){
      killed=child.kill('SIGKILL')
      return null
    }
    return normal('done')
  },{gateway:false})
  const childCode=[
    'import { VerificationHarness } from '+JSON.stringify(new URL('../src/harness.js',import.meta.url).href),
    'const data=JSON.parse(process.env.PV_LOCAL_INPUT)',
    'const engine=new VerificationHarness({exclusiveTargets:["lab"],recoveryKey:Buffer.from(data.key,"hex")})',
    'await engine.runTask({dataRoot:data.root,resolved_topology:data.topo,targets:[{case_key:"local"}],runWorker:async({gatewayUrl,gatewayToken})=>{',
    ' const response=await fetch(gatewayUrl+"/exec-with-cleanup",{method:"POST",headers:{Authorization:"Bearer "+gatewayToken},body:JSON.stringify(data.action)})',
    ' if(!response.ok)console.error(await response.text())',
    ' throw Error("start teardown")',
    '}})',
  ].join('\n')
  child=spawn(process.execPath,['--input-type=module','-e',childCode],{
    env:{...process.env,PV_LOCAL_INPUT:JSON.stringify({root,topo:resolvedTopology,key:host.recoveryKey.toString('hex'),action:payload()})},
    stdio:['ignore','ignore','pipe'],
  })
  t.after(()=>{if(child.exitCode==null&&child.signalCode==null)child.kill('SIGKILL')})
  let errors=''
  child.stderr.on('data',chunk=>{errors+=chunk})
  const exit=await once(child,'exit')
  assert.deepEqual(exit,[null,'SIGKILL'],errors)
  assert.equal(killed,true)
  const engine=new VerificationHarness(host)
  const pending=await engine.pendingRecoveries(root)
  assert.equal(pending.length,1)
  assert.equal(pending[0].digest,digest)
  const verifyId=pending[0].verifyId
  const args={dataRoot:root,verifyId,resolved_topology:resolvedTopology,digest}
  const other=structuredClone(resolvedTopology)
  other.nodes.lab.ssh.port++
  const now=commands.length
  await assert.rejects(engine.recoverTask({...args,resolved_topology:other}),/身份/)
  await assert.rejects(engine.recoverTask({...args,digest:'a'.repeat(64)}),/授权/)
  await assert.rejects(new VerificationHarness({exclusiveTargets:['lab']}).recoverTask(args),/签名/)
  await assert.rejects(new VerificationHarness({recoveryKey:host.recoveryKey}).recoverTask(args),/授权/)
  const file=path.join(engine.taskDir(root,verifyId),'recovery-v1.json')
  const saved=await readFile(file,'utf8')
  assert.equal(saved.includes(host.recoveryKey.toString('hex')),false)
  assert.equal(saved.includes('fixture'),false)
  const altered=JSON.parse(saved)
  altered.data.entries[0].undo='sample kept drop'
  await writeFile(file,JSON.stringify(altered))
  await assert.rejects(engine.recoverTask(args),/签名/)
  await writeFile(file,saved)
  assert.equal(commands.length,now)
  const result=await engine.recoverTask(args)
  assert.equal(result.status,'ok')
  assert.equal(result.steps[0].skipped,cut==='drop')
  assert.deepEqual(await engine.pendingRecoveries(root),[])
  await assert.rejects(engine.recoverTask(args),/已完成/)
  assert.deepEqual(state,{kept:'live'})
  assert.equal(commands.filter(s=>s.endsWith(' add')).length,1)
  assert.equal(commands.filter(s=>s.endsWith(' drop')).length,1)
  t.diagnostic(JSON.stringify({cut,exit,verifyId,after:state,steps:result.steps}))
})


test('two sessions cannot write the same host concurrently, stale baselines release the reservation on close',async t=>{
  let state='existing'
  const {root,resolvedTopology,session,put,commands}=await setup(t,cmd=>{
    if(cmd.endsWith(' read'))return normal(state)
    state=cmd.endsWith(' add')?'mine':'free'
    return normal('done')
  })
  await put('x',0,{},409)
  assert.deepEqual(commands,['sample x read'])
  await session.close()
  assert.deepEqual(await readdir(path.join(root,'resource-locks')),[])
  const enter=async name=>{
    const gw=await startGatewaySession({...host,resolvedTopology,
      transcriptPath:path.join(root,name,'events'),journalLockDir:path.join(root,'resource-locks')})
    t.after(()=>gw.close())
    const response=await fetch(gw.gatewayUrl+'/exec-with-cleanup',{
      method:'POST',headers:{Authorization:'Bearer '+gw.token},body:JSON.stringify(payload()),
    })
    await response.text()
    return {gw,status:response.status}
  }
  state='free'
  const first=await enter('first')
  assert.equal(first.status,200)
  const second=await enter('second')
  assert.equal(second.status,409)
  assert.deepEqual(commands.filter(c=>c.endsWith(' add')),['sample x add'])
  await first.gw.close()
  await second.gw.close()
  assert.equal(state,'free')
  assert.deepEqual(await readdir(path.join(root,'resource-locks')),[])
})

for(const conflict of ['resource','watch'])test('ownership conflict survives repeated takeover: '+conflict,{timeout:20000},async t=>{
  let value='free',refs='empty'
  const {root,resolvedTopology,commands}=await setup(t,cmd=>{
    if(cmd.endsWith(' read'))return normal(value)
    if(cmd.endsWith(' refs'))return normal(refs)
    if(cmd.endsWith(' add'))value='mine'
    if(cmd.endsWith(' drop'))value='free'
    return normal('done')
  },{gateway:false})
  const engine=new VerificationHarness(host)
  const initial=await engine.runTask({
    dataRoot:root,resolved_topology:resolvedTopology,targets:[{case_key:'local'}],
    runWorker:async({gatewayUrl,gatewayToken})=>{
      const body=payload('x',0,{watch:[{command:'sample x refs',before:snapshotHash({exit_code:0,stdout:'empty'})}]})
      const response=await fetch(gatewayUrl+'/exec-with-cleanup',{
        method:'POST',headers:{Authorization:'Bearer '+gatewayToken,'Content-Type':'application/json'},
        body:JSON.stringify(body),
      })
      assert.equal((await response.json()).state,'owned')
      // An unrelated writer changes the object or acquires a reference.
      if(conflict==='resource')value='other'
      else refs='busy'
      throw Error('end worker')
    },
  })
  assert.equal(initial.cleanup.status,'failed')
  assert.equal(initial.cleanup.steps[0].state,'foreign')
  const args={dataRoot:root,verifyId:initial.id,resolved_topology:resolvedTopology,digest}
  const resume=()=>new VerificationHarness(host).recoverTask(args)
  const drops=()=>commands.filter(c=>c.endsWith(' drop'))
  // A matching value after a conflict does not establish ownership again.
  value='mine'
  refs='empty'
  for(let attempt=1;attempt<=2;attempt++){
    const report=await resume()
    t.diagnostic(JSON.stringify({conflict,attempt,initial:initial.cleanup.steps[0].state,steps:report.steps,value,drops:drops()}))
    assert.deepEqual(drops(),[])
    assert.equal(report.status,'failed')
    assert.equal(value,'mine')
    assert.equal((await engine.pendingRecoveries(root)).length,1)
  }
  // Once an independent actor restores the baseline, read-only closure is safe.
  value='free'
  const closed=await resume()
  assert.equal(closed.status,'ok')
  assert.equal(closed.steps[0].state,'before')
  assert.equal(closed.steps[0].skipped,true)
  assert.deepEqual(drops(),[])
  assert.deepEqual(await engine.pendingRecoveries(root),[])
  await assert.rejects(resume(),/已完成/)
  t.diagnostic(JSON.stringify({conflict,closed:closed.steps,value,drops:drops()}))
})
