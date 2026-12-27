import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,randomBytes,randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {spawn} from 'node:child_process'
import {mkdtemp,readdir,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import ssh2 from 'ssh2'
import {VerificationHarness} from '../src/harness.js'
import {bindGuard} from '../src/precision-state.js'
import {openJournal,readJournal} from '../src/precision-journal.js'
import {verifyOwnership} from '../src/precision-faults.js'

const target='local'
const digest='6'.repeat(64)
const write='meter take 1'
const probe='meter read 1'
const undo='meter release 1'
const before='{"id":1,"used":false}'
const receipt=(exit_code,stdout='')=>({success:exit_code===0,exit_code,stdout,stderr:'',timed_out:false})
const lost={exit_code:null,success:false,timed_out:true}
function contract(instance){
  const after=JSON.stringify({id:1,used:true,...(instance?{generation:randomUUID()}:{})})
  return bindGuard({s:{observer:true,state:{mode:'json',identity:['id'],after,settleMs:20,
    ...(instance?{instance:'generation'}:{})}},resource:'1',target,digest,render:x=>x,
    sample:{command:probe,reply:receipt(0,before)}})
}
async function fixture(t,instance=true,strict=true){
  const dir=await mkdtemp(join(tmpdir(),'strict-journal-'))
  const lockDir=join(dir,'locks'),key=randomBytes(32),sessionId=randomUUID()
  const guard=contract(instance)
  const device={state:before,undos:0,now:0,readable:true}
  const config={dir,lockDir,key,sessionId,exclusive:new Set([target]),requireObservedEffect:strict,
    topology:{id:sessionId,nodes:{[target]:{id:target,ssh:{ip:sessionId+'.invalid'}}}},
    delay:async ms=>{device.now+=ms},
    exec:async (id,cmd)=>{
      assert.equal(id,target)
      if(cmd===probe)return device.readable?receipt(0,device.state):lost
      assert.equal(cmd,undo)
      device.undos++
      device.state=before
      if(device.loseObservation)device.readable=false
      return device.undoReceipt??{...receipt(0,'done'),ack_matches:true}
    }}
  const journal=openJournal(config)
  const item={target,command:undo,guard}
  item.journal_id=await journal.begin(item,write)
  const read=()=>readJournal(dir,sessionId,key)
  const leases=async()=> (await readdir(lockDir)).filter(x=>x.endsWith('.lease')).length
  const reopen=async()=>openJournal({...config,requireObservedEffect:false,loaded:await read()})
  t.after(()=>rm(dir,{recursive:true,force:true}))
  return {journal,device,item,read,leases,reopen}
}

test('nonzero exit leaves signed intent pending until a distinct delayed instance is proven',async t=>{
  const {journal,device,item,read,leases,reopen}=await fixture(t)
  assert.equal(await journal.after(item.journal_id,receipt(1)),'unknown')
  await assert.rejects(journal.after(item.journal_id,{blocked:true}),/已经登记/)
  assert.equal((await journal.restore(item)).ok,false)
  await journal.close()
  assert.equal(device.now,20)
  assert.equal((await read()).complete,false)
  assert.equal(await leases(),1)
  const first=await reopen()
  await assert.rejects(first.restore(item),{statusCode:409})
  const [pending]=await first.resume(digest)
  await assert.rejects(first.resume(digest),{statusCode:409})
  assert.equal(first.strict,true)
  assert.equal((await first.restore(pending)).ok,false)
  await first.close()
  await assert.rejects(first.restore(pending),{statusCode:409})
  assert.equal((await read()).entries[0].writeExit,1)
  assert.equal(device.undos,0)
  device.now=100
  device.state=item.guard.after
  const owners=await Promise.all([reopen(),reopen()])
  const claims=await Promise.allSettled(owners.map(j=>j.resume(digest)))
  const winner=claims.findIndex(r=>r.status==='fulfilled')
  assert.ok(winner>=0)
  assert.equal(claims[1-winner].reason.statusCode,409)
  await owners[1-winner].close()
  const [resumed]=claims[winner].value
  const [step,concurrent]=await Promise.all([owners[winner].restore(resumed),owners[winner].restore(resumed)])
  assert.equal(step.ok,true)
  assert.equal(step.skipped,false)
  assert.deepEqual(concurrent,step)
  assert.deepEqual(await owners[winner].restore(resumed),step)
  await owners[winner].close()
  assert.equal(device.undos,1)
  assert.equal(device.state,before)
  assert.equal(await leases(),0)
  assert.equal((await read()).complete,true)
  await assert.rejects((await reopen()).resume(digest),{statusCode:409})
})

test('a killed writer retains its nonzero receipt during the settlement interval', {timeout:20000},async t=>{
  const dir=await mkdtemp(join(tmpdir(),'strict-restart-'))
  const sessionId=randomUUID(),key=randomBytes(32),guard=contract(true)
  const config={dir,lockDir:join(dir,'locks'),sessionId,topology:{id:sessionId,
    nodes:{[target]:{id:target,ssh:{ip:sessionId+'.invalid'}}}}}
  const child=spawn(process.execPath,['--input-type=module','-e',`
    import {openJournal} from './src/precision-journal.js'
    import {once} from 'node:events'
    const [{config,key,target,guard,before,write,undo}]=await once(process,'message')
    const journal=openJournal({...config,key:Buffer.from(key,'hex'),requireObservedEffect:true,
      exclusive:new Set([target]),exec:async()=>({exit_code:0,stdout:before}),
      delay:async()=>{process.send('settling');await new Promise(resolve=>setTimeout(resolve,30000))}})
    const id=await journal.begin({target,command:undo,guard},write)
    await journal.after(id,{exit_code:1,success:false,stdout:'',stderr:''})
  `],{cwd:new URL('../',import.meta.url),stdio:['ignore','ignore','inherit','ipc']})
  const exited=once(child,'exit')
  t.after(async()=>{
    if(child.exitCode===null&&!child.signalCode)child.kill('SIGKILL')
    await exited
    await rm(dir,{recursive:true,force:true})
  })
  const ready=once(child,'message')
  child.send({config,key:key.toString('hex'),target,guard,before,write,undo})
  const [phase]=await Promise.race([ready,exited])
  assert.equal(phase,'settling')
  const read=()=>readJournal(dir,sessionId,key)
  const intent=await read()
  assert.equal(intent.entries[0].stage,'intent')
  assert.equal(intent.entries[0].writeExit,1)
  let state=before,undos=0
  const reopen=async()=>openJournal({...config,key,exclusive:new Set([target]),loaded:await read(),
    exec:async(_,command)=>{
      if(command===probe)return receipt(0,state)
      assert.equal(command,undo)
      state=before
      undos++
      return receipt(0)
    }})
  const competing=await reopen()
  await assert.rejects(competing.resume(digest),{statusCode:409})
  await competing.close()
  child.kill('SIGKILL')
  assert.deepEqual(await exited,[null,'SIGKILL'])
  const pending=await reopen()
  assert.equal(pending.strict,true)
  const [openItem]=await pending.resume(digest)
  assert.equal((await pending.restore(openItem)).ok,false)
  await pending.close()
  assert.equal((await read()).complete,false)
  assert.equal(undos,0)
  state=guard.after
  const recovered=await reopen()
  const [item]=await recovered.resume(digest)
  assert.equal((await recovered.restore(item)).ok,true)
  await recovered.close()
  assert.equal(undos,1)
  assert.equal(state,before)
  assert.equal((await read()).complete,true)
})

test('lost undo and failed observation retain intent until verified baseline, without replay',async t=>{
  const {journal,device,item,read,reopen,leases}=await fixture(t)
  device.state=item.guard.after
  assert.equal(await journal.after(item.journal_id,receipt(0)),'owned')
  device.undoReceipt=lost
  device.loseObservation=true
  const first=await journal.restore(item)
  assert.equal(first.ok,false)
  assert.equal(first.state,'unknown')
  await journal.close()
  assert.equal((await read()).entries[0].stage,'undo-pending')
  assert.equal(await leases(),1)
  device.readable=true
  const fresh=await reopen()
  const [pending]=await fresh.resume(digest)
  const result=await fresh.restore(pending)
  assert.equal(result.ok,true)
  assert.equal(result.skipped,true)
  await fresh.close()
  assert.equal(device.undos,1)
  assert.equal(await leases(),0)
})

test('truncation never masks a known nonzero recovery status',async t=>{
  const {journal,device,item,read,reopen,leases}=await fixture(t)
  device.state=item.guard.after
  assert.equal(await journal.after(item.journal_id,receipt(0)),'owned')
  device.undoReceipt={...receipt(7),stderr_truncated:true}
  const failed=await journal.restore(item)
  assert.equal(failed.receiptConflict,true)
  await journal.close()
  const fresh=await reopen()
  const [pending]=await fresh.resume(digest)
  assert.equal((await fresh.restore(pending)).receiptConflict,true)
  await fresh.close()
  assert.equal(device.undos,1)
  assert.equal((await read()).complete,false)
  assert.equal(await leases(),1)
})

for(const truncated of [true,false])test('a nonzero exit and no instance never authorize late rollback, truncated='+truncated,async t=>{
  const {journal,device,item,reopen,read,leases}=await fixture(t,false)
  assert.equal(await journal.after(item.journal_id,{...receipt(17),stdout_truncated:truncated}),'unknown')
  await journal.close()
  device.state=item.guard.after
  for(let i=0;i<2;i++){
    const host=await reopen()
    const [pending]=await host.resume(digest)
    const step=await host.restore(pending)
    assert.equal(step.ok,false)
    assert.equal(step.state,'foreign')
    await host.close()
  }
  assert.equal(device.undos,0)
  assert.equal((await read()).complete,false)
  assert.equal(await leases(),1)
})

test('lost receipt and unreadable observation hold the lease. A conflicting instance prevents a later undo',async t=>{
  const {journal,device,item,read,reopen,leases}=await fixture(t)
  device.readable=false
  assert.equal(await journal.after(item.journal_id,lost),'unknown')
  assert.equal((await journal.restore(item)).state,'unknown')
  await journal.close()
  device.readable=true
  for(const state of [JSON.stringify({id:1,used:true,generation:'another'}),item.guard.after]){
    device.state=state
    const host=await reopen()
    const [pending]=await host.resume(digest)
    assert.equal((await host.restore(pending)).state,'foreign')
    await host.close()
  }
  assert.equal(device.undos,0)
  assert.equal((await read()).complete,false)
  assert.equal(await leases(),1)
})

test('a pre-dispatch block needs no undo, while a legacy synchronous rejection remains compatible',async t=>{
  for(const strict of [true,false]){
    const {journal,item,read,device}=await fixture(t,false,strict)
    assert.equal(await journal.after(item.journal_id,strict?{blocked:true}:receipt(1)),'before')
    assert.equal((await journal.restore(item)).ok,true)
    await journal.close()
    assert.equal((await read()).complete,true)
    assert.equal(device.undos,0)
  }
})

test('qualification requires nonzero and zero no-effect probes to stay unresolved under strict policy',async()=>{
  const history=[]
  const records=[true,false].map((instance,at)=>{
    const guard=contract(instance)
    const own={target,command:undo}
    return {name:'take',at,guard,call:{target,command:write},own,undo:{...own,guard},before:receipt(0,before),
      watched:[],reads:[],observed:receipt(0,guard.after)}
  })
  await verifyOwnership([{seed:{id:'simulated'},records}],history,{requireObservedEffect:true})
  assert.equal(history.length,2)
  for(const [index,row] of history.entries()){
    assert.equal(row.requireObservedEffect,true)
    const cases=Object.fromEntries(row.cases.map(item=>[item.kind,item]))
    for(const kind of ['rejected','zero-no-effect','lost-unseen','incomplete-probe']){
      assert.equal(cases[kind].ok,false)
      assert.equal(cases[kind].sent,0)
    }
    assert.equal(cases['delayed-nonzero'].ok,index===0)
    assert.equal(cases['delayed-nonzero'].sent,index===0?1:0)
  }
})

test('a worker cannot continue or claim success after an unobserved write even if teardown later restores it',
  {timeout:25000},async t=>{
    const root=await mkdtemp(join(tmpdir(),'strict-gateway-'))
    const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048,privateKeyEncoding:{type:'pkcs1',format:'pem'}})
    const guard=contract(true)
    const calls=[]
    let state=before
    const server=new ssh2.Server({hostKeys:[privateKey]},client=>{
      client.on('error',()=>{}).on('authentication',auth=>auth.accept()).on('ready',()=>client.on('session',accept=>{
        accept().on('exec',(open,_,{command})=>{
          const stream=open()
          calls.push(command)
          if(command.includes('PANGEA_PREFLIGHT_OK'))stream.write('PANGEA_PREFLIGHT_OK')
          else if(command===probe)stream.write(state)
          else if(command===undo){state=before;stream.write('done')}
          stream.exit(command===write?1:0)
          stream.end()
        })
      }))
    })
    server.listen(0,'127.0.0.1')
    await once(server,'listening')
    t.after(async()=>{
      await new Promise(resolve=>server.close(resolve))
      await rm(root,{recursive:true,force:true})
    })
    const host=new VerificationHarness({exclusiveTargets:[target],recoveryKey:randomBytes(32),requireObservedEffect:true})
    const ssh={ip:'127.0.0.1',port:server.address().port,username:'unit',password:'unit',auth_kind:'password'}
    const topo={id:'loopback',nodes:{[target]:{id:target,role:'controller',ssh}}}
    let observed,blocked,negotiated
    const task=await host.runTask({dataRoot:root,resolved_topology:topo,targets:[{target_key:'a'}],
      runWorker:async({gatewayUrl,gatewayToken})=>{
        const post=(route,body)=>fetch(gatewayUrl+route,{method:'POST',headers:{authorization:'Bearer '+gatewayToken},
          body:JSON.stringify(body)})
        negotiated=await (await post('/status',{})).json()
        observed=await (await post('/exec-with-cleanup',{target,command:write,expected_count:0,
          undo:{target,command:undo,guard,skipOnExit:[1]}})).json()
        const unexpected=await post('/exec',{target,command:'meter read 2',effect:'query'})
        blocked=unexpected.status
        await unexpected.text()
        state=guard.after
        return {summary:'success',items:[{target_key:'a',verdict:'confirmed',evidence_command_ids:[observed.command_id]}]}
      }})
    assert.equal(negotiated.require_observed_effect,true)
    assert.equal(observed.state,'unknown')
    assert.equal(blocked,409)
    assert.equal(calls.includes('meter read 2'),false)
    assert.equal(task.cleanup.status,'ok')
    assert.equal(state,before)
    assert.equal(calls.filter(c=>c===undo).length,1)
    assert.equal(task.status,'failed')
    assert.match(task.error,/未能确认变更已生效/)
    assert.deepEqual(task.draft_verdicts,[])
    assert.equal(task.summary,'')
    assert.equal((await host.pendingRecoveries(root)).length,0)
  })
