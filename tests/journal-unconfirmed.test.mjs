import test from 'node:test'
import assert from 'node:assert/strict'
import {createHmac,generateKeyPairSync,randomBytes,randomUUID} from 'node:crypto'
import {execFile} from 'node:child_process'
import {once} from 'node:events'
import {promisify} from 'node:util'
import ssh2 from 'ssh2'
import {mkdtemp,readdir,rm,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {openJournal,readJournal} from '../src/precision-journal.js'
import {bindGuard} from '../src/precision-state.js'
import {VerificationHarness} from '../src/harness.js'

const reply=(exit_code=0,stdout='')=>({exit_code,success:exit_code===0,stdout,stderr:''})
const lost={exit_code:null,timed_out:true,success:false}
async function fixture(t,instance=false,requireObservedEffect=true){
  const dir=await mkdtemp(join(tmpdir(),'pending-write-')),lockDir=join(dir,'locks')
  t.after(()=>rm(dir,{recursive:true,force:true}))
  const sessionId=randomUUID(),key=randomBytes(32),target='unit'
  const before='{"id":1,"busy":false}',after=JSON.stringify({id:1,busy:true,...(instance?{token:sessionId}:{})})
  const guard=bindGuard({resource:'1',target,digest:'f'.repeat(64),render:x=>x,
    s:{observer:true,state:{mode:'json',identity:['id'],after,...(instance?{instance:'token'}:{})}},
    sample:{command:'tool read 1',reply:reply(0,before)}})
  const device={live:before,after,undos:0}
  const config={dir,lockDir,sessionId,key,exclusive:new Set([target]),requireObservedEffect,
    topology:{id:sessionId,nodes:{unit:{id:target,ssh:{ip:sessionId+'.invalid'}}}},
    exec:async(_,command)=>{
      if(command===guard.probe)return device.unreadable?lost:reply(0,device.live)
      assert.equal(command,'tool undo 1')
      device.undos++
      device.live=before
      device.unreadable=device.loseVerification
      return {...reply(),ack_matches:!device.mismatch}
    }}
  const read=()=>readJournal(dir,sessionId,key)
  let journal=openJournal(config),item={target,command:'tool undo 1',guard,ack:{mode:'exact',value:'ok'}}
  item.journal_id=await journal.begin(item,'tool write 1')
  return {device,read,
    after:r=>journal.after(item.journal_id,r),
    restore:()=>journal.restore(item),
    async close(complete){
      await journal.close()
      assert.equal((await read()).complete,complete)
      assert.equal((await readdir(lockDir)).filter(n=>n.endsWith('.lease')).length,complete?0:1)
    },
    async resume(strict=requireObservedEffect){
      journal=openJournal({...config,requireObservedEffect:strict,loaded:await read()})
      ;[item]=await journal.resume(guard.digest)
    },
    async legacy(){
      // Build the earlier signed v1 shape using this disposable fixture's key.
      const data=await read()
      data.version=1
      delete data.requireObservedEffect
      delete data.entries[0].writeExit
      data.entries[0].state='before'
      const signature=createHmac('sha256',key).update(JSON.stringify(data)).digest('hex')
      await writeFile(join(dir,'recovery-v1.json'),JSON.stringify({data,signature}))
    }}
}

for(const [label,receipt] of [['successful',reply()],['lost',lost]]){
  test(label+' receipt with baseline only holds the lease until delayed application',async t=>{
    const f=await fixture(t)
    assert.equal(await f.after(receipt),'unknown')
    for(let i=0;i<2;i++){
      assert.equal((await f.restore()).ok,false)
      assert.equal(f.device.undos,0)
      await f.close(false)
      await f.resume()
    }
    f.device.live=f.device.after
    assert.equal((await f.restore()).ok,true)
    assert.equal((await f.restore()).ok,true)
    assert.equal(f.device.undos,1)
    await f.close(true)
  })
}
test('refusal plus matching status without an instance never authorizes undo',async t=>{
  const f=await fixture(t)
  f.device.live=f.device.after
  assert.equal(await f.after(reply(17)),'foreign')
  assert.equal((await f.restore()).ok,false)
  await f.close(false)
  await f.resume()
  assert.equal((await f.restore()).ok,false)
  assert.equal(f.device.undos,0)
  assert.equal(f.device.live,f.device.after)
  await f.close(false)
})
test('a matching new instance can establish a partial effect despite nonzero exit',async t=>{
  const f=await fixture(t,true)
  f.device.live=f.device.after
  assert.equal(await f.after(reply(1)),'owned')
  assert.equal((await f.restore()).ok,true)
  assert.equal(f.device.undos,1)
  await f.close(true)
})
for(const loseVerification of [false,true]){
  test('wrong recovery acknowledgement remains unresolved after takeover, lost verification='+loseVerification,async t=>{
    const f=await fixture(t)
    Object.assign(f.device,{live:f.device.after,mismatch:true,loseVerification})
    assert.equal(await f.after(lost),'owned')
    assert.equal((await f.restore()).ok,false)
    await f.close(false)
    f.device.unreadable=false
    await f.resume()
    assert.equal((await f.restore()).ok,false)
    assert.equal(f.device.undos,1)
    await f.close(false)
  })
}
test('a legacy terminal bit alone proves neither rejection nor ownership',async t=>{
  const f=await fixture(t)
  await f.after(reply())
  await f.close(false)
  await f.legacy()
  await f.resume()
  assert.equal((await f.restore()).ok,false)
  await f.close(false)
  f.device.live=f.device.after
  await f.resume()
  assert.equal((await f.restore()).ok,false)
  assert.equal(f.device.undos,0)
  await f.close(false)
})

test('synchronous success permits unchanged state, explicit host upgrade survives takeover',async t=>{
  const sync=await fixture(t,false,false)
  assert.equal(await sync.after(reply()),'before')
  assert.equal((await sync.restore()).ok,true)
  assert.equal(sync.device.undos,0)
  await sync.close(true)

  const f=await fixture(t,false,false)
  await f.after(reply())
  await f.close(false)
  await f.resume(true)
  assert.equal((await f.read()).requireObservedEffect,true)
  await f.close(false)
  await f.resume(false)
  assert.equal((await f.restore()).ok,false)
  await f.close(false)
})

async function recoverInFreshProcess(input,key){
  const job=promisify(execFile)(process.execPath,['--input-type=module','-e',`
    import {readFileSync} from 'node:fs'
    import {VerificationHarness} from './src/harness.js'
    const {input,key}=JSON.parse(readFileSync(0,'utf8'))
    const host=new VerificationHarness({exclusiveTargets:['unit'],recoveryKey:Buffer.from(key,'hex')})
    const result=await host.recoverTask(input)
    process.stdout.write(JSON.stringify({pid:process.pid,result}))
  `],{cwd:new URL('../',import.meta.url),timeout:15000})
  job.child.stdin.end(JSON.stringify({input,key:key.toString('hex')}))
  const {stdout}=await job
  const {pid,result}=JSON.parse(stdout)
  assert.notEqual(pid,process.pid)
  return result
}

test('host policy is signed before dispatch and survives fresh hosts without the setting', {timeout:40000}, async t=>{
  const dataRoot=await mkdtemp(join(tmpdir(),'host-policy-'))
  const key=randomBytes(32),target='unit',digest='b'.repeat(64)
  const host=new VerificationHarness({exclusiveTargets:[target],recoveryKey:key,requireObservedEffect:true})
  assert.throws(()=>new VerificationHarness({requireObservedEffect:'false'}),TypeError)
  const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048,privateKeyEncoding:{type:'pkcs1',format:'pem'}})
  let live='idle',undos=0,intent,verifyId,receipt
  const server=new ssh2.Server({hostKeys:[privateKey]},client=>{
    client.on('error',()=>{}).on('authentication',auth=>auth.accept()).on('ready',()=>client.on('session',accept=>{
      accept().on('exec',async(open,_,{command})=>{
        const stream=open()
        let out='ok',code=0
        if(command.includes('PANGEA_PREFLIGHT_OK'))out='PANGEA_PREFLIGHT_OK'
        else if(command==='unit current 1')out=live
        else if(command==='unit take 1'){
          intent=await readJournal(host.taskDir(dataRoot,verifyId),verifyId,key)
          out='accepted'
        }else if(command==='unit return 1'){undos++;live='idle'}
        else code=1
        stream.write(out)
        stream.exit(code)
        stream.end()
      })
    }))
  })
  server.listen(0,'127.0.0.1')
  await once(server,'listening')
  t.after(async()=>{
    await new Promise(resolve=>server.close(resolve))
    await rm(dataRoot,{recursive:true,force:true})
  })
  const ssh={ip:'127.0.0.1',port:server.address().port,auth_kind:'password',username:'local',password:'local'}
  const topo={id:'test',requireObservedEffect:false,nodes:{unit:{id:target,role:'controller',ssh,requireObservedEffect:false}}}
  const guard=bindGuard({resource:'1',target,digest,render:x=>x,s:{observer:true,state:{after:'busy'}},
    sample:{command:'unit current 1',reply:reply(0,'idle')}})
  const task=await host.runTask({dataRoot,resolved_topology:topo,targets:[{target_key:'a'}],requireObservedEffect:false,
    runWorker:async({gatewayUrl,gatewayToken,record})=>{
      verifyId=record.id
      const response=await fetch(gatewayUrl+'/exec-with-cleanup',{method:'POST',
        headers:{authorization:'Bearer '+gatewayToken},body:JSON.stringify({
          target,expected_count:0,command:'unit take 1',requireObservedEffect:false,
          undo:{target,command:'unit return 1',guard,requireObservedEffect:false}
        })})
      receipt=await response.json()
      return {items:[{target_key:'a',verdict:'blocked'}]}
    }})
  assert.equal(receipt?.state,'unknown',JSON.stringify(receipt||task.error))
  assert.equal(intent.entries[0].stage,'intent')
  assert.equal(intent.requireObservedEffect,true)
  assert.equal(intent.version,2)
  assert.equal(task.cleanup.status,'failed')
  assert.equal(task.status,'failed')
  const input={dataRoot,resolved_topology:topo,verifyId,digest,requireObservedEffect:false}
  await assert.rejects(new VerificationHarness({recoveryKey:key}).recoverTask(input),{statusCode:403})
  await assert.rejects(new VerificationHarness({exclusiveTargets:[target]}).recoverTask(input),{statusCode:409})
  assert.equal((await recoverInFreshProcess(input,key)).status,'failed')
  assert.equal((await host.pendingRecoveries(dataRoot)).length,1)
  assert.equal(undos,0)
  live='busy'
  assert.equal((await recoverInFreshProcess(input,key)).status,'ok')
  assert.equal(undos,1)
  assert.equal(live,'idle')
  assert.equal((await host.pendingRecoveries(dataRoot)).length,0)
})
