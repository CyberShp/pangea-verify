import test from 'node:test'
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createHash,generateKeyPairSync,randomBytes,randomUUID} from 'node:crypto'
import {mkdtemp,readFile,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import ssh2 from 'ssh2'
import {bindGuard,classifyGuard,validateGuard} from '../src/precision-state.js'
import {openJournal,readJournal} from '../src/precision-journal.js'
import {startGatewaySession} from '../src/harness.js'
import {runGatewayOperation,operationDigest,inspectOperation} from '../src/precise-runtime.js'
import {PY_ABI} from '../src/precision-worker.js'
import {parseObservation} from '../src/precision-observer-parser.js'

const isolated={skip:process.platform!=='darwin'||process.arch!=='arm64',timeout:20000}
const parser=[
  'def compute(stdout):',
  '    name,mode,tick,peers=stdout.splitlines()',
  '    if not name or mode not in ("idle","held"): raise ValueError()',
  '    return {"name":name,"mode":mode,"tick":int(tick),"peers":peers.split()}',
].join('\n')
const report=(name='lime',mode='idle',tick=1,peers='one two')=>[name,mode,tick,peers].join('\n')
const reply=stdout=>({stdout,stderr:'',exit_code:0,success:true})
const apply=raw=>raw.replaceAll('{request.name}','lime')
const observer={command:'tray inspect {request.name}',before:report('{request.name}')}
const state={parser,after:report('{request.name}','held'),mode:'json',identity:['name'],volatile:['tick']}
const change={op:'send',name:'use',target:'topo.host',effect:'change',after:['start'],max:1,finish:true,
  command:'tray take {request.name}',undo:{command:'tray return {request.name}',ack:{mode:'exact',value:'done'}},
  observer,state}
const plan={format:'pangea.precise/3',abi:PY_ABI,deployment:'集中式',steps:[change],
  flow:"def run(topo,request,act):\n    act('use')\n    return {}"}
const bind=(id='lime')=>bindGuard({s:change,resource:JSON.stringify(['desk','{request.name}',[id]]),
  target:'desk',values:new Map(),observed:[],registered:[],render:apply,digest:operationDigest(plan),
  sample:{command:apply(observer.command),reply:reply(apply(observer.before))}})
async function folder(t){
  const root=await mkdtemp(join(tmpdir(),'observer-parser-'))
  t.after(()=>rm(root,{recursive:true,force:true}))
  return root
}

test('parser source is covered by approval and restricted to independently observable JSON identity',()=>{
  const edit=patch=>({...plan,steps:[{...change,state:{...state,...patch}}]})
  inspectOperation(plan)
  assert.notEqual(operationDigest(plan),operationDigest(edit({parser:parser+'\n'})))
  for(const patch of [{mode:'trim'},{identity:[]},{volatile:['name']},{parser:'def run(a,b,c): return {}'},
    {parser:parser+' '.repeat(16384)}])assert.throws(()=>inspectOperation(edit(patch)))
})

test('fresh compute-only sandboxes parse multiline stdout and fail closed on bad data',isolated,async()=>{
  const guard=await bind()
  assert.equal(guard.expectBefore,report())
  assert.equal(guard.after,report('lime','held'))
  assert.equal(await classifyGuard(guard,reply(report('lime','idle',22))),'before')
  assert.equal(await classifyGuard(guard,reply(report('lime','held',54))),'owned')
  for(const raw of [report('other','held'),report('lime','held',12,'new owner')])
    assert.equal(await classifyGuard(guard,reply(raw)),'foreign')
  const valid=reply(report('lime','held'))
  for(const row of [null,reply(''),reply('lime\nheld'),reply('lime\nheld\n0\none two\nextra'),
    {...valid,stdout_truncated:true},{...valid,stderr:'diagnostic'},{...valid,exit_code:1}])
    assert.equal(await classifyGuard(guard,row),'unknown')
  for(const code of ['return act("write")','return request','import os','return True','return {"n":2**62}'])
    await assert.rejects(parseObservation('def compute(stdout):\n    '+code,'wire'))
  await assert.rejects(bind('other'),/identity/)
  assert.throws(()=>validateGuard({...guard,parsed:{...guard.parsed,abi:'different'}}))
})

test('indexed list and tuple identities preserve every adjacent record, key, type and position',isolated,async()=>{
  const list='def compute(stdout):\n    return [dict(name=k,mode=v) for k,v in (row.split() for row in stdout.splitlines())]'
  const tuple='def compute(stdout):\n    return tuple(stdout.split())'
  const before='lime idle\nother occupied',after='lime held\nother occupied'
  for(const [source,key] of [[list,'value.0.name'],[tuple,'value.0']]){
    const guard=await bindGuard({s:{observer,state:{parser:source,mode:'json',identity:[key],after}},
      sample:{reply:reply(before),command:apply(observer.command)},target:'desk',
      resource:JSON.stringify(['desk','{request.name}',['lime']]),render:apply,digest:operationDigest(plan)})
    assert.ok(Array.isArray(JSON.parse(guard.parsed.after).value))
    assert.equal(await classifyGuard(guard,reply(after)),'owned')
    for(const bad of ['lime held','lime held\nother idle','other occupied\nlime held','lime held\nother occupied\nthird held'])
      assert.equal(await classifyGuard(guard,reply(bad)),'foreign')
    assert.throws(()=>validateGuard({...guard,identity:['value.00.name']}))
    assert.throws(()=>validateGuard({...guard,volatile:['value.0']}))
  }
  await assert.rejects(parseObservation('def compute(stdout):\n    return "held"',after),/bounded result/)
})

for(const fault of ['bad parser','wrong device','wrong identity','reopen']){
  test('gateway parser ownership on '+fault,isolated,async t=>{
    const guard=await bind()
    const target='desk',dir=await folder(t),sessionId=randomUUID(),key=randomBytes(32)
    let live=report(),undos=0,conflict=false
    const exec=async(device,command,o)=>{
      assert.equal(device,target)
      if(o.phaseLabel==='cleanup'){
        assert.equal(command,apply(change.undo.command))
        undos++
        live=report('lime','idle',42)
        return {...reply('done'),ack_matches:true}
      }
      assert.equal(o.safetyPhase,'probe_readonly')
      assert.equal(command,guard.probe)
      return {...reply(live),command,target:conflict?'other':device,command_id:randomUUID()}
    }
    const options={dir,sessionId,key,exec,lockDir:join(dir,'locks'),exclusive:new Set([target]),
      topology:{id:sessionId,nodes:{desk:{id:target,ssh:{ip:sessionId+'.invalid'}}}}}
    let journal=openJournal(options)
    try{
      const undo={target,command:apply(change.undo.command),guard,ack:change.undo.ack}
      const begin=()=>journal.begin(undo,apply(change.command))
      guard.parser=parser.replace('int(tick)','10')
      await assert.rejects(begin(),/reference values/)
      guard.parser=parser
      const journal_id=await begin()
      live=report('lime','held',26)
      assert.equal(await journal.after(journal_id,reply('accepted')),'owned')
      await journal.close()
      const loaded=await readJournal(dir,sessionId,key)
      journal=openJournal({...options,loaded})
      const [item]=await journal.resume(guard.digest)
      conflict=fault==='wrong device'
      if(fault==='bad parser')live='lime\nheld\nbad'
      if(fault==='wrong identity')live=report('other','held')
      const result=await journal.restore(item)
      assert.equal(result.ok,fault==='reopen')
      assert.equal(undos,Number(fault==='reopen'))
      if(fault==='wrong identity'||fault==='wrong device'){
        conflict=false
        live=report('lime','held')
        assert.equal((await journal.restore(item)).state,'foreign')
        assert.equal(undos,0)
      }
    }finally{await journal.close()}
  })
}

test('an interrupted business worker leaves a complete raw transcript and an independently parsed undo',isolated,async t=>{
  const dir=await folder(t),key=randomBytes(32),transcriptPath=join(dir,'wire.jsonl')
  const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048,privateKeyEncoding:{type:'pkcs1',format:'pem'}})
  const clients=new Set(),calls=[]
  let pid,interrupted=false,mode='idle'
  const server=new ssh2.Server({hostKeys:[privateKey]},client=>{
    clients.add(client)
    client.on('error',()=>{}).once('close',()=>clients.delete(client))
    client.on('authentication',a=>a.accept()).on('ready',()=>client.on('session',accept=>{
      accept().on('exec',(open,_,{command})=>{
        const stream=open()
        calls.push(command)
        if(command===apply(change.command)){
          mode='held'
          interrupted=process.kill(pid,'SIGKILL')
          stream.close()
          return
        }
        if(command===apply(change.undo.command))mode='idle'
        stream.write(command===apply(observer.command)?report('lime',mode,calls.length):'done')
        stream.exit(0)
        stream.end()
      })
    }))
  })
  server.listen(0,'127.0.0.1')
  await once(server,'listening')
  t.after(async()=>{
    for(const c of clients)c.end()
    await new Promise(resolve=>server.close(resolve))
  })
  const ssh={ip:'127.0.0.1',port:server.address().port,auth_kind:'password',username:'local',password:'local'}
  const session=await startGatewaySession({sessionId:'case',transcriptPath,recoveryKey:key,exclusiveTargets:['desk'],
    resolvedTopology:{id:'local',nodes:{desk:{id:'desk',ssh}}},journalLockDir:join(dir,'locks')})
  const gateway=async(route,body={})=>{
    const response=await fetch(session.gatewayUrl+route,{method:'POST',body:JSON.stringify(body),
      headers:{authorization:'Bearer '+session.token}})
    const data=await response.json()
    assert.equal(response.status,200,JSON.stringify(data))
    return data
  }
  try{
    await assert.rejects(runGatewayOperation(plan,{approve:operationDigest(plan),gateway,onSpawn:id=>{pid=id},
      request:{name:'lime'},topo:{host:'desk',deployment:'集中式'}}))
    assert.equal(interrupted,true)
    assert.throws(()=>process.kill(pid,0),{code:'ESRCH'})
    assert.equal(mode,'idle')
  }finally{await session.close()}
  const data=await readJournal(dir,'case',key)
  assert.ok(data.complete)
  const {checks}=data.entries[0]
  const wire=(await readFile(transcriptPath,'utf8')).trim().split('\n').map(line=>JSON.parse(line))
  const reads=wire.filter(x=>x.phase==='observe')
  assert.deepEqual(reads.map(x=>x.stdout),[report(),report('lime','held',3),report('lime','held',4),report('lime','idle',6)])
  assert.deepEqual(reads.map(x=>x.command_id),checks.flatMap(c=>c.ids))
  assert.deepEqual(checks.map(c=>c.ownership),['eligible','task','task','baseline'])
  const hash=string=>createHash('sha256').update(string).digest('hex')
  assert.ok(checks.every((c,i)=>c.parserSha256===hash(parser)&&c.parsedSha256&&c.rawSha256===hash(reads[i].stdout)))
  assert.equal(calls.filter(c=>c===apply(change.undo.command)).length,1)
})
