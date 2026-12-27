import test from 'node:test'
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {generateKeyPairSync, randomBytes} from 'node:crypto'
import {mkdtemp,readFile,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import ssh2 from 'ssh2'
import {inspectState,bindGuard,validateGuard,classifyGuard} from '../src/precision-state.js'
import {readJournal} from '../src/precision-journal.js'
import {startGatewaySession} from '../src/harness.js'
import {runGatewayOperation,operationDigest} from '../src/precise-runtime.js'
import {PY_ABI} from '../src/precision-worker.js'

const before={location:{key:'lake'},users:[],revision:4,available:true}
const after={...before,available:false,holder:'run-673'}
const render=s=>s.replaceAll('{request.key}','lake')
const reply=stdout=>({stdout,stderr:'',exit_code:0})
const prior=reply(JSON.stringify(before))
const watch=reply('kept')
const item={op:'send',name:'acquire',effect:'change',after:['start'],finish:true,max:1,
  target:'topo.host',command:'cabinet take {request.key}',
  undo:{command:'cabinet return {request.key}',ack:{mode:'exact',value:'done'}},
  observer:{command:'cabinet current {request.key}',before:prior.stdout,
    watch:[{command:'cabinet monitor neighbor',before:watch.stdout}]},
  state:{mode:'json',identity:['location.key'],volatile:['revision'],instance:'holder',after:JSON.stringify(after)}}
const bind=(s=item,prev=prior)=>bindGuard({
  s,resource:'lake',target:'demo',values:new Map(),observed:[],registered:[],render,digest:'4'.repeat(64),
  sample:{command:render(s.observer.command),reply:prev,watch:[{command:s.observer.watch[0].command,reply:watch}]},
})

test('Only bound JSON identity and reviewed scalar noise survive independent observation',()=>{
  const g=bind()
  assert.equal(g.extra,true)
  assert.equal(g.expectBefore,prior.stdout)
  assert.equal(g.watch[0].expectBefore,watch.stdout)
  assert.equal(classifyGuard(g,reply(JSON.stringify({...before,revision:11})),[watch]),'before')
  assert.equal(classifyGuard(g,reply(JSON.stringify({...after,revision:20})),[watch]),'owned')
  for(const delta of [{holder:'other'},{location:{key:'elsewhere'}},{users:['foreign']},{extra:true}]){
    assert.equal(classifyGuard(g,reply(JSON.stringify({...after,...delta})),[watch]),'foreign')
  }
  for(const bad of [{...prior,exit_code:1},{...prior,timed_out:true},{...prior,stderr:'failed'},
    {...prior,stdout_truncated:true},reply('{"duplicate":1,"duplicate":1}'),
    reply(JSON.stringify({...after,revision:undefined})),reply(JSON.stringify({...after,location:{}}))]){
    assert.equal(classifyGuard(g,bad,[watch]),'unknown')
  }
  assert.equal(classifyGuard(g,{...prior,timed_out:true},[reply('other')]),'foreign')
  assert.equal(classifyGuard(g,reply(JSON.stringify({...after,holder:'taken'})),[null]),'foreign')
  assert.equal(classifyGuard(g,reply(JSON.stringify(after)),[null]),'unknown')
  for(const delta of [{expectBefore:'pretend'},{stable:'4'.repeat(64)},
    {volatile:['users']},{volatile:['holder']},{identity:['constructor']},{extra:false}]){
    assert.throws(()=>validateGuard({...g,...delta}))
  }
  assert.throws(()=>bind(item,{...prior,exit_code:1}))
  assert.throws(()=>bind(item,reply(JSON.stringify({...before,holder:'run-673'}))))
  assert.throws(()=>bind(item,reply(JSON.stringify({...before,location:{key:'other'}}))))
})

test('Protected business observations cannot be borrowed from another target or mixed with claimed baselines',()=>{
  const query={name:'keep',target:'topo.host',effect:'query',command:'cabinet monitor neighbor'}
  const change={...item,state:{...item.state,watch:['keep']}}
  const inspect=(s,q)=>inspectState(s,{args:[]},[q,s],()=>[])
  inspect(change,query)
  assert.throws(()=>inspect(change,{...query,target:'topo.another'}))
  assert.throws(()=>inspect({...change,claim:{absentText:['idle']}},query))
  assert.throws(()=>inspect({...change,baseline:'keep'},query))
})

const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048,privateKeyEncoding:{type:'pkcs1',format:'pem'}})
async function setup(t){
  const root=await mkdtemp(join(tmpdir(),'observer-test-'))
  const connections=new Set()
  const sessions=new Set()
  const state={object:before,neighbor:watch.stdout,commands:[]}
  const server=new ssh2.Server({hostKeys:[privateKey]},client=>{
    connections.add(client)
    client.on('error',()=>{}).once('close',()=>connections.delete(client))
    client.on('authentication',a=>a.accept()).on('ready',()=>client.on('session',accept=>{
      accept().on('exec',(open,_,{command})=>{
        const stream=open()
        state.commands.push(command)
        let text='done'
        if(command==='cabinet current lake')text=JSON.stringify(state.object)
        else if(command==='cabinet monitor neighbor')text=state.neighbor
        else if(command==='cabinet take lake'){
          state.object=after
          if(state.interrupt){
            state.interrupt()
            stream.close()
            return
          }
        }else if(command==='cabinet return lake')state.object=before
        stream.write(text)
        stream.exit(state.queryFails?1:0)
        stream.end()
      })
    }))
  })
  server.listen(0,'127.0.0.1')
  await once(server,'listening')
  const key=randomBytes(32)
  const ssh={ip:'127.0.0.1',port:server.address().port,auth_kind:'password',username:'fixture',password:'fixture'}
  const topo={id:'trial',nodes:{demo:{id:'demo',ssh}}}
  const connect=async(name='case',exclusive=true)=>{
    const dir=join(root,name)
    const transcriptPath=join(dir,'wire')
    const session=await startGatewaySession({
      sessionId:name,transcriptPath,resolvedTopology:topo,journalLockDir:join(root,'locks'),
      recoveryKey:key,exclusiveTargets:exclusive?['demo']:[]})
    sessions.add(session)
    const post=async(route,body={},code=200)=>{
      const r=await fetch(session.gatewayUrl+route,{method:'POST',headers:{authorization:'Bearer '+session.token},body:JSON.stringify(body)})
      const data=await r.json()
      assert.equal(r.status,code,JSON.stringify(data))
      return data
    }
    const put=(guard=bind(),status=200)=>post('/exec-with-cleanup',{
      target:'demo',command:render(item.command),expected_count:0,
      undo:{...item.undo,target:'demo',command:render(item.undo.command),guard}},status)
    return {dir,key,post,put,session,transcriptPath}
  }
  t.after(async()=>{
    for(const s of sessions)await s.close()
    for(const c of connections)c.end()
    await new Promise(resolve=>server.close(resolve))
    await rm(root,{recursive:true,force:true})
  })
  return {connect,state}
}

for(const conflict of ['existing','shared','unknown','collision']){
  test('Independent observer refuses before any write: '+conflict,async t=>{
    const {connect,state}=await setup(t)
    const {put,session}=await connect()
    const g=bind()
    if(conflict==='existing')state.object=after
    if(conflict==='shared')state.neighbor='different'
    if(conflict==='unknown')state.queryFails=true
    if(conflict==='collision')g.watch[0].command=render(item.undo.command)
    const fail=await put(g,409)
    if(conflict!=='collision')assert.ok(fail.error.includes(conflict),fail.error)
    assert.equal(session.getRegisteredCleanups().length,0)
    assert(!state.commands.some(c=>[render(item.command),render(item.undo.command)].includes(c)))
    if(conflict==='collision')assert.deepEqual(state.commands,[])
  })
}

test('Protected gateway lease excludes legacy writers and incumbent legacy work prevents acquisition',async t=>{
  const {connect,state}=await setup(t)
  const ordinary=await connect('a',false)
  const legacy={target:'demo',command:'cabinet tidy neighbor'}
  await ordinary.post('/register-cleanup',legacy)
  const guarded=await connect('b')
  await guarded.put(bind(),409)
  assert.deepEqual(state.commands,[])
  await ordinary.session.close()
  const other=await connect('c')
  assert.equal((await other.put()).state,'owned')
  const untrusted=await connect('d',false)
  await untrusted.post('/register-cleanup',legacy,409)
  await untrusted.post('/exec-with-cleanup',{target:'demo',expected_count:0,
    command:'cabinet edit neighbor',undo:legacy},409)
  assert.equal(untrusted.session.getRegisteredCleanups().length,0)
  assert(!state.commands.includes('cabinet edit neighbor'))
  state.object={...after,holder:'later'}
  assert.equal((await other.post('/run-cleanups')).status,'failed')
  await other.session.close()
  await untrusted.post('/register-cleanup',legacy,409)
  assert(!state.commands.includes(render(item.undo.command)))
})

test('First business action changes the device. Python dies before reply, host observes and recovers independently',
  {skip:process.platform!=='darwin'||process.arch!=='arm64',timeout:15000},async t=>{
    const {connect,state}=await setup(t)
    const {post,session,dir,key,transcriptPath}=await connect()
    let pid,interrupted,signalled
    state.interrupt=()=>{
      interrupted={...state.object}
      signalled=process.kill(pid,'SIGKILL')
    }
    const plan={format:'pangea.precise/3',abi:PY_ABI,deployment:'集中式',
      flow:"def run(topo,request,act):\n    act('acquire')\n    return {}",steps:[item]}
    await assert.rejects(runGatewayOperation(plan,{approve:operationDigest(plan),gateway:post,
      topo:{host:'demo',deployment:plan.deployment},request:{key:'lake'},onSpawn:id=>{pid=id}}))
    assert.equal(signalled,true)
    assert.throws(()=>process.kill(pid,0),{code:'ESRCH'})
    assert.deepEqual(interrupted,after)
    assert.deepEqual(state.object,before)
    assert.equal(state.neighbor,watch.stdout)
    assert.equal((await post('/run-cleanups')).status,'ok')
    await session.close()
    const wire=(await readFile(transcriptPath,'utf8')).trim().split('\n').map(r=>JSON.parse(r))
    const requests=wire.filter(r=>r.phase!=='observe')
    assert.deepEqual(requests.map(r=>r.command),[render(item.command),render(item.undo.command)])
    assert.ok(requests[0].exit_code==null&&!requests[0].success)
    assert.equal(requests[0].stdout,'')
    assert.equal(requests[1].phase,'cleanup')
    const journal=await readJournal(dir,'case',key)
    const {guard,checks}=journal.entries[0]
    assert.equal(guard.extra,true)
    assert.equal(journal.complete,true)
    assert.deepEqual(checks.map(c=>c.when),['baseline','post','prior','verify'])
    assert.deepEqual(checks.map(c=>c.ownership),['eligible','task','task','baseline'])
    assert.deepEqual(checks.flatMap(c=>c.ids),wire.filter(r=>r.phase==='observe').map(r=>r.command_id))
    t.diagnostic(JSON.stringify({signal:'SIGKILL',interrupted,final:state.object,protected:state.neighbor,
      businessCount:1,cleanupCount:1,observations:checks,ack:requests[0].exit_code??null}))
  })
