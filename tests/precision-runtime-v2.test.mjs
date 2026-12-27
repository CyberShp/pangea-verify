import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import ssh2 from 'ssh2'
import { startGatewaySession } from '../src/harness.js'
import { checkAck } from '../src/precision-ack.js'
import { inspectOperation, resolveInput, resolveBindings, runOperation, runGatewayOperation, operationDigest } from '../src/precise-runtime.js'

function scenario() {
  const topo = {
    deployment:'分布式',
    zone:'z7', catalog:{z7:{seats:[{label:'spare',host:'backup'},{label:'desk',host:'chosen',interfaces:[31,47]}]}},
    desired:'desk', slot:1,
  }
  const collection=['topo','catalog',['topo','zone'],'seats']
  const selected=[...collection,['find','label',['topo','desired']]]
  const target=[...selected,'host']
  const port=[...selected,'interfaces',['topo','slot']]
  const send=builder=>({op:'send',target,builder})
  const reserve=key=>({
    ...send(['format','table add name=', ['request',key],' port=',port]),
    undo:send(['format','table delete name=', ['request',key]]),
  })
  const plan={
    format:'pangea.precise/2', deployment:topo.deployment,
    steps:[
      send('table show'),
      {op:'check',test:['eq',['strip',['ref',0]],'ready']},
      reserve('first'),
      {op:'parse',parser:['unpack',['split',['strip',['ref',2]],','],2]},
      {op:'check',test:['eq',['get',['ref',3],0],'accepted']},
      reserve('second'),
      send('table query'),
      {op:'check',test:['eq',['strip',['ref',6]],'done']},
    ],
    outputs:{job:['get',['ref',3],1],port},
  }
  return {topo,plan,request:{first:'a',second:'b'}}
}

test('v2 resolves nested selector records once, preserving both the target and associated inputs',async()=>{
  const {topo,plan,request}=scenario()
  const info=inspectOperation(plan)
  assert.equal(info.selectors.length,3)
  const inputs=info.inputPaths.filter(path=>path[0]==='topo')
  assert.deepEqual(inputs.map(path=>resolveInput(path,topo)),['z7','desk','chosen',1,47])
  assert.equal(resolveInput(info.selectors[1].collection,topo), topo.catalog.z7.seats)
  assert.throws(()=>resolveInput(['request','slot'],topo))
  assert.throws(()=>resolveInput(['topo','constructor'],topo))
  assert.deepEqual(info.selectors[1],{collection:['topo','catalog',['topo','zone'],'seats'],by:['topo','desired'],field:'label'})
  assert.ok(info.inputs.includes('topo.catalog[topo.zone].seats[find(label=topo.desired)].interfaces[topo.slot]'))
  assert.deepEqual(resolveBindings(plan,topo).map(x=>x.target),Array(6).fill('chosen'))
  topo.catalog.z7.seats.reverse()
  const items=[],pending=[],replies=['ready','accepted,aa','ok','done']
  const result=await runOperation(plan,{topo,request,transport:{
    send:async item=>{
      items.push(item)
      // A mid-flight change cannot redirect any later writes or recovery.
      topo.desired='spare'
      topo.slot=0
      request.second='c'
      plan.steps[5].target=['topo','zone']
      return {stdout:replies.shift()}
    },
    arm:async list=>pending.push(...list),
    cleanup:async()=>items.push(...pending.reverse()),
  }})
  assert.deepEqual(result.result,{job:'aa',port:47})
  assert.deepEqual(items.map(row=>row.target),Array(6).fill('chosen'))
  assert.deepEqual(items.map(row=>row.command),['table show','table add name=a port=47',
    'table add name=b port=47','table query','table delete name=b','table delete name=a'])
})

test('v2 rejects invalid selector keys, repeated matches, and dangling inputs before dispatch',async()=>{
  for (const change of [
    t=>t.zone='constructor',
    t=>t.zone='bad value',
    t=>t.desired='missing',
    t=>t.catalog.z7.seats.push({label:'desk',host:'selected'}),
    t=>t.slot=-1,
    t=>t.slot=5,
    t=>t.slot='0',
    t=>delete t.catalog.z7.seats[1].interfaces,
  ]) {
    const {topo,plan,request}=scenario()
    change(topo)
    let calls=0
    await assert.rejects(runOperation(plan,{topo,request,transport:{send(){calls++}}}))
    assert.equal(calls,0)
  }
})

test('v2 validates write ownership, scope and dependency on readbacks',()=>{
  for (const damage of [
    p=>p.steps[0].undo=p.steps[2].undo,
    p=>p.steps[2].undo.target=['topo','other'],
    p=>p.steps[2].undo.builder[2]=['request','second'],
    p=>p.steps[2].undo.builder[1]='table query name=',
    p=>delete p.steps[2].undo,
    p=>p.steps[1].test=['eq',1,1],
    p=>p.steps[7].test=['eq',['ref',0],'ok'],
    p=>p.steps.push({op:'arm',cleanup:[p.steps[2].undo]}),
    p=>p.steps[0].target=['topo','records',['request','index']],
    p=>p.steps[0].target=['topo','records',['find','__proto__',['topo','desired']]],
    p=>p.steps[0].builder=['format','table show',['request','first']],
    p=>p.steps[5]=p.steps[2],
    p=>p.format='pangea.precise/1',
  ]) {
    const {plan}=scenario()
    damage(plan)
    assert.throws(()=>inspectOperation(plan),String(damage))
  }
})

test('v2 pairs each dispatch with its own recovery, including a missing reply, and checks exact field counts',async()=>{
  for (const [reply,outcome] of [['','parse'],['accepted,a,x','parse'],['denied,a','condition'],[null,'transport']]) {
    const {topo,plan,request}=scenario()
    const calls=[]
    const transport={
      async send(item) {
        calls.push(item.command)
        if (item.command==='table show') return {stdout:'ready'}
        if (reply===null) throw new Error('lost connection')
        return {stdout:reply}
      },
      async arm(items) {calls.push(items[0].command)},
      async cleanup() {calls.push('cleanup')},
    }
    await assert.rejects(runOperation(plan,{topo,request,transport}),{outcome})
    assert.deepEqual(calls,['table show','table delete name=a','table add name=a port=47','cleanup'])
  }
})

async function loopback(t,handler,{maxCalls,onStateChange}={}) {
  const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048,privateKeyEncoding:{type:'pkcs1',format:'pem'}})
  const clients=new Set()
  const device=new ssh2.Server({hostKeys:[privateKey]},client=>{
    clients.add(client)
    client.on('close',()=>clients.delete(client)).on('error',()=>{})
    client.on('authentication',ctx=>ctx.accept())
    client.on('ready',()=>client.on('session',accept=>accept().on('exec',(start,_reject,info)=>{
      const stream=start()
      const response=handler(info.command)
      if (response) stream.write(response)
      stream.exit(response===null?1:0)
      stream.end()
    })))
  })
  await new Promise((resolve,reject)=>device.on('error',reject).listen(0,'127.0.0.1',resolve))
  const dir=await mkdtemp(path.join(tmpdir(),'gateway-undo-'))
  let session
  t.after(async()=>{
    await session?.close({runCleanups:false})
    for (const client of clients) client.end()
    await new Promise(resolve=>device.close(resolve))
    await rm(dir,{recursive:true,force:true})
  })
  const node={id:'chosen',role:'controller',ssh:{ip:'127.0.0.1',port:device.address().port,username:'demo',auth_kind:'password',password:'fixture'}}
  session=await startGatewaySession({
    resolvedTopology:{nodes:{chosen:node}},maxCalls,onStateChange,transcriptPath:path.join(dir,'events'),
  })
  async function gateway(route,payload) {
    const r=await fetch(session.gatewayUrl+route,{method:'POST',headers:{Authorization:'Bearer '+session.token},body:JSON.stringify(payload)})
    const data=await r.json()
    if (!r.ok) throw new Error(data.error)
    return data
  }
  const {plan,request,topo}=scenario()
  return {session, gateway, plan, run:()=>runGatewayOperation(plan,{approve:operationDigest(plan),gateway,request,topo})}
}

for (const mode of ['normal','truncated','budget','cleanup-failed','registration-failed']) {
  test('v2 gateway registration and loopback SSH recovery '+mode,async t=>{
    const calls=[],states=[]
    const {run,session}=await loopback(t,cmd=>{
      calls.push(cmd)
      if(cmd==='table show') return 'ready'
      if(cmd==='table query') return 'done'
      if(mode==='truncated') return ''
      if(mode==='cleanup-failed'&&cmd==='table delete name=b') return null
      return 'accepted,aa'
    },{
      maxCalls:mode==='budget'?2:10,
      onStateChange:async state=>{
        states.push([state.phase,state.registeredCleanups.length])
        if(mode==='registration-failed'&&state.registeredCleanups.length===2) throw new Error('persistence failed')
      },
    })
    const partial=['truncated','budget','registration-failed'].includes(mode)
    if(mode==='normal') {
      const result=await run()
      assert.deepEqual(result.result,{job:'aa',port:47})
      assert.equal(result.command_ids.length,4)
    } else {
      await assert.rejects(run(),mode==='cleanup-failed'?/恢复未完成/:mode==='truncated'?{outcome:'parse'}:{outcome:'transport'})
    }
    const expected=['table show','table add name=a port=47',...partial?[]:['table add name=b port=47','table query','table delete name=b'],'table delete name=a']
    assert.deepEqual(calls,expected)
    assert.deepEqual(states[0],['probe_readonly',0])
    assert.deepEqual(states[1],['armed',1])
    assert.equal(session.getRegisteredCleanups().length,partial?1:2)
    const audit=await session.runCleanups({onlyPending:true})
    assert.equal(audit.status,mode==='cleanup-failed'?'failed':'ok')
    assert.deepEqual(calls,expected)
    const log=(await readFile(session.transcriptPath,'utf8')).trim().split('\n').map(x=>JSON.parse(x))
    assert.deepEqual(log.map(x=>x.command),expected)
    assert.equal(log.filter(x=>x.phase==='cleanup').length,partial?1:2)
  })
}

test('paired gateway refuses unsafe actions and waits for in-flight writes on concurrent recovery',async t=>{
  const calls=[]
  let release,admit
  const ready=new Promise(resolve=>{admit=resolve})
  const continueWrite=new Promise(resolve=>{release=resolve})
  const {gateway,session}=await loopback(t,cmd=>{
    calls.push(cmd)
    return 'ok'
  },{
    onStateChange:async state=>{
      if(state.phase==='armed') {
        admit()
        await continueWrite
      }
    },
  })
  const item={target:'chosen',command:'table add name=a',expected_count:0,undo:{target:'chosen',command:'table delete name=a'}}
  const write=data=>gateway('/exec-with-cleanup',data)
  await assert.rejects(write({...item,expected_count:1}))
  await assert.rejects(write({...item,undo:{target:'chosen',kind:'noop'}}))
  await assert.rejects(write({...item,command:'reboot'}))
  assert.equal(session.getPhase(),'probe_readonly')
  assert.equal(session.getRegisteredCleanups().length,0)
  const response=write(item)
  await Promise.race([ready,response.then(()=>assert.fail('write did not wait'))])
  const concurrent=[session.runCleanups(),session.runCleanups()]
  try {
    await assert.rejects(write({...item,expected_count:1}))
    assert.deepEqual(calls,[])
  } finally {
    release()
  }
  await response
  const [one,two]=await Promise.all(concurrent)
  assert.deepEqual(two,one)
  assert.equal(one.status,'ok')
  assert.equal(one.steps.length,1)
  assert.deepEqual(calls,['table add name=a','table delete name=a'])
  await assert.rejects(write({...item,expected_count:1}))
  const rows=(await readFile(session.transcriptPath,'utf8')).trim().split('\n').map(x=>JSON.parse(x))
  assert.deepEqual(rows.map(x=>x.blocked),[true,false,false])
})

test('v2 rejects aliases before sending and treats final unpack failures as parsing failures',async()=>{
  const {topo,plan,request}=scenario()
  let calls=0
  const transport={send:async()=>{ calls++; return {stdout:'ready'} }}
  for (const second of [request.first,'unsafe value']) {
    await assert.rejects(runOperation(plan,{topo,request:{...request,second},transport}))
  }
  assert.equal(calls,0)
  topo.enabled=true
  plan.steps=plan.steps.slice(0,2)
  plan.steps.push({op:'check',test:['eq',['topo','enabled'],true]})
  plan.outputs={id:['get',['unpack',['split',['ref',0],','],2],0]}
  await assert.rejects(runOperation(plan,{topo,request,transport}),{outcome:'parse'})
  assert.equal(calls,1)
})

test('recovery acknowledgments have a closed schema, visible rules and exact wire semantics',async()=>{
  const {plan,request,topo}=scenario()
  const exact={mode:'exact',value:'DONE\r\n'}
  const trim={mode:'trim',value:'DONE'}
  assert.equal(checkAck(undefined,''),true)
  assert.equal(checkAck({mode:'ignore'},'unclear'),true)
  assert.equal(checkAck(exact,'DONE'),false)
  assert.equal(checkAck(exact,'DONE\r\n'),true)
  assert.equal(checkAck(trim,' DONE\n'),true)
  assert.equal(checkAck(trim,undefined),false)
  assert.equal(checkAck(trim,''),false)
  assert.equal(checkAck(trim,'DON'),false)
  for (const ack of [null,{},false,'OK',[],{mode:'ignore',value:'OK'},{mode:'regexp',value:'OK'},
    ...['',' ','A\nB','A\u0000','A\t','A\u007F','A'.repeat(161),1].map(value=>({mode:'exact',value}))]) {
    plan.steps[2].undo.ack=ack
    assert.throws(()=>checkAck(ack,'OK'))
    assert.throws(()=>inspectOperation(plan))
  }
  plan.steps[2].undo.ack=exact
  plan.steps[5].undo.ack=trim
  const {lines}=inspectOperation(plan)
  assert.ok(lines[2].includes('恢复回显 严格等于 "DONE\\r\\n"'))
  assert.ok(lines[5].includes('恢复回显 去除首尾空白后等于 "DONE"'))
  const pending=[],replies=['ready','accepted,aa','accepted,bb','done']
  await runOperation(plan,{topo,request,transport:{
    send:async()=>({stdout:replies.shift()}),
    arm:async items=>pending.push(...items),
    cleanup:async()=>assert.deepEqual(pending.map(item=>item.ack),[exact,trim]),
  }})
  request.second=request.first
  await assert.rejects(runOperation(plan,{topo,request,transport:{}}),/同一恢复对象/)
})

for (const [mode,answer] of [['confirmed','  DONE\r\n'],['declined','DENIED'],['missing',''],['cut',' '.repeat(17000)+'DONE']]) {
  test('gateway checks exit-zero recovery without changing the SSH receipt, '+mode,async t=>{
    const calls=[]
    const {run,session,plan,gateway}=await loopback(t,cmd=>{
      calls.push(cmd)
      if(cmd==='table show')return 'ready'
      if(cmd==='table query')return 'done'
      if(cmd==='table delete name=b')return answer
      if(cmd==='table delete name=a')return 'DONE\r\n'
      return 'accepted,aa'
    })
    await assert.rejects(gateway('/exec-with-cleanup',{
      target:'chosen',command:'table add name=x',expected_count:0,
      undo:{target:'chosen',command:'table delete name=x',ack:{mode:'unknown'}},
    }),/恢复回显规则无效/)
    assert.equal(session.getRegisteredCleanups().length,0)
    assert.deepEqual(calls,[])
    plan.steps[2].undo.ack={mode:'exact',value:'DONE\r\n'}
    plan.steps[5].undo.ack={mode:'trim',value:'DONE'}
    const ok=mode==='confirmed'
    if(ok) assert.deepEqual((await run()).result,{job:'aa',port:47})
    else await assert.rejects(run(),/恢复未完成/)
    const entries=session.getRegisteredCleanups()
    assert.deepEqual(entries.map(e=>e.ack),[plan.steps[2].undo.ack,plan.steps[5].undo.ack])
    const report=await session.runCleanups({onlyPending:true})
    assert.equal(report.status,ok?'ok':'failed')
    assert.deepEqual(report.steps.map(s=>[s.exit_code,s.ok,s.ack_matches]),[[0,ok,ok],[0,true,true]])
    assert.deepEqual(calls.slice(4),['table delete name=b','table delete name=a'])
    const events=(await readFile(session.transcriptPath,'utf8')).trim().split('\n').map(x=>JSON.parse(x))
    const receipt=events.find(e=>e.command_id===report.steps[0].command_id)
    assert.equal(receipt.success,true)
    assert.equal(receipt.exit_code,0)
    assert.equal(receipt.ack_matches,ok)
    assert.equal(receipt.stdout_truncated,mode==='cut')
    if(mode!=='cut')assert.equal(receipt.stdout,answer)
  })
}

test('a gateway lacking recovery acknowledgment support cannot silently approve a strict plan',async()=>{
  const {plan,request,topo}=scenario()
  plan.steps[2].undo.ack={mode:'exact',value:'DONE'}
  const replies=['ready','accepted,aa','accepted,bb','done']
  const gateway=async(route,item)=>{
    if(route==='/status')return {phase:'probe_readonly',registered_cleanups_count:0,nodes:{chosen:{has_ssh:true}}}
    if(route==='/run-cleanups')return {ok:true,status:'ok',steps:[{ok:true,ack_matches:true},{ok:true}]}
    return {...item,success:true,exit_code:0,command_id:'id-'+replies.length,stdout:replies.shift(),cleanup_count:item.expected_count+1}
  }
  await assert.rejects(runGatewayOperation(plan,{request,topo,approve:operationDigest(plan),gateway}),/恢复未完成/)
})
