import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { generateKeyPairSync } from 'node:crypto'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import ssh2 from 'ssh2'
import { startGatewaySession } from '../src/harness.js'
import { validateSkipOnExit, confirmedRefusal } from '../src/precision-ack.js'
import { operationDigest, runGatewayOperation } from '../src/precise-runtime.js'
import { PY_ABI } from '../src/precision-worker.js'

const { privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }
})

async function openSession(t, reply) {
  const directory = await mkdtemp(path.join(tmpdir(), 'pv-receipts-'))
  const transcriptPath = path.join(directory,'events.jsonl')
  const commands = [], states = []
  const server = new ssh2.Server({hostKeys:[privateKey]}, client => {
    client.on('error',()=>{})
    client.on('authentication',auth=>auth.accept())
    client.on('ready',()=>client.on('session',accept=>{
      accept().on('exec',(open,_,{command})=>{
        commands.push(command)
        reply(command,open())
      })
    }))
  })
  server.listen(0,'127.0.0.1')
  await once(server,'listening')
  const ssh = {ip:'127.0.0.1',port:server.address().port,username:'local',auth_kind:'password',password:'fixture'}
  const gateway = await startGatewaySession({
    transcriptPath,
    resolvedTopology:{nodes:{lab:{id:'lab',ssh}}},
    onStateChange({phase,registeredCleanups}) {
      states.push([phase,registeredCleanups.map(item=>item.command)])
    }
  })
  t.after(async()=>{
    await gateway.close()
    await new Promise(resolve=>server.close(resolve))
    await rm(directory,{force:true,recursive:true})
  })
  async function post(route,body={},status=200) {
    const response = await fetch(gateway.gatewayUrl+route,{
      method:'POST', headers:{Authorization:'Bearer '+gateway.token,'Content-Type':'application/json'},
      body:JSON.stringify(body),
    })
    const result = await response.json()
    assert.equal(response.status,status,JSON.stringify(result).slice(0,300))
    return result
  }
  const write=(command,expected_count,skipOnExit,status)=>post('/exec-with-cleanup',{
    command,target:'lab',expected_count,
    undo:{target:'lab',command:command+' back',skipOnExit,ack:{mode:'trim',value:'done'}},
  },status)
  const transcript=async()=> (await readFile(transcriptPath,'utf8')).trim().split('\n').map(row=>JSON.parse(row))
  return {commands,states,post,write,transcript}
}

test('no-effect exits require explicit nonzero statuses and a complete device exit',()=>{
  validateSkipOnExit(undefined)
  validateSkipOnExit([1,77,255])
  for(const invalid of [null,false,[],[0],[256],[1.5],['22'],[17,17],Array.from({length:17},(_,i)=>i+1)]){
    assert.throws(()=>validateSkipOnExit(invalid))
  }
  const base={success:false,exit_code:17,timed_out:false}
  assert.equal(confirmedRefusal(base,[17]),true)
  assert.equal(confirmedRefusal(base,undefined),false)
  for(const change of [{timed_out:true},{exit_code:null},{aborted:true},{blocked:true},{error:'disconnect'},{success:true}]){
    assert.equal(confirmedRefusal({...base,...change},[17]),false)
  }
})

test('a confirmed refusal withdraws only that change under the gateway write lock', async t=>{
  const {post,write,commands,states,transcript}=await openSession(t,(cmd,stream)=>{
    const refused = cmd.endsWith('existing')
    stream.write(refused?'unchanged\n':'done\n')
    if(refused)stream.stderr.write('already present\n')
    stream.exit(refused?71:0)
    stream.end()
  })
  await write('unit invalid',0,[0],400)
  assert.deepEqual(commands,[])
  const refusal=await write('unit existing',0,[71])
  assert.equal(refusal.exit_code,71)
  assert.equal(refusal.stderr,'already present\n')
  assert.equal(refusal.stdout,'unchanged\n')
  assert.equal(refusal.success,false)
  assert.equal(refusal.cleanup_skipped,true)
  assert.equal(refusal.cleanup_count,0)
  assert.equal((await post('/status')).phase,'probe_readonly')
  assert.deepEqual(states,[['armed',['unit existing back']],['probe_readonly',[]]])
  assert.equal((await write('unit alpha',0,[71])).cleanup_count,1)
  assert.equal((await write('unit existing',1,[71])).cleanup_count,1)
  assert.equal((await post('/status')).phase,'armed')
  assert.equal((await write('unit bravo',1,[71])).cleanup_count,2)
  const result=await post('/run-cleanups')
  assert.equal(result.status,'ok')
  assert.deepEqual(result.steps.map(s=>s.ack_matches),[true,true])
  assert.deepEqual(commands,['unit existing','unit alpha','unit existing','unit bravo','unit bravo back','unit alpha back'])
  const events=await transcript()
  assert.deepEqual(events.filter(e=>e.cleanup_skipped).map(e=>e.command),['unit existing','unit existing'])
})

test('an unknown exit or missing SSH exit status retains recovery, even when stderr is clipped', async t=>{
  const {post,write,commands}=await openSession(t,(cmd,stream)=>{
    if(cmd.endsWith('back')){
      stream.write('done')
      stream.exit(0)
    }else if(cmd.endsWith('uncertain')){
      stream.stderr.write('x'.repeat(17000))
      stream.exit(72)
    }
    stream.end()
  })
  const first=await write('unit uncertain',0,[71])
  assert.equal(first.stderr_truncated,true)
  assert.equal(first.exit_code,72)
  assert.equal(first.cleanup_count,1)
  const second=await write('unit incomplete',1,[71])
  assert.equal(second.success,false)
  assert.equal(second.exit_code==null,true)
  assert.equal(second.cleanup_count,2)
  assert.equal((await post('/run-cleanups')).ok,true)
  assert.deepEqual(commands,['unit uncertain','unit incomplete','unit incomplete back','unit uncertain back'])
})

const deployment='集中式'
const base={op:'send',target:'topo.node',raw:true,max:5}
const flowPlan={
  format:'pangea.precise/3',abi:PY_ABI,deployment,
  flow:`def run(topo,request,act):
    decisions=[]
    for item in request['items']:
        state = act('prior', item=item)
        if state['exit_code']==0 and state['stdout']=='occupied':
            continue
        if state['exit_code'] != 73 or state['stderr'] != 'free':
            raise RuntimeError('unexpected reply')
        reply = act('reserve', item=item)
        decisions.append([item,reply['exit_code'],reply['stdout'],reply['stderr']])
    act('finish')
    return {'receipts':decisions}`,
  steps:[
    {...base,name:'prior',command:'device {item} -q',effect:'query',after:['start','reserve','prior']},
    {...base,name:'reserve',command:'device {item} -a',effect:'change',after:['prior'],baseline:'prior',
      claim:{absentCodes:[73]},undo:{command:'device {item} -b',skipOnExit:[71],ack:{mode:'trim',value:'done'}}},
    {...base,name:'finish',command:'device -p',effect:'query',finish:true,after:['reserve','prior']},
  ],
}
const supported = process.platform==='darwin' && process.arch==='arm64'
function runPlan(gateway,items,onSpawn) {
  return runGatewayOperation(flowPlan,{approve:operationDigest(flowPlan),gateway,topo:{node:'lab',deployment},request:{items},onSpawn})
}
test('a legacy gateway cannot be used for a semantic action even on a fresh session',
  {skip:!supported}, async t=>{
    const {post,commands}=await openSession(t,(_cmd,stream)=>stream.end())
    const legacy=async(route,body)=>{
      const result=await post(route,body)
      delete result.semantic_receipts
      return result
    }
    await assert.rejects(runPlan(legacy,['item']),/网关不支持/)
    assert.deepEqual(commands,[])
  })

test('an isolated worker receives device exits and two paired acknowledgements straddle a refused write',
  {skip:!supported}, async t=>{
    const {post,commands}=await openSession(t,(cmd,stream)=>{
      if (cmd.endsWith(' -q')){
        stream.stderr.write('free')
        stream.exit(73)
      }else if(cmd==='device race -a'){
        stream.stderr.write('occupied')
        stream.exit(71)
      }else{
        stream.write('done\n')
        stream.exit(0)
      }
      stream.end()
    })
    const outcome=await runPlan(post,['one','race','two'])
    assert.deepEqual(outcome.result.receipts,[['one',0,'done\n',''],['race',71,'','occupied'],['two',0,'done\n','']])
    assert.deepEqual(commands,[
      'device one -q','device one -a','device race -q','device race -a',
      'device two -q','device two -a','device -p','device two -b','device one -b',
    ])
  })

test('a raw action never delivers a truncated reply to the Python parser',
  {skip:!supported}, async t=>{
    const {post,commands}=await openSession(t,(cmd,stream)=>{
      if(cmd.endsWith(' -q')) {
        stream.stderr.write('free')
        stream.exit(73)
      }else{
        stream.write(cmd.endsWith(' -a')?'x'.repeat(16500):'done')
        stream.exit(0)
      }
      stream.end()
    })
    await assert.rejects(runPlan(post,['one']),/回执无效/)
    assert.deepEqual(commands,['device one -q','device one -a','device one -b'])
  })

test('SIGKILL after the second mutation leaves preexisting and concurrently acquired resources intact',
  {skip:!supported}, async t=>{
    const before={kept:'service',other:'service'}
    const live=new Map(Object.entries(before))
    let worker,killed=false,interrupted
    const {post,commands,transcript}=await openSession(t,(cmd,stream)=>{
      const [,item,op]=cmd.split(' ')
      if(op==='-q'){
        const occupied=live.has(item)
        if(occupied) stream.write('occupied')
        else stream.stderr.write('free')
        stream.exit(occupied?0:73)
      }else if(op==='-a'){
        if(item==='race')live.set(item,'concurrent')
        if(live.has(item)){
          stream.stderr.write('occupied')
          stream.exit(71)
        }else{
          live.set(item,'test')
          if(item==='two'){
            interrupted=Object.fromEntries(live)
            killed=process.kill(worker,'SIGKILL')
          }
          stream.write('done')
          stream.exit(0)
        }
      }else if(op==='-b'){
        live.delete(item)
        stream.write('done')
        stream.exit(0)
      }else stream.exit(0)
      stream.end()
    })
    await assert.rejects(runPlan(post,['kept','one','race','two'],pid=>{worker=pid}),
      /Python|EPIPE/)
    assert.equal(killed,true)
    assert.throws(()=>process.kill(worker,0),{code:'ESRCH'})
    assert.deepEqual(interrupted,{...before,one:'test',two:'test',race:'concurrent'})
    assert.deepEqual(Object.fromEntries(live),{...before,race:'concurrent'})
    assert.deepEqual(commands,[
      'device kept -q','device one -q','device one -a','device race -q','device race -a',
      'device two -q','device two -a','device two -b','device one -b',
    ])
    const events=await transcript()
    assert.deepEqual(events.filter(e=>e.phase==='cleanup').map(e=>[e.command,e.ack_matches]),
      [['device two -b',true],['device one -b',true]])
    assert.equal((await post('/run-cleanups')).status,'ok')
    assert.equal(commands.length,9)
    t.diagnostic(JSON.stringify({before,interrupted,after:Object.fromEntries(live),signal:'SIGKILL',worker,commands}))
  })

test('a faulty worker cannot force a change after its own baseline found an existing resource',
  {skip:!supported}, async t=>{
    const {post,commands}=await openSession(t,(_cmd,stream)=>{
      stream.write('occupied')
      stream.exit(0)
      stream.end()
    })
    const plan={...flowPlan,flow:`def run(topo,request,act):
    act('prior',item='kept')
    act('reserve',item='kept')
    act('finish')
    return {}`}
    await assert.rejects(runGatewayOperation(plan,{approve:operationDigest(plan),gateway:post,
      topo:{deployment,node:'lab'},request:{}}),{outcome:'policy'})
    assert.deepEqual(commands,['device kept -q'])
    assert.equal((await post('/status')).registered_cleanups_count,0)
  })
