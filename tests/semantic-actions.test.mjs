import test from 'node:test'
import assert from 'node:assert/strict'
import {compileFlow,validateQueryTemplate} from '../src/precision-flow.js'
import {inspectOperation,runOperation} from '../src/precise-runtime.js'

const deployment='集中式'
const topo={deployment,targets:['west','east']}
const makePlan=(actions,body)=>compileFlow({
  actions:actions.map(a=>({max:1,target:'topo.targets.*',...a})),
  flow:'def run(topo, request, act):\n    '+body.join('\n    ')
},deployment)
const base={effect:'query',name:'base',command:'widget -R ring {tag} --map=any',after:['start'],raw:true}
const change={name:'apply',effect:'change',command:'widget -R ring {tag} carry {next}',undo:'widget -R ring {tag} carry {prior}',ack:'ok',
  after:['base'],baseline:'base',claim:{old:'prior'},finish:true}
const put=(tag='oak',prior='3',node='west')=>makePlan([base,change],[
  'act("base",node="west",tag="oak")',
  'return {"ack":act("apply",node="'+node+'",tag="'+tag+'",prior="'+prior+'",next=15)}'
])
const create={effect:'change',name:'create',command:'widget --feature {tag} --construct',undo:'widget --feature {tag} --retire',
  baseline:'base',claim:{absentCodes:[4],absentText:['']},raw:true,skipOnExit:[5],after:['base'],ack:'ok'}
const modify={effect:'change',name:'modify',ownedBy:'create',command:'widget --feature {tag} --scale={count}',after:['create'],finish:true}
const provision=(tag='oak',n='west')=>makePlan([base,create,modify],[
  'before=act("base",node="west",tag="oak")',
  'act("create",node="west",tag="oak")',
  'act("modify",tag="'+tag+'",node="'+n+'",count=7)',
  'return before'
])
function simulation(responses){
  const sent=[],pending=[],done=[]
  const next=item=>{sent.push(item);return responses.shift()||{stdout:'ok'}}
  const transport={simulated:true,send:async item=>next(item),
    write:async(item,undo)=>{
      pending.push(undo)
      const reply=next(item)
      if(reply.cleanup_skipped)pending.pop()
      return reply
    },
    cleanup:async()=>{while(pending.length)done.push(pending.pop())}
  }
  return {sent,done,run:plan=>runOperation(plan,{topo,request:{},transport})}
}

test('vocabulary-free query and one-shot actions retain structure, order and host restrictions',async()=>{
  const query={...base,command:'sensor'}
  const task={effect:'task',name:'once',command:'widget {tag} --zeta --unknown=signal -n {count}',after:['base'],finish:true}
  const plan=makePlan([query,task],['r=act("base",node="west")','act("once",node="east",tag="echo2",count=2)','return r'])
  const info=inspectOperation(plan)
  assert.ok(info.semantic)
  assert.equal(info.tasks,1)
  assert.equal(info.armed,false)
  const sim=simulation([{stdout:'no',exit_code:8,stderr:'message',command_id:'private'}])
  const outcome=await sim.run(plan)
  assert.deepEqual(outcome.result,{stdout:'no',exit_code:8,stderr:'message'})
  assert.deepEqual(outcome.actions.map(a=>a.effect),['query','task'])
  assert.deepEqual(sim.sent,[{target:'west',command:'sensor'},{target:'east',command:'widget echo2 --zeta --unknown=signal -n 2'}])
  assert.equal(sim.done.length,0)
  delete plan.steps[0].effect
  assert.throws(()=>inspectOperation(plan),/explicit effects/)
})
test('only observed old values on the same device and resource can authorize a reversible change',async()=>{
  const sim=simulation([{stdout:'level=3\n'}])
  const res=await sim.run(put())
  assert.equal(res.actions[1].effect,'change')
  assert.deepEqual(sim.sent.map(s=>s.command),['widget -R ring oak --map=any','widget -R ring oak carry 15'])
  assert.deepEqual(sim.done,[{target:'west',command:'widget -R ring oak carry 3',ack:{mode:'exact',value:'ok'}}])
  for(const plan of [put('cedar'),put('oak','3','east'),put('oak','33')]){
    const broken=simulation([{stdout:'level=3 336'}])
    await assert.rejects(broken.run(plan),/baseline/)
    assert.equal(broken.sent.length,1)
    assert.deepEqual(broken.done,[])
  }
})
test('subchanges can only borrow a confirmed successful creation on precisely the bound resource',async()=>{
  const plan=provision()
  const info=inspectOperation(plan)
  assert.equal(info.owned,1)
  assert.equal(info.writes,1)
  for(const line of [{exit_code:4,stderr:'missing',stdout:''},{exit_code:0,stderr:'',stdout:' \n'}]){
    const sim=simulation([line])
    const res=await sim.run(plan)
    assert.deepEqual(res.result,line)
    assert.equal(sim.sent.length,3)
    assert.equal(sim.done.length,1)
    assert.equal(sim.done[0].command,'widget --feature oak --retire')
    assert.deepEqual(sim.done[0].skipOnExit,[5])
  }
  for(const bad of [provision('cedar'),provision('oak','east')]){
    const sim=simulation([{stdout:''}])
    await assert.rejects(sim.run(bad),/owned creation/)
    assert.equal(sim.sent.length,2)
    assert.equal(sim.done.length,1)
  }
  const refused=simulation([{stdout:''},{stdout:'denied',exit_code:5,cleanup_skipped:true}])
  await assert.rejects(refused.run(plan),/owned creation/)
  assert.equal(refused.sent.length,2)
  assert.deepEqual(refused.done,[])
})
test('a present or indeterminate resource cannot arm creation or child changes',async()=>{
  for(const reply of [{stdout:'existing'},{stdout:'',exit_code:8},{stdout:'exists',exit_code:4}]){
    const sim=simulation([reply])
    await assert.rejects(sim.run(provision()),/absence/)
    assert.equal(sim.sent.length,1)
    assert.deepEqual(sim.done,[])
  }
  const plan=provision()
  plan.steps[0].command='widget'
  plan.flow=plan.flow.replace('act("base",node="west",tag="oak")','act("base",node="west")')
  plan.steps[1].claim={absentRow:'{tag}'}
  const occupied=simulation([{stdout:'elsewhere\nend oak post\n'}])
  await assert.rejects(occupied.run(plan),/already present/)
  assert.equal(occupied.sent.length,1)
  const free=simulation([{stdout:'elsewhere\n'}])
  await free.run(plan)
  assert.equal(free.done.length,1)
})
test('unknown syntax, mixed protocols, forged ownership, unbound recovery and injected options rejected',async()=>{
  for(const command of ['widget --{key}', 'widget # hi','widget; echo 4','{tool} --thing','widget --exec=example','widget | tee x','widget && true','widget ../extra']){
    assert.throws(()=>validateQueryTemplate(command),command)
  }
  assert.deepEqual(validateQueryTemplate('unit --key={p0} {p1} --new'),{tool:'unit',args:['p0','p1']})
  for(const field of [{effect:'task'},{effect:'mystery'},{undo:'other --tag {tag}'},{undo:'widget --tag {wrong}'},
    {claim:{}},{claim:{absentRow:'foreign'}},{baseline:'modify'},{skipOnExit:[0]}]){
    assert.throws(()=>inspectOperation(makePlan([base,{...create,...field},modify],['return {}'])))
  }
  for(const field of [{ownedBy:'base'},{command:'widget --feature {other}'},{resource:'alt/{tag}'},{target:'topo.other'}]){
    assert.throws(()=>inspectOperation(makePlan([base,create,{...modify,...field}],['return {}'])))
  }
  for(const value of ['--extra','bad option','x;command','x/y/../z']){
    const sim=simulation([{stdout:'3'}])
    await assert.rejects(sim.run(put('oak',value)),/Invalid single/)
    assert.equal(sim.sent.length,1)
  }
})

test('a confirmed refusal consumes its baseline and a truncated query cannot establish absence',async()=>{
  const retry=makePlan([base,{...create,after:['base','create'],max:2,finish:true}],[
    'act("base",node="west",tag="oak")',
    'act("create",node="west",tag="oak")',
    'return act("create",node="west",tag="oak")'
  ])
  const stale=simulation([{stdout:''},{stdout:'',exit_code:5,cleanup_skipped:true}])
  await assert.rejects(stale.run(retry),/fresh matching baseline/)
  assert.equal(stale.sent.length,2)
  assert.deepEqual(stale.done,[])
  const cut=simulation([{stdout:'',stdout_truncated:true}])
  await assert.rejects(cut.run(provision()),/Incomplete device response/)
  assert.equal(cut.sent.length,1)
})

test('worker death during a child write unwinds the new object only, preserving an existing resource',async()=>{
  const plan=provision()
  plan.steps[0].command='widget'
  plan.flow=plan.flow.replace('act("base",node="west",tag="oak")','act("base",node="west")')
  plan.steps[1].claim={absentRow:'{tag}'}
  const resources=new Map([['existing',31]])
  let worker,recovery,cleaned=0,killed=false
  const transport={
    simulated:true,
    async send(item){
      if(item.command==='widget')return {stdout:[...resources.keys()].join('\n')}
      assert.equal(item.command,'widget --feature oak --scale=7')
      assert.equal(recovery.command,'widget --feature oak --retire')
      resources.set('oak',7)
      killed=process.kill(worker,'SIGKILL')
      await new Promise(resolve=>setTimeout(resolve,35))
      return {stdout:'ok'}
    },
    async write(item,undo){
      recovery=undo
      assert.equal(item.command,'widget --feature oak --construct')
      resources.set('oak',0)
      return {stdout:'ok'}
    },
    async cleanup(){
      cleaned++
      if(recovery.target==='west'&&recovery.command==='widget --feature oak --retire')resources.delete('oak')
    }
  }
  await assert.rejects(runOperation(plan,{topo,request:{},transport,onSpawn:pid=>{worker=pid}}))
  assert.ok(killed)
  assert.equal(cleaned,1)
  assert.deepEqual([...resources],[['existing',31]])
})

test('one dynamic group cannot confer ownership in a different namespace',async()=>{
  const scopedBase={...base,command:'widget --pool {group}'}
  const scopedCreate={...create,command:'widget --pool {group} --construct {tag}',undo:'widget --pool {group} --retire {tag}',claim:{absentRow:'{tag}'},finish:true}
  const broken=makePlan([{...scopedBase,command:'widget --pool {unrelated}'},scopedCreate],['return {}'])
  assert.throws(()=>inspectOperation(broken),/Baseline scope/)
  const mismatch=makePlan([scopedBase,scopedCreate],[
    'act("base",node="west",group="north")',
    'return act("create",node="west",tag="oak",group="south")'
  ])
  const sim=simulation([{stdout:'available'}])
  await assert.rejects(sim.run(mismatch),/baseline/)
  assert.equal(sim.sent.length,1)
  assert.deepEqual(sim.done,[])
})
