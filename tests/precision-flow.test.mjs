import test from 'node:test'
import assert from 'node:assert/strict'
import { compileFlow, publicData } from '../src/precision-flow.js'
import { inspectOperation, operationDigest, resolveBindings, runGatewayOperation, runOperation } from '../src/precise-runtime.js'

const deployment='分布式'
const topo={deployment,node:'m1'}
const read={name:'look',target:'topo.node',command:'meter show',after:['start'],max:1,finish:true}
const single=(fields={},body='return {"reply": act("look")}')=>compileFlow({
  flow:'def run(topo, request, act):\n    '+body,
  actions:[{...read,...fields}]
},deployment)
const simulated=calls=>({simulated:true,async send(item){calls.push(item); return {stdout:'ok'}}})
const targets=(path,data)=>resolveBindings(single({target:path}),{deployment,...data}).map(x=>x.target)

test('nested value and map key targets stay inside the selected subtree',()=>{
  const data={
    selected:'left',
    groups:{
      left:[{'device.map':{a:{'ref.*':[{id:'m1'}]},b:{'ref.*':[{id:'m2'}]}}}],
      right:[{'device.map':{c:{'ref.*':[{id:'outside'}]}}}]
    },
    'literal.*.@key':'m3'
  }
  const path='topo.groups[topo.selected].*["device.map"]'
  assert.deepEqual(targets(path+'.@key',data),['a','b'])
  assert.deepEqual(targets(path+'.*["ref.*"][0].id',data),['m1','m2'])
  assert.deepEqual(targets('topo["literal.*.@key"]',data),['m3'])
  assert.deepEqual(targets('topo.nodes.*.id',{nodes:[{id:'m1'},{id:'m2'}]}),['m1','m2'])
  assert.deepEqual(targets('topo.nodes.*.*',{nodes:[['m1'],['m2']]}),['m1','m2'])
})

test('ambiguous, unbound, prototype and oversized target collections fail closed',()=>{
  const path='topo.groups.*.units.@key'
  for(const groups of [
    [],[{units:[]}],[{units:{}}],[{units:{a:1}},{units:{a:2}}],
    [{units:{a:1}},{}],[{units:{'not a word':1}}],
    [{units:JSON.parse('{"__proto__":{"forbidden":true}}')}],
    Array.from({length:13},(_,i)=>({units:Object.fromEntries(Array.from({length:5},(_,j)=>['n'+i+'_'+j,1]))}))
  ])assert.throws(()=>targets(path,{groups}))
  for(const target of ['request.members.@key','topo.@key','topo.groups.@key.id','topo.groups.*.constructor',
    'topo.groups.*["prototype"]','topo.groups.*["__proto__"]','topo.groups.*.units[topo.choice]']){
    assert.throws(()=>inspectOperation(single({target})),target)
  }
  assert.throws(()=>targets('topo.groups.*.length',{groups:[['a']]}))
  assert.throws(()=>targets('topo.groups.*.toString',{groups:[{}]}))
  assert.equal(Object.prototype.forbidden,undefined)
})

test('worker may send only to a bound key using a reviewed fixed chain and scalar arguments',async()=>{
  const data={deployment,'分 组.*':[{units:{m1:{},m2:{}}}],other:'m3',pool:{a:{id:'k7'}},choice:'a'}
  const action={
    target:'topo["分 组.*"].*.units.@key',subcommands:['group','item'],
    command:'meter --area={request["zone.name"]} group {idx} item show id={topo.pool[topo.choice].id} code={request["a } b"]}',
    after:['start','look'],max:2
  }
  const plan=single(action,'return {"data": [act("look", node=k, idx=i) for i, k in enumerate(topo["分 组.*"][0]["units"])]}')
  const info=inspectOperation(plan)
  assert.match(info.lines[0],/^#1 .*固定子工具 group → item，动作 show/s)
  assert.equal(info.selectors.length,1)
  const request={'zone.name':'outer','a } b':'r1'}
  const calls=[]
  const res=await runOperation(plan,{topo:data,request,transport:simulated(calls)})
  assert.deepEqual(res.result,{data:['ok','ok']})
  assert.deepEqual(calls,[
    {target:'m1',command:'meter --area=outer group 0 item show id=k7 code=r1'},
    {target:'m2',command:'meter --area=outer group 1 item show id=k7 code=r1'}
  ])
  const bad=single(action,'return {"reply": act("look",node=topo["other"],idx=0)}')
  await assert.rejects(runOperation(bad,{topo:data,request,transport:simulated(calls)}),/Unbound target/)
  assert.equal(calls.length,2)
})

test('gateway must authorize every bound key before any action',async()=>{
  const plan=single({target:'topo.devices.@key'},'return {"reply": act("look",node="m1")}')
  const routes=[]
  const gateway=async route=>{
    routes.push(route)
    return {phase:'probe_readonly',registered_cleanups_count:0,nodes:{m1:{has_ssh:true}}}
  }
  await assert.rejects(runGatewayOperation(plan,{topo:{deployment,devices:{m1:{},m2:{}}},request:{},
    gateway,approve:operationDigest(plan)}),/未绑定/)
  assert.deepEqual(routes,['/status'])
})

test('ordinary commands, direct numeric indices, flags and explicit subcommands are unambiguous',()=>{
  for(const command of ['meter show','meter 0 status','meter 2:3 probe','meter --slot {idx} list --kind local',
    'meter {request.index} query key={value}','meter --zone={zone} read','meter show name={k}']){
    assert.equal(inspectOperation(single({command})).writes,0,command)
  }
  for(const command of ['meter show delete','meter show --delete','meter --delete 1 show','meter update show',
    'meter mystery show','meter {verb}','meter s{verb}','meter show | echo','meter show ; echo','meter show --{option}',
    'meter show\nexit','meter {idx} --shell show','bash show','dash show','powershell.exe show','python3.14 show',
    'env sh show','meter 2 sh show','meter show set-config','meter {n} --exec=tool query','meter set id={k}']){
    assert.throws(()=>inspectOperation(single({command})),command)
  }
  for(const subcommands of [['set'],['delete'],['show'],['bash'],['shell'],['set-data'],['x','missing']]){
    assert.throws(()=>inspectOperation(single({subcommands,command:'meter '+subcommands[0]+' show'})))
  }
})

test('index and dynamic word validation run before transport even with valid scalar text',async()=>{
  const calls=[]
  const transport=simulated(calls)
  let started=false
  await assert.rejects(runOperation(single({command:'meter {request.i} show'}),{
    topo,request:{i:'set'},transport,onSpawn(){started=true}
  }),/decimal prefix index/)
  assert.equal(started,false)
  for(const [command,value] of [['meter {v} show','delete'],['meter {v} show','1.5'],
    ['meter {v} show','9007199254740992'],['meter show {v}','delete'],['meter show id={v}','x;id']]){
    const plan=single({command},'return {"reply":act("look", v=request["v"])}')
    await assert.rejects(runOperation(plan,{topo,request:{v:value},transport}),e=>e.outcome==='policy')
  }
  assert.deepEqual(calls,[])
})

const mutation=(undo='meter --slot {request.i} group delete id={key}')=>compileFlow({
  flow:'def run(topo, request, act):\n    act("look")\n    act("change",key="k3")\n    return {"reply":act("verify")}',
  actions:[
    {...read,finish:false},
    {name:'change',target:'topo.node',after:['look'],max:1,subcommands:['group'],
      command:'meter --slot {request.i} group create id={key}',undo,ack:'gone:{key}'},
    {...read,name:'verify',after:['change']}
  ]
},deployment)

test('only a same-scope recovery can arm a write and it runs even on a lost receipt',async()=>{
  for(const undo of ['meter --slot 2 group delete id={key}','meter --slot {key} group delete id={key}',
    'meter --slot {request.i} other delete id={key}','meter --slot {request.i} group show id={key}',
    'meter --slot {request.i} group delete id={other}'])assert.throws(()=>inspectOperation(mutation(undo)))
  const log=[]
  const transport={
    async send(item){log.push(item.command);return {stdout:'ok'}},
    async write(item,undo){log.push(undo,item.command);throw Error('lost receipt')},
    async cleanup(){log.push('cleanup')}
  }
  await assert.rejects(runOperation(mutation(),{topo,request:{i:4},transport}),/lost receipt/)
  assert.deepEqual(log,['meter show',{target:'m1',command:'meter --slot 4 group delete id=k3',ack:{mode:'exact',value:'gone:k3'}},
    'meter --slot 4 group create id=k3','cleanup'])
})

test('worker receives business data verbatim without account fields or inline credentials',async()=>{
  const visible={user_count:3,private_zone:'abc',token_size:4,auth_kind:'none',address:'z',ip:'127.0.0.1',path:'/home/example'}
  const credentials={username:'x',sshPassword:'x',apiKey:'x',privateKey:'x',password_encrypted:{v:1},passphrase:'x',
    Authorization:'x',authToken:'x',secret:'x',credential:'x',agent_path:'x'}
  const payload={...visible,...credentials,children:[{...visible,...credentials}]}
  const expected={...visible,children:[visible]}
  assert.deepEqual(publicData(payload),expected)
  assert.deepEqual(publicData(['ssh://demo:example@host','-----BEGIN PRIVATE KEY-----','Bearer x']),[null,null,null])
  const plan=single({},'act("look")\n    return {"t":topo["data"],"r":request}')
  const res=await runOperation(plan,{topo:{...topo,data:payload},request:payload,transport:simulated([])})
  assert.deepEqual(res.result,{t:expected,r:expected})
})

test('sensitive device output never reaches the worker and armed recovery still runs',async()=>{
  let cleanup=0
  const transport={
    async send(){return {stdout:'user_count=1 token_size=8'}},
    async write(){return {stdout:'{"password":"example"}'}},
    async cleanup(){++cleanup}
  }
  await assert.rejects(runOperation(mutation(),{topo,request:{i:1},transport}),
    e=>e.outcome==='policy'&&e.message==='Device reply contains credential material')
  assert.equal(cleanup,1)
})
