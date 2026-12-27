import assert from 'node:assert/strict'
import { test } from 'node:test'
import { compileFlow } from '../src/precision-flow.js'
import { inspectOperation,runOperation,runGatewayOperation } from '../src/precise-runtime.js'

const deployment='集中式'
const topo={deployment,host:'lab',other:'lab2'}
const q={name:'scan',effect:'query',target:'topo.host',max:1,after:['start'],finish:true}
function pack(actions,steps='return {"data":act("scan")}'){
  const flow='def run(topo,request,act):\n    '+steps.split('\n').join('\n    ')
  return compileFlow({actions,flow},deployment)
}
const run=(plan,request,seen,replies)=>runOperation(plan,{topo,request,transport:{
  simulated:true,cleanup:async()=>seen.push('cleanup'),
  async send(item){seen.push(item.command);return replies.shift()},
  async write(item,undo){seen.push({item,undo});return replies.shift()}
}})
const reply=stdout=>({stdout,stderr:'',exit_code:0})

test('host renders distinct argv with spaces, fixed switches, roots and scalar constraints',async()=>{
  const plan=pack([{...q,argv:['meter','--batch','{request.path}','--factor={request.factor}','{request.units}','{request.caption}','','fixed phrase'],
    params:{'request.path':{type:'path',root:'/srv/samples'},'request.factor':{type:'uint',min:1,max:6},'request.units':{type:'list',values:['g','kg']},'request.caption':{type:'text'}}}])
  const input={path:'/srv/samples/temp/A',factor:2,units:['g','kg'],caption:'test reading'}
  const seen=[]
  assert.equal(inspectOperation(plan).structured,1)
  assert.deepEqual((await run(plan,input,seen,[reply('score')])).result,{data:'score'})
  assert.deepEqual(seen,["meter --batch /srv/samples/temp/A --factor=2 g,kg 'test reading' '' 'fixed phrase'"])
  for(const change of [{path:'/srv/samples/../bad'},{path:'/srv/samples-dup/one'},{path:'/srv/samples/a b'},
    {factor:7},{factor:'--attach'},{units:['kg','unknown']},{caption:'-n'},{caption:"a'b"},{caption:'a; b'}]){
    const trace=[]
    await assert.rejects(run(plan,{...input,...change},trace,[]))
    assert.deepEqual(trace,[])
  }
})

test('invalid argv, shell tools, dynamic switches, unbound values and token boundary drift fail before sending',()=>{
  for(const a of [
    {argv:[]},{argv:['meter','--{request.switch}']},{argv:['meter','--exec','x']},{argv:['meter','x|tool']},
    {argv:['python3.11','-c','hello']},{argv:['meter','x'],command:'meter x'},
    {argv:['meter','--value={name}'],params:{name:{type:'path',root:'/srv/lab'}}},
    {argv:['meter','{request.name}'],params:{'request.name':{type:'path',root:'/'}}},
    {argv:['meter','{request.x}'],params:{'request.x':{type:'uint',max:-1}}},
    {argv:['meter','{entry}'],params:{entry:{type:'device',from:'absent'}}},
    {argv:['meter','{entry}'],params:{other:{type:'id'}}}
  ])assert.throws(()=>inspectOperation(pack([{...q,...a}])))
  const plan=pack([{...q,argv:['meter','before']}])
  plan.steps[0].argv[1]='replacement'
  assert.throws(()=>inspectOperation(plan),/Inconsistent/)
})

test('reply-bound path arguments require an exact field on the same target, never substrings or stale observations',async()=>{
  const find={...q,argv:['crate','--scan'],finish:false,max:2,after:['start','scan'],raw:true}
  const detail={...q,name:'detail',after:['scan'],argv:['crate','--show','{source}'],
    params:{source:{type:'device',from:'scan',field:'UNIT'}}}
  const steps='act("scan")\nreturn {"data":act("detail", source=request["candidate"])}'
  const plan=pack([find,detail],steps)
  const request={candidate:'/dev/fixture12'}
  for(const raw of ['UNIT="/dev/fixture12" LABEL="one two"','[{"UNIT":"/dev/fixture12","label":"two"}]']){
    const seen=[]
    await run(plan,request,seen,[reply(raw),reply('yes')])
    assert.deepEqual(seen,['crate --scan','crate --show /dev/fixture12'])
  }
  for(const raw of [
    reply('FAKE="/dev/fixture12" UNIT="/dev/fixture123"'),
    reply('UNIT="/dev/fixture123"'),reply('UNIT="other" UNIT="/dev/fixture12"'),
    reply('{"UNIT":"old","UNIT":"/dev/fixture12"}'),
    {...reply('UNIT="/dev/fixture12"'),exit_code:1},
    {...reply('UNIT="/dev/fixture12"'),stderr:'partial result'}
  ]){
    const seen=[]
    await assert.rejects(run(plan,request,seen,[raw]),/latest complete/)
    assert.deepEqual(seen,['crate --scan'])
  }
  const stale=pack([find,detail],'act("scan")\n'+steps)
  const seen=[]
  await assert.rejects(run(stale,request,seen,[reply('UNIT="/dev/fixture12"'),reply('UNIT="changed"')]),/latest complete/)
  assert.deepEqual(seen,['crate --scan','crate --scan'])
  assert.throws(()=>inspectOperation(pack([find,{...detail,target:'topo.other'}],steps)),/same target/)
})

test('supplemental observer permits first-step mutation, different inverse, no worker probe or self-granted ownership',async()=>{
  const change={...q,effect:'change',argv:['admit','{request.unit}'],params:{'request.unit':{type:'id'}},
    undoArgv:['releaseunit','{request.unit}'],state:{after:'engaged'},
    observer:{command:'capacity inspect {request.unit}',before:'free'}}
  const plan=pack([change])
  const info=inspectOperation(plan)
  assert.equal(info.supplemental,1)
  assert.equal(info.structured,1)
  const seen=[]
  await run(plan,{unit:'valve7'},seen,[reply('ok')])
  assert.equal(seen.length,2)
  assert.equal(seen[0].item.command,'admit valve7')
  assert.equal(seen[0].undo.command,'releaseunit valve7')
  assert.equal(seen[0].undo.guard.probe,'capacity inspect valve7')
  assert.equal(seen[0].undo.guard.extra,true)
  assert.equal(seen[1],'cleanup')
  for(const bad of [{claim:{absentText:['free']}},{observer:{...change.observer,command:'admit {request.unit}'}},
    {undoArgv:['releaseunit','{other}']},{observer:undefined}]){
    assert.throws(()=>inspectOperation(pack([{...change,...bad}])))
  }
})


test('a gateway without independent observation support receives no command',async()=>{
  const plan=pack([{...q,effect:'change',argv:['hold','{request.id}'],undoArgv:['release','{request.id}'],
    state:{after:'occupied'},observer:{command:'inventory -p {request.id}',before:'unused'},ack:'ok'}])
  const routes=[]
  await assert.rejects(runGatewayOperation(plan,{
    approve:inspectOperation(plan).digest,topo,request:{id:'pool5'},
    async gateway(route){
      routes.push(route)
      return {phase:'probe_readonly',registered_cleanups_count:0,semantic_receipts:1,state_receipts:1,exclusive_targets:['lab']}
    }
  }),/网关不支持独立观测/)
  assert.deepEqual(routes,['/status'])
})

test('a protected observation cannot resolve to the write, including aliases supplied at runtime',async()=>{
  const plan=pack([{...q,effect:'change',argv:['rental','{request.id}'],undoArgv:['release','{request.id}'],
    state:{after:'engaged'},observer:{command:'meter {request.id}',before:'empty',watch:[{command:'rental static',before:'ok'}]}}])
  const seen=[]
  await assert.rejects(run(plan,{id:'static'},seen,[reply('written')]),/collides|separate/)
  assert.deepEqual(seen,[])
})

test('legacy string templates keep their restrictions, typed query arguments require actual observations',async()=>{
  const plan=pack([{...q,name:'scan',command:'plancheck -i {request.unit}',params:{'request.unit':{type:'device'}}}])
  const seen=[]
  await run(plan,{unit:'/dev/fiction55'},seen,[reply('active')])
  assert.deepEqual(seen,['plancheck -i /dev/fiction55'])
  await assert.rejects(run(plan,{unit:'/dev/../x'},[],[reply('active')]),/Path/)
  assert.throws(()=>inspectOperation(pack([{...q,command:'plancheck --exec good'}])),/Unsafe/)
  assert.throws(()=>inspectOperation(pack([{...q,command:'cat {request.unit}',params:{'request.unit':{type:'device'}}}])),/metadata/)
})
