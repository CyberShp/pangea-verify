import {test} from 'node:test'
import assert from 'node:assert/strict'
import {describeRehearsal,rehearseOperation} from '../src/index.js'
import {PY_ABI} from '../src/precision-worker.js'

const deployment='集中式'
const topo={deployment,node:'station'}
const query={format:'pangea.precise/4',deployment,
  steps:[{op:'send',target:['topo','node'],builder:'table list',effect:'query'}],outputs:{value:['strip',['ref',0]]}}
const hardware=process.platform==='darwin'&&process.arch==='arm64'

test('rehearsal uses per-prompt inputs and receipts, never a caller-supplied transport',async()=>{
  let opened=0
  const options={topo,request:{},transport:{send:()=>{opened++}}}
  assert.equal(describeRehearsal(query).runtime.available,true)
  assert.deepEqual(describeRehearsal(query).fields,[{name:'topo.node',path:['topo','node'],target:true}])
  const {pending,status}=await rehearseOperation(query,options)
  assert.equal(status,'waiting')
  assert.equal(pending.target,'station')
  assert.equal(pending.command,'table list')
  const answers=[{token:pending.token,reply:'  available \n'}]
  const out=await rehearseOperation(query,{...options,answers})
  assert.equal(out.status,'completed')
  assert.equal(out.result.value,'available')
  assert.equal(opened,0)
  assert.equal(out.trace.length,1)
  for(const patch of [{request:{id:1}},{topo:{...topo,node:'another'}},{answers:answers.concat(answers)}]){
    await assert.rejects(rehearseOperation(query,{...options,answers,...patch}),/重新开始/)
  }
  await assert.rejects(rehearseOperation(query,{...options,answers:[{token:pending.token,reply:'x'.repeat(9000)}]}),/容量/)
  const other=structuredClone(query)
  other.steps[0].builder='table list more'
  await assert.rejects(rehearseOperation(other,{...options,answers}),/重新开始/)
  const aborted=AbortSignal.abort(new Error('stop trial'))
  await assert.rejects(rehearseOperation(query,{...options,signal:aborted}),/stop trial/)
})

test('rehearsal follows a Python change, recovery, invalid replies and earlier edits', {skip:!hardware},async()=>{
  const plan={format:'pangea.precise/4',deployment,abi:PY_ABI,
    flow:"def run(topo, request, act):\n    return {'value': act('acquire').strip()}",
    steps:[{op:'send',name:'acquire',target:'topo.node',effect:'change',offline:true,after:['start'],max:1,finish:true,
      command:'lease take {request.id}',argv:['lease','take','{request.id}'],params:{'request.id':{type:'label'}},
      undo:{command:'lease give {request.id}',argv:['lease','give','{request.id}'],ack:{mode:'trim',value:'ok'}}}]}
  assert.equal(describeRehearsal(plan).runtime.abi,PY_ABI)
  const answers=[]
  const run=()=>rehearseOperation(plan,{topo,request:{id:'desk'},answers})
  const one=await run()
  assert.equal(one.pending.phase,'change')
  answers.push({token:one.pending.token,reply:' ready '})
  const two=await run()
  assert.equal(two.pending.phase,'cleanup')
  assert.equal(two.pending.command,'lease give desk')
  answers.push({token:two.pending.token,reply:'error'})
  const failed=await run()
  assert.equal(failed.status,'failed')
  assert.equal(failed.outcome,'recovery')
  assert.equal(failed.trace[1].accepted,false)
  answers[1].reply='ok\n'
  const out=await run()
  assert.equal(out.result.value,'ready')
  assert.equal(out.trace[1].accepted,true)
  answers[0].reply=' another '
  await assert.rejects(run(),/重新开始/)
  answers.pop()
  answers[0].reply={exit_code:9,stdout:''}
  const next=await run()
  assert.equal(next.pending.phase,'cleanup')
  answers.push({token:next.pending.token,reply:'ok'})
  assert.equal((await run()).status,'failed')
})

