import assert from 'node:assert/strict'
import {test} from 'node:test'
import {tmpdir} from 'node:os'
import {mkdtemp,writeFile,rm} from 'node:fs/promises'
import {join} from 'node:path'
import {learnPrecision} from '../src/precision.js'
import {requireEffects} from '../src/precision-agent.js'

test('live provider cannot issue a candidate without action semantics',()=>{
  for(const data of [{flow:'def run(...):',actions:[{command:'svc show'}]},
    {steps:[['send','d','topo.h','svc show']]}]) assert.throws(()=>requireEffects(data),/Explicit/)
})
for(const corrupt of [false,true])test('observe unfamiliar syntax through original process with independent effect review '+corrupt,async t=>{
  const project=await mkdtemp(join(tmpdir(),'semantic-'))
  t.after(()=>rm(project,{recursive:true,force:true}))
  await writeFile(join(project,'source.py'),[
    'def entry(topo, send, req):',
    '    code, data, err = send(topo["system"],"cabinet -N "+req["name"]+" --bits")',
    '    if code: raise RuntimeError(err)',
    '    return {"total":int(data)}'].join('\n'))
  const sample=(name,raw)=>({id:name,request:{name},replies:[raw]})
  const entry='source.entry'
  const candidate={action:'submit',entry,boundary:{callback:true,invoke:{args:['$topo','$wire','$request']},
    target:['args',0],command:['args',1],reply:'tuple'},
    flow:'def run(topo,request,act):\n    res=act("bits")\n    if res["exit_code"]: raise RuntimeError()\n    return {"total":int(res["stdout"])}',
    actions:[{name:'bits',effect:corrupt?'task':'query',raw:true,target:'topo.system',command:'cabinet -N {request.name} --bits',max:1,after:['start'],finish:true}],
    guide:'按资源名称采集状态并检查进程返回值。',
    samples:[sample('ab','9'),sample('cd','43'),sample('ef',{exit_code:7,stdout:'',stderr:'broken'})]}
  const review={entry,terminal:entry+'.callback',risks:[],selectors:[],sample:sample('gh','57'),effects:['query'],effectEvidence:'source.entry observes a counter only'}
  const turn=async({prompt})=>{
    const other=prompt.startsWith('Independent')
    if(other){
      assert.equal(JSON.parse(prompt.split('\n').at(-1)).originalCalls.length,1)
      assert.ok(!prompt.includes('"effect":"task"'))
    }
    return {session:other?'review':'author',protocol:'effects/1',answer:JSON.stringify(other?review:candidate),
      tools:[{tool:'read',status:'completed',file:'source.py'}]}
  }
  const learned=await learnPrecision({project,scripts:'.',topo:{deployment:'集中式',system:'rack'},trustedComparison:true},{turn})
  assert.equal(learned.quality.approved,!corrupt)
  if(corrupt)assert.match(learned.audit.error,/classification/)
  else assert.ok(learned.quality.checks.some(c=>c.name==='操作性质复核'))
})

test('advance reservation, original cleanup proof and rejected exit code are jointly required',async t=>{
  const project=await mkdtemp(join(tmpdir(),'semantic-'))
  t.after(()=>rm(project,{recursive:true,force:true}))
  await writeFile(join(project,'queueing.py'),[
    'def run(topo,request,wire):',
    '    key=request["key"]',
    '    def send(body,phase="worker"): return wire(topo["host"],"booking "+key+" "+body,phase)',
    '    if send("vacancy")[1]!="free": raise RuntimeError()',
    '    status,text,_=send("lease")',
    '    if status==7: raise RuntimeError()',
    '    try:',
    '        if text!="confirmed": raise RuntimeError()',
    '        return {"reserved":key}',
    '    finally: send("relinquish","cleanup")'].join('\n'))
  const entry='queueing.run'
  const sample=(key,...replies)=>({id:key,request:{key},replies})
  const success=k=>sample(k,'free','confirmed','')
  const response={action:'submit',entry,boundary:{callback:true,invoke:{args:['$topo','$request','$wire']},
    target:['args',0],command:['args',1],phase:['args',2],reply:'tuple'},guide:'检查资源空闲后进行临时占用并在退出前释放。',
    flow:'def run(topo,request,act):\n    if act("availability")!="free":raise RuntimeError()\n    x=act("obtain")\n    if x["exit_code"]==7 or x["stdout"]!="confirmed":raise RuntimeError()\n    return {"reserved":request["key"]}',
    actions:[{name:'availability',effect:'query',command:'booking {request.key} vacancy',target:'topo.host',after:['start'],max:1},
      {name:'obtain',effect:'change',command:'booking {request.key} lease',target:'topo.host',after:['availability'],max:1,finish:true,
       raw:true,baseline:'availability',claim:{absentText:['free']},undo:'booking {request.key} relinquish',skipOnExit:[7]}],
    samples:[success('ab'),success('cd'),sample('x','busy'),sample('y','free','?','')]}
  const review={entry,terminal:entry+'.callback',risks:[],selectors:[],sample:success('gh'),effects:['query','change'],effectEvidence:'queueing.run releases a temporary lease'}
  const turn=async({prompt})=>{
    const other=prompt.startsWith('Independent')
    if(prompt.includes('Original does not support skipping'))throw Error('disallowed recovery opt-out')
    return {session:other?'review':'author',protocol:'effects/1',answer:JSON.stringify(other?review:response),
      tools:[{tool:'read',status:'completed',file:'queueing.py'}]}
  }
  const invoke=()=>learnPrecision({project,scripts:'.',topo:{deployment:'集中式',host:'rack'},trustedComparison:true},{turn})
  const learned=await invoke()
  assert.equal(learned.quality.approved,true)
  assert.equal(learned.audit.exits.results[0].recovery,0)
  response.actions[1].skipOnExit=[8]
  await assert.rejects(invoke(),/disallowed recovery opt-out/)
})
