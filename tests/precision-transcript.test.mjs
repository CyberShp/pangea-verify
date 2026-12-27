import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,realpath,rm,mkdir} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {spawnSync} from 'node:child_process'
import {compileCandidate} from '../src/precision-agent.js'
import {learnPrecision,compareOperation} from '../src/precision.js'
import {describeRehearsal,rehearseOperation} from '../src/precision-rehearsal.js'
import {inspectOperation,operationDigest,runGatewayOperation,runHostedOperation,runOperation} from '../src/precise-runtime.js'
import {originalRecord} from '../src/precision-transcript.js'
import {validateProcess} from '../src/precision-evidence.js'

const topo={deployment:'集中式',node:'box'}
const request={group:'central'}
const entry='tasks.measure'
const boundary={process:true,target:['$topo','node'],invoke:{args:[{$path:['$request','group']}]}}
const record={cwd:'assets',stdin:'inherit',stdout:'pipe',stderr:'pipe'}
const action={name:'scan',target:'topo.node',effect:'query',record,
  argv:['gradual','--brief','{request.group}'],max:1,after:['start'],finish:true}
const candidate={action:'submit',entry,boundary,channel:'transcript',guide:'提取指定分组的简短汇总，清除首尾空白。',
  actions:[action],flow:'def run(topo,request,act):\n    return {"value":act("scan").strip()}'}
const plan=compileCandidate(candidate,topo.deployment,true)
const approve=operationDigest(plan)
const fail={stdout:'',stderr:'problem',exit_code:4}
const cli=(input,flags=[])=>{
  const res=spawnSync(process.execPath,[path.join(import.meta.dirname,'../bin/cli.mjs'),'rehearse-precision',...flags],{
    env:{...process.env,PANGEA_VERIFY_GATEWAY_URL:'http://127.0.0.1:1',PANGEA_VERIFY_GATEWAY_TOKEN:'unused'},
    input:JSON.stringify(input),encoding:'utf8',timeout:30000})
  assert.ifError(res.error)
  return {status:res.status,...(res.status===0?{result:JSON.parse(res.stdout)}:{error:res.stderr})}
}

test('data-only remains unavailable to public and host adapters even if they claim simulation or approval',async()=>{
  assert.equal(inspectOperation(plan).recordOnly,true)
  assert.equal(inspectOperation(plan).replayOnly,true)
  assert.equal(describeRehearsal(plan).recordOnly,true)
  const calls=[]
  const record=(...args)=>{calls.push(args);throw Error('unexpected device adapter call')}
  for(const precisionReplay of [true,false]){
    const options={topo,request,approve,gateway:record,precisionReplay,admit:record,onSpawn:record,
      transport:{simulated:true,precisionReplay,frame:record,send:record,write:record,cleanup:record}}
    await assert.rejects(runOperation(plan,options),/内置模拟器/)
    await assert.rejects(runGatewayOperation(plan,options),/不能发送到网关/)
    await assert.rejects(runHostedOperation({plan,approve,topo,request},options),/不能提交给宿主/)
  }
  assert.deepEqual(calls,[])
})

test('no one-field downgrade, launcher, mixed channel, path escaping, shell syntax, unsafe flags or host undo',()=>{
  for(const delta of [{channel:'device'},{channel:undefined},{format:'pangea.precise/3'}]){
    assert.throws(()=>inspectOperation({...plan,...delta}))
  }
  const {channel,...dropped}=plan
  assert.throws(()=>inspectOperation(dropped))
  const {record:ignored,...old}=action
  const compile=(s,extra={})=>compileCandidate({...candidate,...extra,actions:[s]},topo.deployment,true)
  for(const s of [old,{...action,effect:'task'},{...action,record:{...record,cwd:'../assets'}},
    {...action,record:{...record,cwd:'/assets'}},{...action,record:{...record,stdout:'file'}},
    {...action,record:{...record,stdin:'pipe'}},{...action,effect:'change',offline:true,undoArgv:['gradual','back']},
    ...[['bash','-c','print'],['{request.tool}','list'],['thing','--eval'],['thing','a; echo']].map(argv=>({...action,argv}))]){
    assert.throws(()=>compile(s))
  }
  assert.throws(()=>compile(action,{boundary:{callback:true}}))
  assert.throws(()=>compileCandidate(candidate,topo.deployment,false))
  const argv=['time','--summary','{request.group}']
  assert.doesNotThrow(()=>compile({...action,argv}))
  const {channel:mode,...hostCandidate}=candidate
  assert.throws(()=>compileCandidate({...hostCandidate,actions:[{...old,argv}]},topo.deployment,true))
  assert.equal(originalRecord({root:'/work'},{cwd:'../out',cwdResolved:'/out',cwdDirectory:true}),undefined)
  assert.equal(originalRecord({root:'/work'},{cwd:'sub',cwdResolved:'/work/other',cwdDirectory:true}),undefined)
  assert.equal(originalRecord({root:'/work'},{cwd:'file',cwdResolved:'/work/file',cwdDirectory:false}),undefined)
})

test('standalone CLI consumes only bounded stdin and binds argv, directory, digest, request and reply prefix',async()=>{
  const input={operation:plan,approve,topo,request}
  const {status,result,error}=cli(input)
  assert.equal(status,0,error)
  assert.equal(result.status,'waiting')
  const {token,process:frame}=result.pending
  assert.deepEqual(frame,{record,argv:['gradual','--brief','central'],input:null})
  const answers=[{token,reply:'  value\n'}]
  const done=cli({...input,answers})
  assert.deepEqual(done.result.result,{value:'value'})
  assert.equal(done.result.recordOnly,true)
  assert.deepEqual(done.result.trace[0].process,frame)
  const rejected=await rehearseOperation(plan,{topo,request,answers:[{token,reply:fail}]})
  assert.equal(rejected.status,'failed')
  assert.equal(rejected.outcome,'transport')
  for(const bad of [{...input,request:{group:'other'},answers},{...input,approve:'0'.repeat(64)},
    {...input,config:'unsafe'},{...input,request:{group:'X'.repeat(1024*1024)}}]){
    const error=cli(bad)
    assert.equal(error.status,1)
    assert.doesNotMatch(error.error,/fetch failed/)
  }
  assert.equal(cli(input,['--config','bad']).status,1)
})

test('native process proof to independent review, differential failures and source-free playback',async t=>{
  const project=await realpath(await mkdtemp(path.join(tmpdir(),'record-transfer-')))
  t.after(()=>rm(project,{recursive:true,force:true}))
  const file='tasks.py'
  await mkdir(path.join(project,'assets'))
  await writeFile(path.join(project,file),[
    'import subprocess','def measure(group):',
    '    out=subprocess.run(["gradual","--brief",group],check=True,text=True,cwd="assets",capture_output=True)',
    '    return out.stdout.strip()'].join('\n'))
  const sample=(group,reply)=>({id:group,request:{group},replies:[reply]})
  const answer={...candidate,samples:[sample('west','first \n'),sample('east','second '),sample('south',fail)]}
  const reason='The caller supplies one data argument, preserving parameter roles and the original working directory.'
  const review={entry,terminal:'subprocess.Popen',boundary,sample:sample('north',' third\n'),
    challenges:[{...sample('high',fail),reason:'The original checks for nonzero exit status.'}],
    effectEvidence:reason,effects:['query'],risks:[],selectors:[],safety:{fixedEffects:true,completeEffects:false,
      file,excerpt:'cwd="assets"',reason}}
  const learned=await learnPrecision({project,scripts:'.',topo,topic:'汇总分组',trustedComparison:true},{turn:async({session,prompt})=>{
    const judge=session==='independent'||prompt.startsWith('Independent')
    return {protocol:'external/1',session:judge?'independent':'author',
      tools:[{tool:'read',file,status:'completed'}],answer:JSON.stringify(judge?review:answer)}
  }})
  assert.equal(learned.quality.approved,true,learned.audit.error)
  assert.equal(learned.quality.migration.access,'replay-only')
  assert.equal(learned.quality.assurance,'os-process-attempt')
  assert.ok(learned.quality.checks.some(c=>c.name==='进程记录差分'&&c.passed>=3))
  const sample0=learned.validation.samples[0]
  assert.throws(()=>validateProcess(sample0),/working directory/)
  assert.doesNotThrow(()=>validateProcess(sample0,undefined,true))
  for(const bad of [{cwd:'.'},{stdout:'inherit'},{stderr:'null'}]){
    const changed=structuredClone(learned.plan)
    Object.assign(changed.steps[0].record,bad)
    await assert.rejects(compareOperation(changed,learned.analysis,learned.validation),/process\/argv\/cwd\/streams/)
  }
  await rm(project,{recursive:true})
  const result=cli({operation:learned.plan,approve:learned.info.digest,request,topo})
  assert.equal(result.result.status,'waiting')
  assert.deepEqual(result.result.pending.process.record,record)
})

test('a composed identifier remains one literal argument only on the transcript lane',async()=>{
  const argv=['gradual','区域[{request.group}]/items?mode=full','--out=table']
  const script=compileCandidate({...candidate,actions:[{...action,argv}]},topo.deployment,true)
  const prompt=await rehearseOperation(script,{topo,request})
  assert.equal(prompt.status,'waiting')
  assert.deepEqual(prompt.pending.process.argv,['gradual','区域[central]/items?mode=full','--out=table'])
  const {record,...step}=script.steps[0]
  const {channel,...host}=script
  assert.throws(()=>inspectOperation({...host,steps:[step]}))
  for(const value of ['-flag','bad;echo','one/../two','../../escape']){
    const rejected=await rehearseOperation(script,{topo,request:{group:value}})
    assert.equal(rejected.status,'failed')
    assert.equal(rejected.trace.length,0)
  }
})
