import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {extract,learnPrecision} from '../src/precision.js'
import {certifyObservations,compareObserverParser,separateObservations} from '../src/precision-discovery.js'
import {compileFlow} from '../src/precision-flow.js'
import {observerEvidence} from '../src/precision-observer.js'
import {snapshot} from '../src/precision-source.js'

const isolated={skip:process.platform!=='darwin'||process.arch!=='arm64',timeout:120000}
const parser=[
  'def compute(stdout):',
  '    slot,mode,time=stdout.splitlines()',
  '    return {"slot":slot,"mode":mode,"time":int(time)}'
].join('\n')
const file='desk.py',entry='desk.hold',terminal=entry+'.callback'
const tool={tool:'read',status:'completed',file}
const excerpt='port(topo["desk"], ["locker","inspect",request["slot"]], "worker")'
const reason='Inspect the named item independently. The changing time is informational. The paired release affects only this exclusive item.'
const proof={file,excerpt,reason}
const text=[
  'def inspect(topo,request,port):',
  '    rc,text,err='+excerpt,
  '    name,status,stamp=text.splitlines()',
  '    return dict(slot=name,mode=status,time=int(stamp))',
  'def hold(topo,request,port):',
  '    name=request["slot"]',
  '    rc,out,err=port(topo["desk"], ["locker","take",name], "worker")',
  '    if rc or out!="done": raise RuntimeError()',
  '    try: return {"slot":name}',
  '    finally: port(topo["desk"], ["locker","return",name], "cleanup")',
].join('\n')
async function project(t){
  const dir=await mkdtemp(join(tmpdir(),'observer-source-'))
  t.after(()=>rm(dir,{recursive:true,force:true}))
  await writeFile(join(dir,file),text)
  return dir
}

test('split process command evidence still needs a genuine read and literal excerpt',async t=>{
  const root=await project(t),source=await snapshot(root,'.',join(root,'private'))
  const desc={...proof,command:'locker inspect lake',excerpt:'name,status,stamp=text.splitlines()'}
  await assert.rejects(observerEvidence(source,[tool],desc),/fixed query/)
  await observerEvidence(source,[tool],desc,{process:true})
  await assert.rejects(observerEvidence(source,[],desc,{process:true}),/original query/)
  await assert.rejects(observerEvidence(source,[tool],{...desc,excerpt:'not in original'},{process:true}),/verbatim/)
})

test('a different parser result, rejection or observation target disqualifies the candidate',isolated,async()=>{
  const guard={resource:JSON.stringify(['local','{slot}',['lake']]),probe:'locker inspect lake',parser}
  const sample={id:'read',calls:[{target:'local',command:guard.probe}],replies:['lake\nidle\n4'],
    outcome:'ok',result:{slot:'lake',mode:'idle',time:4}}
  await compareObserverParser(guard,sample)
  await compareObserverParser({...guard,parser:'def compute(stdout):\n    return tuple(stdout.splitlines())'},
    {...sample,result:{value:['lake','idle','4']}})
  for(const patch of [{result:{...sample.result,time:8}},{outcome:'parse',result:null},
    {calls:[{target:'other',command:guard.probe}]},{replies:['lake\nidle']}])
    await assert.rejects(compareObserverParser(guard,{...sample,...patch}),/matching raw|differs/)
})

test('a separate process capture proves split read argv and compares every row from an original list parser',isolated,async t=>{
  const root=await project(t)
  const readFile='meter.py',helper='client.py',fragment='lines=run(["inspect",request["slot"]]).splitlines()'
  await writeFile(join(root,helper),[
    'import subprocess','def run(args):',
    '    return subprocess.run(["locker",*args],check=True,text=True,capture_output=True).stdout',
  ].join('\n'))
  await writeFile(join(root,readFile),[
    'from client import run','def read(request):','    '+fragment,
    '    return [line.split() for line in lines]',
  ].join('\n'))
  const source=await snapshot(root,'.',join(root,'private'))
  const response={flow:'def run(topo,request,act):\n    act("hold")\n    return {}',actions:[{
    name:'hold',target:'topo.desk',effect:'change',after:['start'],max:1,finish:true,
    command:'locker take {request.slot}',undo:'locker return {request.slot}',
    observer:{file:readFile,excerpt:fragment,reason,entry:'meter.read',command:'locker inspect {request.slot}',
      before:'{request.slot} idle\noutside held',boundary:{process:true,target:['$topo','desk'],invoke:{args:['$request']}}},
    state:{parser:'def compute(stdout):\n    return [row.split() for row in stdout.splitlines()]',
      mode:'json',identity:['value.0.0'],after:'{request.slot} held\noutside held'}
  }]}
  const sources=separateObservations(response),plan=compileFlow(response,'集中式')
  const reference={samples:['dawn','dusk'].map(slot=>({outcome:'ok',request:{slot},
    topo:{desk:'local',deployment:'集中式'},replies:['ok','ok'],
    calls:['take','return'].map(action=>({target:'local',command:['locker',action,slot].join(' ')}))}))}
  const audit={},analysis={entry,files:{}}
  const capture=fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url))
  const replay=(vectors,origin)=>extract(vectors,undefined,capture,
    ['--project',source.base,'--entry',origin.entry,'--boundary',origin.boundary,'--vectors','-'])
  const bind=async({entry})=>({entry,boundary:'subprocess.Popen',files:{[readFile]:await source.digest(readFile)}})
  const total=await certifyObservations({sources,plan,reference,analysis,source,tools:[{...tool,file:readFile}],
    bind,replay:async(vectors,origin)=>{
      const result=await replay(vectors,origin)
      for(const sample of result.samples)sample.result={value:sample.result}
      return result
    },audit})
  assert.equal(total,1)
  assert.equal(analysis.files[helper],await source.digest(helper))
  const {captured,parserTrials}=audit.observations[0]
  assert.deepEqual(captured.samples[0].wire.events[0].argv,['locker','inspect','dawn'])
  assert.deepEqual(parserTrials[1].result,{value:[['dawn','held'],['outside','held']]})
  assert.ok(parserTrials.some(q=>q.kind==='identity-0'))
})

test('learning compares independent read results and perturbed multiline data against the original parser',isolated,async t=>{
  const root=await project(t)
  const boundary={callback:true,invoke:{args:['$topo','$request','$wire']},
    target:['args',0],command:['args',1],phase:['args',2],reply:'tuple'}
  const sample=(slot,...replies)=>({id:slot,request:{slot},replies})
  const author={action:'submit',entry,boundary,guide:'独立观察空闲状态，临时占用，完成后释放。',
    samples:[sample('dawn','done','ok'),sample('noon','done','ok'),sample('night','failed')],
    actions:[{name:'hold',target:'topo.desk',effect:'change',raw:true,after:['start'],max:1,finish:true,
      command:'locker take {request.slot}',undo:'locker return {request.slot}',
      observer:{...proof,entry:'desk.inspect',command:'locker inspect {request.slot}',before:'{request.slot}\nidle\n1'},
      state:{mode:'json',parser,identity:['slot'],volatile:['time'],after:'{request.slot}\nheld\n2'}}],
    flow:'def run(topo,request,act):\n    r=act("hold")\n    if r["exit_code"] or r["stdout"]!="done":raise RuntimeError()\n    return {"slot":request["slot"]}'}
  const review={entry,terminal,selectors:[],risks:[],sample:sample('evening','done','ok'),
    safety:{...proof,fixedEffects:true,completeEffects:true},effects:['change'],effectEvidence:reason,
    extraObservations:[{...proof,at:0,command:'locker inspect evening',before:'evening\nidle\n55',after:'evening\nheld\n91'}],
    projections:[{...proof,at:0,volatile:['time']}]}
  const turn=async({prompt})=>{
    if(prompt.startsWith('Tool response:'))throw Error(prompt)
    const independent=prompt.startsWith('Independent')
    return {session:independent?'examiner':'author',tools:[tool],protocol:'state/1',
      answer:JSON.stringify(independent?review:author)}
  }
  const learned=await learnPrecision({project:root,scripts:'.',topo:{desk:'local',deployment:'集中式'},
    trustedComparison:true},{turn})
  assert.ok(learned.quality.approved,learned.audit.error)
  const {observations:[read],observerTrials}=learned.audit
  assert.equal(read.entry,'desk.inspect')
  assert.equal(read.parserTrials.length,read.captured.samples.length)
  for(const kind of ['before','after','identity-0','cut','empty','line-end','field','extra-row'])
    assert.ok(read.parserTrials.some(row=>row.kind===kind))
  assert.ok(read.parserTrials.some(row=>row.kind==='empty'&&row.outcome==='parse'))
  assert.deepEqual(observerTrials[0].samples.map(x=>x.result.time),[55,91])
  assert.equal(learned.plan.steps[0].state.parser,parser)
  assert.ok(!JSON.stringify(learned.plan).includes(file))
  assert.ok(learned.results.every(r=>r.calls.every(c=>!c.command.includes('inspect'))))
  t.diagnostic(JSON.stringify(read.parserTrials))
})
