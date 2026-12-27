import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, writeFile, rm, access } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { learnPrecision,writePrecision } from '../src/precision.js'
import { compileCandidate } from '../src/precision-agent.js'
import { inspectOperation,runOperation,runGatewayOperation } from '../src/precise-runtime.js'
const topo={deployment:'集中式',station:'Z'}
const common={
  action:'submit',entry:'circle.inspection.collect_data',
  guide:'从仓库读取光谱记录并按采样次数返回均值。',
  boundary:{module:'circle.cable',path:'write',target:['device'],command:['message']}}
const tools=['circle/cable.py','circle/inspection.py'].map(file=>({tool:'read',file,status:'completed'}))
const fixed={...common,steps:[
  ['send','packet','topo.station','grid fetch label={request.label}'],
  ['compute','stat',{raw:'$packet'},'import statistics\ndef compute(inputs):\n    return statistics.mean([float(n) for n in inputs["raw"].split("|")])'],
  ['check',['ne','$stat',-1]]
],outputs:{mean:'$stat'}}
const dynamic={...common,flow:`def run(topo,request,act):
    if act("read")!="vacant":
        raise RuntimeError()
    if not act("open"):
        raise RuntimeError()
    count=0
    while count < 4:
        cell=act("next",i=count)
        if cell=="done":
            return {"total":count}
        if cell!="more":
            raise ValueError()
        count+=1
    raise RuntimeError()`,
  actions:[
    {name:'read',target:'topo.station',command:'grid inspect',after:['start'],max:1},
    {name:'open',target:'topo.station',command:'grid start id={request.label}',undo:'grid stop id={request.label}',ack:'closed-{request.label}',after:['read'],max:1},
    {name:'next',target:'topo.station',command:'grid query offset={i}',after:['open','next'],max:4,finish:true},
  ]}
const original=`from circle.cable import write
def collect_data(topo, request):
    if write(topo["station"],"grid inspect")!="vacant":
        raise RuntimeError()
    try:
        if not write(topo["station"],"grid start id="+request["label"]):
            raise RuntimeError()
        for i in range(4):
            code=write(topo["station"],"grid query offset="+str(i))
            if code=="done": return {"total":i}
            if code!="more": raise ValueError()
        raise RuntimeError()
    finally:
        assert write(topo["station"],"grid stop id="+request["label"]).strip()=="closed-"+request["label"]
alias=collect_data`
const sample=(label,...replies)=>({id:label,request:{label},replies})
const page=(label,...cells)=>sample(label,'vacant','started',...cells,'closed-'+label)
async function study(t,candidate,script,samples,hidden){
  const project=await mkdtemp(join(tmpdir(),'migration-'))
  t.after(()=>rm(project,{recursive:true,force:true}))
  await mkdir(join(project,'circle'))
  await writeFile(join(project,'circle/inspection.py'),script)
  await writeFile(join(project,'circle/cable.py'),'def write(device,message): raise RuntimeError()\n')
  const examiner={entry:common.entry,terminal:'circle.cable.write',selectors:[],risks:[],sample:hidden}
  if(candidate.flow)examiner.entry='circle.inspection.alias'
  const turn=async({prompt})=>{
    if(prompt.startsWith('Independent'))return {session:'other',tools,answer:JSON.stringify(examiner)}
    assert.ok(!prompt.includes('candidate rejected'),prompt)
    return {session:'expert',tools,answer:JSON.stringify({...candidate,samples})}
  }
  return {learned:await learnPrecision({project,scripts:'circle',topo,trustedComparison:true},{turn}),project}
}
const skip=process.platform!=='darwin'||process.arch!=='arm64'
test('isolated calculation preserves fractional return types and malformed input',{skip},async t=>{
  const {learned}=await study(t,fixed,`from circle.cable import write
import statistics
def collect_data(topo, request):
    text=write(topo["station"],"grid fetch label="+request["label"])
    m=statistics.mean([float(n) for n in text.split("|")])
    assert m!=-1
    return {"mean":m}`,[sample('a','0.125|2'),sample('b','-2|0.5'),sample('c','bad')],sample('z','8.2|4'))
  assert.equal(learned.quality.approved,true,learned.audit.error)
  assert.equal(learned.info.python,'compute')
  assert.equal(learned.results[0].result.mean,1.0625)
})
const vectors=[page('a','more','done'),page('b','done'),page('c','?'),sample('d','busy')]
test('dynamic traces use actual invocation counts and verify function identity before accepting aliases',{skip},async t=>{
  const {learned}=await study(t,dynamic,original,vectors,page('z','more','more','done'))
  assert.equal(learned.quality.approved,true,learned.audit.error)
  assert.equal(learned.info.python,'flow')
  assert.ok(learned.audit.review.trial.aliasVerified)
  assert.ok(learned.quality.checks.find(c=>c.name==='动作覆盖').passed===3)
})
test('wrong flow passing development examples cannot issue member artifact after held-out mismatch',{skip},async t=>{
  const flaw={...dynamic,flow:dynamic.flow.replace('{"total":count}','{"total":min(1,count)}')}
  const {learned,project}=await study(t,flaw,original,vectors,page('z','more','more','done'))
  assert.equal(learned.quality.approved,false)
  assert.match(learned.audit.error,/result/)
  await writePrecision(join(project,'out'),learned)
  await assert.rejects(access(join(project,'out/skill/operation.json')))
  await access(join(project,'out/validation/uncompared.json'))
})
test('even with an approved digest a broken late compute module cannot reach the gateway',{skip},async()=>{
  const plan=compileCandidate({...fixed,steps:[fixed.steps[0],['compute','stat',{raw:'$packet'},'def compute(inputs):\n    print(inputs)'],fixed.steps[2]]},topo.deployment)
  let sent=0
  await assert.rejects(runGatewayOperation(plan,{topo,request:{label:'A'},approve:inspectOperation(plan).digest,gateway:()=>{sent++}}))
  assert.equal(sent,0)
})
test('write cannot bind empty or private identity even through alias',{skip},async()=>{
  const plan=compileCandidate(dynamic,topo.deployment)
  for(const label of ['',null,'REDACTED']){
    let writes=0
    await assert.rejects(runOperation(plan,{topo,request:{label},transport:{send:async()=>({stdout:'vacant'}),write:async()=>{writes++},cleanup:async()=>{}}}))
    assert.equal(writes,0)
  }
})

