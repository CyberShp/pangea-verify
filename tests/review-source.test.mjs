import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,realpath,rm,mkdir,chmod} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {createHash} from 'node:crypto'
import {recordRead,prepareCitations,repairCitations} from '../src/precision-review-source.js'
import {snapshot} from '../src/precision-source.js'
import {learnPrecision} from '../src/precision.js'
import {checkReviewer} from '../src/precision-faults.js'

const sha=value=>createHash('sha256').update(value).digest('hex')
const file='work.py'
const why='The original reads the caller supplied scalar without changing its position.'
const evidence={file,reason:why,fixedEffects:true,completeEffects:true}
const output=(start,rows)=>'<path>/tmp/source/'+file+'</path>\n<type>file</type>\n<content>\n'+
  rows.map((r,i)=>(start+i)+': '+r).join('\n')+'\n\n(End of file)\n</content>'
function read(start,rows,options={}){
  const tool={file,tool:'read',status:'completed'}
  recordRead(tool,{input:{offset:start,...options},output:output(start,rows)})
  return tool
}
async function fixture(t,text){
  const root=await realpath(await mkdtemp(path.join(tmpdir(),'citation-proof-')))
  t.after(()=>rm(root,{recursive:true,force:true}))
  const project=path.join(root,'original')
  await mkdir(project)
  await writeFile(path.join(project,file),text)
  const source=await snapshot(project,'.',path.join(root,'temp'))
  return {source,project}
}
test('only numbered rows actually displayed, exact CRLF bytes, over a chunk and UTF-8 split',async t=>{
  const rows=['#'.repeat(16381),'查询状态与身份','状态无效时返回错误','never referenced']
  const text=rows.join('\r\n')
  const {source}=await fixture(t,text)
  const tools=[read(2,rows.slice(1,2)),read(3,rows.slice(2,3))]
  const request={lines:[1,2],file,excerpt:'not evidence'}
  const answer={safety:{...evidence,lines:[2,3]},sample:{request},extraObservations:[
    {file,lines:[2,3],watch:[{file,lines:[3,3]}],prepare:[{file,lines:[3,3]}]}]}
  const proof=await prepareCitations(answer,source,tools)
  assert.deepEqual(proof.answer.sample.request,request)
  assert.equal(proof.answer.safety.excerpt,rows[1]+'\r\n'+rows[2])
  assert.equal(proof.evidence.length,4)
  assert.equal(proof.evidence[0].fileSha,sha(text))
  assert.equal(proof.sha256,sha(JSON.stringify(proof.answer)))
  assert.equal(proof.answer.extraObservations[0].prepare[0].excerpt,rows[2])
  assert.ok(!JSON.stringify([proof.evidence,tools]).includes('查询'))
  assert.equal(answer.safety.excerpt,undefined)
  const audit={reviews:[{tools}]}
  await checkReviewer({safety:proof.answer.safety},source,audit)
  assert.deepEqual((await prepareCitations(answer,source,JSON.parse(JSON.stringify(tools)))).errors,
    ['safety','extraObservations.0','extraObservations.0.prepare.0','extraObservations.0.watch.0'])
})
test('wrong file, truncated or invented read, malformed bounds, fabricated excerpts and conflicting fields fail closed',async t=>{
  const rows=['one real record','second actual record','some third record']
  const {source}=await fixture(t,rows.join('\n'))
  for(const options of [{lines:[0,1]},{lines:[1,17]},{lines:[2.2,3]},{lines:[2,1]},{lines:[1,1,1]},
    {lines:[1,2],excerpt:rows[0]},{lines:[1,1],file:'../work.py'},{lines:[1,3]},
    {lines:[2,2]},{excerpt:rows[1]},{excerpt:rows[0]+' '},{excerpt:'not in source'}]){
    const r=await prepareCitations({safety:{...evidence,...options}},source,[read(1,rows,{limit:1})])
    assert.deepEqual(r.errors,['safety'])
  }
  for(const tools of [[],[{tool:'grep',file,status:'completed'}],[read(1,['wrong content'])],
    [read(2,rows,{offset:1})],[read(1,[rows[0]+' (truncated)'])]]){
    const proof=await prepareCitations({safety:{...evidence,lines:[1,1]}},source,tools)
    assert.deepEqual(proof.errors,['safety'])
  }
  const proof=await prepareCitations({safety:{...evidence,excerpt:rows[1]}},source,[read(2,[rows[1]])])
  assert.ok(proof.answer)
})
test('changed original and edited private snapshot both stop review',async t=>{
  const rows=['a real original']
  for(const stage of [true,false]){
    const {source,project}=await fixture(t,rows[0])
    const dest=path.join(stage?source.base:project,file)
    await source.digest(file)
    await chmod(dest,0o600)
    await writeFile(dest,'another content')
    await assert.rejects(prepareCitations({safety:{...evidence,lines:[1,1]}},source,[read(1,rows)]),/changed/)
  }
})
test('citation-only correction cannot change samples, decision, reason or another valid citation',()=>{
  const original={safety:{...evidence,excerpt:'old quote'},risks:['unsupported'],sample:{request:{id:'test'}}}
  const correction={action:'cite',citations:[{id:'safety',file,lines:[2,3]}]}
  const fixed=repairCitations(original,['safety'],correction)
  assert.deepEqual(fixed,{...original,safety:{...evidence,lines:[2,3]}})
  assert.equal(original.safety.excerpt,'old quote')
  for(const bad of [{...correction,risks:[]},{...correction,sample:{}},{...correction,action:'probe'},
    ...[{id:'sample.request'},{reason:'rewrite'}, {lines:[0,3]}].map(fields=>({...correction,citations:[{...correction.citations[0],...fields}]}))]){
    assert.throws(()=>repairCitations(original,['safety'],bad))
  }
})

for(const miss of ['citation','changedSession','changedDecision','conflict']){
  test('independent challenge remains sealed during '+miss,async t=>{
    const rows=['import subprocess','def check(group):','    return subprocess.check_output(["metering","scan",group],text=True).strip()']
    const {project}=await fixture(t,rows.join('\n'))
    const entry='work.check',topo={deployment:'分布式',node:'sample'}
    const boundary={process:true,target:['$topo','node'],invoke:{args:[{$path:['$request','group']}]}}
    const sample=(group,reply)=>({id:group,request:{group},replies:[reply]})
    const fail={stdout:'',stderr:'missing',exit_code:4}
    const author={action:'submit',entry,boundary,guide:'查看指定分组的统计结果并清除首尾空白字符。',samples:[
      sample('east','first\n'),sample('west','second '),sample('north',fail)],
      actions:[{name:'scan',target:'topo.node',effect:'query',argv:['metering','scan','{request.group}'],max:1,after:['start'],finish:true}],
      flow:'def run(topo,request,act):\n    return {"value":act("scan").strip()}'}
    const review={entry,terminal:'subprocess.Popen',boundary,sample:sample('central',' third \n'),
      challenges:[{...sample('far',fail),reason:'Nonzero exit signals a failure.'}],selectors:[],risks:[],
      effects:[miss==='conflict'?'change':'query'],effectEvidence:why,safety:{...evidence,excerpt:'missing exact evidence'}}
    let count=0
    const output=await learnPrecision({project,scripts:'.',topo,topic:'分组统计',trustedComparison:true},{turn:async({session,prompt})=>{
      const judge=session==='judge'||prompt.startsWith('Independent')
      const retry=judge&&++count>1
      if(retry){
        assert.match(prompt,/citation correction only/)
        assert.doesNotMatch(prompt,/east|act\(|"first|metering|work\.check/)
      }
      const cite={action:'cite',citations:[{id:'safety',file,lines:[3,3]}],...(miss==='changedDecision'?{effects:['query']}:{})}
      return {session:judge?retry&&miss==='changedSession'?'other':'judge':'author',protocol:'external/1',
        tools:[read(1,rows)],answer:JSON.stringify(retry?cite:judge?review:author)}
    }})
    assert.equal(count,2)
    assert.equal(output.audit.blind.lock,sha(JSON.stringify(review)))
    assert.equal(output.quality.approved,miss==='citation',output.audit.error)
    if(miss==='changedSession')assert.match(output.audit.error,/session changed/)
    if(miss==='changedDecision')assert.match(output.audit.error,/only the requested/)
    if(miss==='conflict')assert.match(output.audit.error,/effect|classification|role/i)
    if(miss==='citation'){
      assert.equal(output.audit.blind.resolved,sha(JSON.stringify(output.audit.review.answer)))
      assert.deepEqual(output.audit.blind.citations[0].lines,[3,3])
      assert.equal(output.audit.review.answer.safety.excerpt,rows[2])
      assert.deepEqual(output.audit.review.answer.sample,review.sample)
    }
  })
}
