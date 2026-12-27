import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, writeFile, mkdir, rm, access } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { learnPrecision, writePrecision } from '../src/precision.js'

async function setup(t) {
  const project=await mkdtemp(path.join(tmpdir(),'quality-'))
  t.after(()=>rm(project,{force:true,recursive:true}))
  await mkdir(path.join(project,'unit'))
  await writeFile(path.join(project,'unit/send.py'),'def call(node, line): raise RuntimeError\n')
  await writeFile(path.join(project,'unit/scenario.py'),[
    'from unit.send import call',
    'def run(topo,request):',
    '    line = call(topo["table"][topo["key"]]["id"], "lens show key="+request["label"])',
    '    name, state = line.split("|")',
    '    assert name == request["label"] and state == "Y"',
    '    return {"label": name}',
  ].join('\n'))
  return {project,scripts:'unit',trustedComparison:true,
    topo:{deployment:'集中式',key:'a',table:{a:{id:'one'},b:{id:'two'}}}}
}
const tools=['unit/scenario.py','unit/send.py'].map(file=>({tool:'read',status:'completed',file}))
const entry='unit.scenario.run'
const sample=(label,txt='Y')=>({id:label,request:{label},replies:[label+'|'+txt]})
function proposal(target,full=true){
  return {entry,boundary:{module:'unit.send',path:'call',target:['node'],command:['line']},
    action:'submit',samples:[sample('m'),sample('n'),sample('p','N')],guide:'用请求指定的标签查询并核对名称和状态。',
    steps:[['send','res',target,'lens show key={request.label}'],
      ['let','fields',['unpack',['split','$res','|'],2]],
      ['let','label',['get','$fields',0]],
      ['check',full?['and',['eq','$label','$request.label'],['eq',['get','$fields',1],'Y']]:['eq',['get','$fields',1],'Y']]],
    outputs:{label:'$label'}}
}
const correct='topo.table[topo.key].id'
const reviewer={entry,terminal:'unit.send.call',selectors:['topo.table[topo.key]'],risks:[],sample:sample('another')}
function reply(data,session='author'){return {tools,session,answer:JSON.stringify(data)}}
test('a novel valid but wrong identity rejects a candidate and author can repair before lock', async t=>{
  const options=await setup(t)
  let turns=0
  const learned=await learnPrecision(options,{turn:async({prompt,session})=>{
    if(prompt.startsWith('Independent')){
      assert.equal(session,'')
      assert.doesNotMatch(prompt,/lens show|author|probe-wire/)
      return reply(reviewer,'exam')
    }
    if(++turns===2)assert.match(prompt,/probe-wire-/)
    return reply(proposal(correct,turns>1))
  }})
  assert.equal(turns,2)
  assert.equal(learned.quality.approved,true)
  assert.equal(learned.audit.lock,learned.info.digest)
  assert.equal(learned.audit.suites.length,2)
  assert.ok(learned.audit.suites[0].samples.some(s=>s.calls[0].target==='two'))
})
test('a fixed dictionary key that happens to pass cannot be published or repaired with the examiner answer',async t=>{
  const options=await setup(t)
  let turns=0
  const learned=await learnPrecision(options,{turn:async({prompt})=>{
    ++turns
    return prompt.startsWith('Independent')?reply(reviewer,'exam'):reply(proposal('topo.table.a.id'))
  }})
  assert.equal(turns,2)
  assert.equal(learned.quality.approved,false)
  assert.match(learned.audit.error,/Selector/)
  const out=path.join(options.project,'out')
  await writePrecision(out,learned)
  await assert.rejects(access(path.join(out,'skill/operation.json')))
  await access(path.join(out,'validation/uncompared.json'))
})
test('an examiner reusing the author session cannot approve',async t=>{
  const options=await setup(t)
  const learned=await learnPrecision(options,{turn:async({prompt})=>reply(prompt.startsWith('Independent')?reviewer:proposal(correct))})
  assert.equal(learned.quality.approved,false)
  assert.match(learned.audit.error,/Independent session/)
})

