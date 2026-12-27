import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, writeFile, mkdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { learnPrecision } from '../src/precision.js'

for(const mode of ['exact','trim','ignore','unsupported','expression','omitted'])test('recovery predicate via original subprocess: '+mode,async t=>{
  const project=await mkdtemp(path.join(tmpdir(),'proof-'))
  t.after(()=>rm(project,{recursive:true,force:true}))
  const dynamic=['expression','omitted'].includes(mode)
  const marker='v'+randomBytes(3).toString('hex')
  const check=dynamic?'x.strip()':{exact:'x',trim:'x.strip()',unsupported:'x.lower()',ignore:null}[mode]
  await mkdir(path.join(project,'suite'))
  await writeFile(path.join(project,'suite/io.py'),'def send(node,cmd): raise RuntimeError\n')
  await writeFile(path.join(project,'suite/case.py'),[
    'from suite.io import send',
    'def run(topo, request):',
    '    key = request["key"]',
    '    assert send(topo["main"],"disk show")=="ok"',
    '    try:',
    '        assert send(topo["main"],"disk create "+key)=="ok"',
    '        assert send(topo["main"],"disk query "+key)==key',
    '        return {"key":key}',
    '    finally:',
    '        x = send(topo["main"],"disk delete "+key)',
    check?'        assert '+check+'=="'+marker+'"'+(dynamic?' + key':''):'',
  ].join('\n'))
  const entry='suite.case.run'
  const tools=['suite/io.py','suite/case.py'].map(file=>({tool:'read',file,status:'completed'}))
  const sample=(key,reply=key)=>({id:key,request:{key},replies:['ok','ok',reply,dynamic?marker+key:marker]})
  const candidate={entry,boundary:{module:'suite.io',path:'send',target:['node'],command:['cmd']},guide:'按键创建临时对象，核对后恢复。',
    action:'submit',steps:[['send','a','topo.main','disk show'],['check',['eq','$a','ok']],
      ['send','b','topo.main','disk create {request.key}','disk delete {request.key}'],['check',['eq','$b','ok']],
      ['send','c','topo.main','disk query {request.key}'],['check',['eq','$c','$request.key']]],
    outputs:{key:'$request.key'},samples:[sample('first'),sample('second'),sample('wrong','bad'),{...sample('base'),replies:['bad']}]}
  if(mode==='expression')candidate.steps[2].push(['format',marker,'$request.key'])
  const examiner={entry,terminal:'suite.io.send',selectors:[],risks:[],sample:sample('new')}
  const options={project,scripts:'suite',trustedComparison:true,topo:{deployment:'集中式',main:'rack'}}
  const turn=async({prompt})=>{
    if(prompt.startsWith('Independent'))return {session:'independent',tools,answer:JSON.stringify(examiner)}
    if((mode==='unsupported'||mode==='omitted')&&prompt.includes('candidate rejected')){
      assert.match(prompt,mode==='omitted'?/Recovery reply changes/:/ack-0-/)
      return {session:'author',tools,answer:JSON.stringify({action:'blocked',reason:'no predicate'})}
    }
    return {session:'author',tools,answer:JSON.stringify(candidate)}
  }
  if(mode==='unsupported'||mode==='omitted')return assert.rejects(learnPrecision(options,{turn}),/no predicate/)
  const learned=await learnPrecision(options,{turn})
  assert.equal(learned.quality.approved,true)
  assert.equal(learned.quality.checks.find(c=>c.name==='恢复回显').passed,7)
  if(dynamic)return assert.deepEqual(learned.plan.steps[2].undo.ack,{mode:'trim',value:['format',marker,['request','key']]})
  assert.deepEqual(learned.plan.steps[2].undo.ack,mode==='ignore'?{mode}:{mode,value:marker})
})
