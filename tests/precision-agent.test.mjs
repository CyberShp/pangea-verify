import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, cp, writeFile, readFile, rm, access } from 'node:fs/promises'
import path from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { samplesFor } from './fixtures/precision/vectors.mjs'
import { learnPrecision } from '../src/precision.js'
import { compileCandidate } from '../src/precision-agent.js'
import { runOperation } from '../src/precise-runtime.js'

const fixture = fileURLToPath(new URL('./fixtures/precision/',import.meta.url))
const setup = async t=>{
  const dir=await mkdtemp(path.join(tmpdir(),'pv-agent-test-'))
  t.after(()=>rm(dir,{recursive:true,force:true}))
  const project=path.join(dir,'old')
  await cp(path.join(fixture,'automation'),project,{recursive:true})
  const topo=JSON.parse(await readFile(path.join(fixture,'central.json')))
  await writeFile(path.join(project,'secret.py'),'password = "offline-sentinel"')
  return {project, topo:{...topo,password:'must-not-appear'},scripts:'features/xnet',journalPath:path.join(dir,'run.json')}
}
const entry='features.xnet.test_route.test_switch'
const boundary={module:'lab.wire',path:'ssh_exec',target:['target'],command:['command']}
const tools=['features/xnet/test_route.py','lab/wire.py'].map(file=>({file,tool:'read',status:'completed'}))
const answer = data=>({session:'fake-test',tools,answer:JSON.stringify({entry,boundary,...data})})

test('private intranet session retains raw input during rejections and probes without mounting the checkout',async t=>{
  const options=await setup(t)
  let round=0,stage
  const turn=async({folder,session,prompt})=>{
    stage=folder
    assert.equal(session,round?'fake-test':'')
    if(!round)assert.match(prompt,/must-not-appear/)
    assert.equal(await readFile(path.join(folder,'source/secret.py'),'utf8'),'password = "offline-sentinel"')
    assert.ok(!folder.startsWith(options.project))
    if (++round===1) return {...answer({action:'submit'}),tools:[]}
    if (round===2) {
      assert.match(prompt,/Use read/)
      return answer({action:'probe',samples:samplesFor(options.topo).slice(0,1)})
    }
    assert.match(prompt,/pairctl show --version/)
    return answer({action:'blocked',reason:'missing transport information'})
  }
  await assert.rejects(learnPrecision({...options,trustedComparison:true},{turn}),/Agent blocked/)
  assert.equal(round,3)
  await assert.rejects(access(stage))
  const journal=JSON.parse(await readFile(options.journalPath))
  assert.equal(journal[1].probe[0].outcome,'ok')
  assert.equal(journal[1].probe[0].calls.length,8)
  assert.equal(journal.some(r=>r.accepted),false)
})

test('an unavailable agent never selects the static compiler or fabricates results',async t=>{
  const options=await setup(t)
  await assert.rejects(learnPrecision(options,{turn:async()=>{throw new Error('model offline')}}),/model offline/)
  assert.equal(JSON.parse(await readFile(options.journalPath))[0].error,'model offline')
})

test('named rules preserve types, fail closed on unsafe commands and require live references',async()=>{
  const input={steps:[['send','version','topo.primary','pairctl show --version'],
    ['check',['starts',['strip','$version'],'PAIR-']],
    ['let','generation',['int',['get',['split',['strip','$version'],'-'],1]]]],
    outputs:{version:'$generation',label:['pad','$generation',3]}}
  const plan=compileCandidate(input,'集中式')
  const result=await runOperation(plan,{topo:{primary:'original',deployment:'集中式'},request:{},
    transport:{send:async()=>({stdout:'PAIR-16\n'})}})
  assert.deepEqual(result.result,{version:16,label:'016'})
  assert.throws(()=>compileCandidate({...input,outputs:{version:'$unknown'}},'集中式'),/Unknown variable/)
  input.steps[0][3]+='; echo invalid'
  assert.throws(()=>compileCandidate(input,'集中式'),/非标识/)
})
