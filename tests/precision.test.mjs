import test from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { cp, mkdtemp, readFile, rm, writeFile, rename, readdir } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { learnStaticPrecision as learnPrecision } from './fixtures/precision/static-baseline.mjs'
import { compareOperation, inspectOperation, runOperation, runGatewayOperation, writePrecision } from '../src/index.js'
import { samplesFor } from './fixtures/precision/vectors.mjs'
import { runLab } from './fixtures/precision/lab.mjs'

const root = fileURLToPath(new URL('../',import.meta.url))
const fixture = path.join(root,'tests/fixtures/precision')
const load = async name=>JSON.parse(await readFile(name,'utf8'))
const scripts = 'features/xnet'
const exec = promisify(execFile)
async function copy(t,shape) {
  const dir = await mkdtemp(path.join(tmpdir(),'precision-'))
  t.after(()=>rm(dir,{recursive:true,force:true}))
  const project = path.join(dir,'legacy')
  await cp(path.join(fixture,'automation'),project,{recursive:true})
  const topo = await load(path.join(fixture,shape+'.json'))
  return {dir,project,topo,scripts}
}
async function baseline({project,dir,topo}) {
  const vectors = path.join(dir,'vectors.json')
  await writeFile(vectors,JSON.stringify(samplesFor(topo)))
  const {stdout} = await exec(process.env.PANGEA_PYTHON || (process.platform==='win32'?'python':'python3'),[
    '-I','-B','-S',path.join(root,'tools/precision_capture.py'),'--project',project,'--entry','features.xnet.test_route.test_switch',
    '--boundary','lab.wire.ssh_exec','--vectors',vectors])
  return JSON.parse(stdout)
}
for (const shape of ['central','distributed']) {
  test(shape+' learns from a coupled project, matches original, and runs through a fresh verification SSH harness after source removal',async t=>{
    const opt = await copy(t,shape)
    const validation = await baseline(opt)
    const learned = await learnPrecision({...opt,validation})
    assert.equal(learned.results.length,shape==='central'?9:10)
    const automatic = await learnPrecision({...opt,trustedComparison:true})
    assert.equal(automatic.info.digest,learned.info.digest)
    assert.equal(automatic.results.length,shape==='central'?8:9)
    assert.ok(automatic.results.some(r=>r.outcome==='parse'||r.outcome==='condition'))
    assert.ok(learned.analysis.calls.includes('lab.bootstrap.setup'))
    assert.ok(!learned.analysis.calls.some(v=>v.includes(shape==='central'?'Pool':'Pair')))
    assert.ok(!JSON.stringify(learned.analysis).includes('test_unused'))
    assert.match(learned.skill,/预登记恢复/)
    const out = path.join(opt.dir,'expert')
    await writePrecision(out,learned)
    assert.deepEqual((await readdir(path.join(out,'skill'))).sort(),['SKILL.md','operation.json','references'])
    const serialized = await readFile(path.join(out,'skill/operation.json'),'utf8')
    assert.doesNotMatch(serialized,/arrayA|nodeA|R17|J007|test_route|\.py|lab\.|validation|__init__|fixture/)
    const plan = JSON.parse(serialized)
    const badBuilder = structuredClone(plan)
    badBuilder.steps.find(s=>s.op==='send').builder += ' --extra'
    await assert.rejects(compareOperation(badBuilder,learned.analysis,validation),/target\/command/)
    const badParser = structuredClone(plan)
    badParser.outputs.job = 'wrong'
    await assert.rejects(compareOperation(badParser,learned.analysis,validation),/result/)
    await rename(opt.project,path.join(opt.dir,'not-mounted'))
    await rm(out,{recursive:true})
    const report = await runLab(path.join(opt.dir,'new-pc'),plan)
    assert.equal(report.restored,true)
    assert.equal(report.commands.length,shape==='central'?8:9)
  })
}
test('independent gateway refuses wrong business identity, executes cleanup, and never hides failed recovery',async t=>{
  const opt = await copy(t,'central')
  const {plan} = await learnPrecision({...opt,validation:await baseline(opt)})
  const wrong = await runLab(path.join(opt.dir,'wrong'),plan,{failure:'identity'})
  assert.equal(wrong.restored,true)
  const failed = await runLab(path.join(opt.dir,'failure'),plan,{failure:'cleanup'})
  assert.equal(failed.restored,false)
})
test('unknown, stale, unbound and cross-deployment actions fail closed', async t=>{
  const opt = await copy(t,'central')
  const validation = await baseline(opt)
  const learned = await learnPrecision(opt)
  const {plan} = learned
  await writePrecision(path.join(opt.dir,'uncompared'),learned)
  assert.ok(!(await readdir(path.join(opt.dir,'uncompared/skill'))).includes('operation.json'))
  const rejected = structuredClone(plan)
  rejected.steps.find(s=>s.op==='arm').cleanup.shift()
  assert.throws(()=>inspectOperation(rejected),/缺少/)
  const other = structuredClone(plan)
  other.steps.find(s=>s.op==='arm').cleanup[0].builder[2]=['request','other']
  assert.throws(()=>inspectOperation(other),/资源参数/)
  const extra = structuredClone(plan)
  extra.origins = ['local']
  assert.throws(()=>inspectOperation(extra),/非契约字段/)
  const request = validation.samples[0].request
  let sends = 0
  const transport = {send(){sends++}}
  await assert.rejects(runOperation(plan,{topo:opt.topo,request:{...request,tag:'a; echo unsafe'},transport}),/安全标识/)
  await assert.rejects(runOperation(plan,{topo:{...opt.topo,deployment:'分布式'},request,transport}),/形态/)
  await assert.rejects(runGatewayOperation(plan,{approve:'stale',gateway:()=>sends++}),/批准/)
  assert.equal(sends,0)
  const name = path.join(opt.project,'shared/ports.py')
  await writeFile(name,(await readFile(name,'utf8'))+'\n# change\n')
  await assert.rejects(learnPrecision({...opt,validation}),/依赖已改变/)
  await assert.rejects(learnPrecision({...opt,scripts:'../'}),/目录/)
  await writeFile(name,'raise RuntimeError("unexpected")')
  await assert.rejects(learnPrecision(opt),/模块初始化/)
  const scope = path.join(opt.project,scripts)
  await writeFile(path.join(scope,'test_next.py'),'def test_next(t, r):\n    pass\n')
  await assert.rejects(learnPrecision(opt),/唯一用例入口/)

})
