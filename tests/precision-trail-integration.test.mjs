import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,realpath,rm,mkdir} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {learnPrecision} from '../src/precision.js'

test('two original-only sessions independently follow a configured singleton across the selected folder',async t=>{
  const project=await realpath(await mkdtemp(path.join(tmpdir(),'service-')))
  t.after(()=>rm(project,{recursive:true,force:true}))
  const file='lib/reader.py'
  const src={
    'scenarios/meter.py':'from common import device\ndevice.configure("scale")\n',
    'common.py':'from lib.reader import device',
    'lib/__init__.py':'',
    [file]:`import subprocess
class Reader:
    def configure(self, kind):
        self.kind=kind
    def inspect(self, key):
        return {"value":subprocess.check_output(["meter", self.kind, key],text=True).strip()}
device=Reader()
`
  }
  for(const [name,content] of Object.entries(src)){
    await mkdir(path.dirname(path.join(project,name)),{recursive:true})
    await writeFile(path.join(project,name),content)
  }
  const entry='lib.reader.device.inspect'
  const boundary={process:true,target:['$topo','host'],prepare:'api.device.configure("scale")',
    invoke:{args:[{$path:['$request','key']}]}}
  const sample=(key,v)=>({id:key,request:{key},replies:[v]})
  const bad={stdout:'',stderr:'unknown',exit_code:6}
  const proposal={action:'submit',entry,boundary,guide:'查询指定测量记录的原始数值。',samples:[sample('aa','1\n'),sample('bb',' 2'),sample('cc',bad)],
    actions:[{name:'read',target:'topo.host',effect:'query',argv:['meter','scale','{request.key}'],max:1,after:['start'],finish:true}],
    flow:'def run(topo,request,act):\n    return {"value":act("read").strip()}'}
  const reason='One scalar identifier is supplied to the original read operation and no other value is changed.'
  const review={entry,terminal:'subprocess.Popen',boundary,sample:sample('dd',' 04\n'),selectors:[],risks:[],
    challenges:[{...sample('ff',bad),reason:'Nonzero exit refuses the selected reading.'}],
    effects:['query'],effectEvidence:reason,safety:{file,excerpt:'subprocess.check_output',reason,completeEffects:true,fixedEffects:true}}
  let probes=0
  const result=await learnPrecision({project,scripts:'scenarios',topo:{deployment:'集中式',host:'lab'},
    topic:'计量表',trustedComparison:true},{turn:async({session,prompt})=>{
      const judge=session==='judge'||prompt.startsWith('Independent')
      const answer=!judge?proposal:!probes++?{action:'probe',entry,boundary,samples:[sample('ee','6')]}:review
      return {protocol:'external/1',session:judge?'judge':'writer',
        tools:Object.keys(src).map(file=>({tool:'read',file,status:'completed'})),answer:JSON.stringify(answer)}
    }})
  assert.equal(result.quality.approved,true,result.audit.error)
  assert.equal(result.analysis.importTrail.length,3)
  assert.ok(result.audit.reviews[0].probe)
  assert.equal(result.audit.reviews.at(-1).importTrail.length,3)
  assert.doesNotMatch(JSON.stringify(result.plan),/lib.reader|prepare|configure|common.py/)
})
