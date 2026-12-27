import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { captureBinding } from '../src/precision-capture-spec.js'

const tool = fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url))
const entry = 'service.Tally.capture'
const boundary = {
  entryModule:'service',path:'_deliver',target:['$topo','device'],command:['args'],
  reply:['$stdout','$stderr'],invoke:{args:['$request']},
  adapter:{
    globals:{'sdk.Base':'$base','sdk.Unavailable':'$exception','threading.Thread':'$thread',
      logger:'$logger',measure:{$source:'unit',member:'measure'}},
    instance:{db:{$attrs:{fetch:{$return:{$path:['$args',0,'code']}}}}, bucket:[]},
    process:{check:'ok',error:'sdk.Unavailable'},
    strip:['sdk.debug'],
    setup:[{path:'status',save:'initial'}],
    teardown:[{path:'unpin',each:{$path:['$request','work']},args:['$item'],when:{$not:{$in:['$item','$initial']}}}],
  },
}
const program = [
'from vendor import sdk',
'import threading',
'from unit import measure',
'logger = sdk.Log()',
'class Tally(sdk.Base):',
'    def status(self):',
'        return self._deliver("library","inventory")[0].split()',
'    def unpin(self,key):',
'        self._deliver("library","release",key)',
'    def run_one(self,key):',
'        value,err = self._deliver("library",key,ok=[0,7])',
'        self.bucket.append((measure(value),err))',
'    @sdk.debug',
'    def capture(self, request):',
'        logger.info("entry")',
'        for key in request["work"]:',
'            threading.Thread(target=self.run_one,args=(key,)).start()',
'        return {"results": self.bucket, "key": self.db.fetch(request)}',
].join('\n')
const options = {id:'ok',topo:{device:'A'},request:{work:['red','green'],code:'bb'},
 replies:['red','14',{exit_code:7,stderr:'accepted',stdout:'3'},'release']}
function record(t, b=boundary, sample=options, source=program, ep=entry) {
  const root=mkdtempSync(path.join(tmpdir(),'fixture-'))
  t.after(()=>rmSync(root,{recursive:true,force:true}))
  writeFileSync(path.join(root,'service.py'),source)
  writeFileSync(path.join(root,'unit.py'),'def measure(text): return int(text)*2\n')
  const {terminal}=captureBinding(ep,b)
  const result=spawnSync(process.env.PANGEA_PYTHON || 'python3',['-I','-S','-B',tool,'--project',root,
    '--entry',ep,'--boundary',terminal,'--vectors','-'],{input:JSON.stringify([{...sample,_binding:b}]),encoding:'utf8'})
  assert.equal(result.status,0,result.stderr)
  return JSON.parse(result.stdout).samples[0]
}
test('original method, real helper and trusted terminal are recorded with fixture setup and cleanup',t=>{
  const sample=record(t)
  assert.deepEqual(sample.result,{key:'bb',results:[[28,''],[6,'accepted']]})
  assert.deepEqual(sample.replies,options.replies)
  assert.deepEqual(sample.phases,['worker','worker','worker','cleanup'])
  assert.deepEqual(sample.calls.map(x=>x.command),['library inventory','library red','library green','library release green'])
  assert.ok(sample.trace.every(trace=>trace.length && trace[0][0]==='service.py'))
  assert.deepEqual(Object.keys(sample.files),['service.py','unit.py'])
  assert.deepEqual(sample.fixture.invocations.map(row=>row[1]),['status','capture','unpin'])
})
test('propagate stderr and exit code to source exception handler and unwind genuine teardown',t=>{
  const bad={...options,replies:['red',{exit_code:2,stdout:'',stderr:'failed'},'release']}
  const sample=record(t,boundary,bad)
  assert.equal(sample.outcome,'transport')
  assert.deepEqual(sample.phases,['worker','worker','cleanup'])
  const source=program.replace('        value,err = self._deliver("library",key,ok=[0,7])',
  '        try: value,err = self._deliver("library",key,ok=[0,7])\n        except sdk.Unavailable as exc: value,err = str(exc.exit_code),exc.stderr')
  const recovered=record(t,boundary,{...bad,replies:[...bad.replies.slice(0,2),'4','release']},source)
  assert.deepEqual(recovered.result.results,[[4,'failed'],[8,'']])
})
test('module terminal, ordered tokens and captured process fields',t=>{
  const b={adapter:{},path:'shell',target:['args',0],command:['args',1],reply:'mapping'}
  const original='def execute(topo,request): return shell(topo["device"],["books",request["code"]])'
  const sample=record(t,b,{...options,replies:[options.replies[2]]},original,'service.execute')
  assert.deepEqual(sample.calls,[{target:'A',command:'books bb'}])
  assert.deepEqual(sample.result,options.replies[2])
})
test('bad fixtures do not count as source decisions',t=>{
  const b=structuredClone(boundary)
  b.adapter.instance.run_one={$return:'wrong'}
  assert.throws(()=>record(t,b),/cannot mock original method/)
  assert.throws(()=>captureBinding(entry,{...boundary,command:['$topo','template']}),/command must come/)
  assert.throws(()=>record(t,boundary,{...options,replies:[]}),/missing reply/)
})
test('source attempt to write during setup or open a socket refuses capture',t=>{
  for(const statement of ['open("bad","w")','__import__("socket").socket()']){
    const source=program.replace('        logger.info("entry")','        '+statement)
    assert.throws(()=>record(t,boundary,options,source),/unexpected (file write|external I\/O)/)
  }
})

test('actual nested cleanup is identified by a source frame, preserving response shape',t=>{
  const source=[
    'class Tally:',
    '    def release(self): self._deliver("catalog", "release")',
    '    def capture(self, request):',
    '        try: return self._deliver("catalog", "attempt")',
    '        finally: self.release()'
  ].join('\n')
  const b={...boundary,adapter:{cleanupFrames:['release']}, reply:'tuple'}
  const original={...options,replies:[{exit_code:9,stdout:'busy',stderr:'conflict'},'ok']}
  const sample=record(t,b,original,source)
  assert.deepEqual(sample.phases,['worker','cleanup'])
  assert.deepEqual(sample.result,{value:[9,'busy','conflict']})
})
test('callback mode with dict wire outcomes preserves status, body and exception kind',t=>{
  const source=[
    'class Bad(Exception): kind = "recovery"',
    'def perform(topo,task,callback):',
    '    status, out, err = callback(topo["device"],task["code"])',
    '    if status: raise Bad(err)',
    '    return {"value":out}'
  ].join('\n')
  const b={callback:true,invoke:{args:['$topo','$request','$wire']}, target:['args',0],
    command:['args',1],reply:'tuple'}
  const sample=record(t,b,{...options,replies:[options.replies[2]]},source,'service.perform')
  assert.equal(sample.outcome,'recovery')
  assert.deepEqual(sample.calls,[{target:'A',command:'bb'}])
})

test('argv evidence distinguishes empty arguments, embedded spaces and real delimiters',t=>{
  const b={adapter:{},path:'dispatch',target:['$topo','device'],command:['args']}
  const original=[
    'def invoke(topo,request):',
    '    dispatch("utility","-x","a b")',
    '    dispatch("utility","-x","a","b")',
    '    return dispatch("utility","-x","","b")',
  ].join('\n')
  const sample={...options,replies:['1','2','3']}
  const result=record(t,b,sample,original,'service.invoke')
  assert.deepEqual(result.calls.map(c=>c.command),["utility -x 'a b'","utility -x a b","utility -x '' b"])
  assert.throws(()=>record(t,{...b,command:{parts:[['args']],join:''}},sample,original,'service.invoke'),/cannot collapse argv/)
  assert.throws(()=>record(t,b,sample,'def invoke(topo,request): dispatch()','service.invoke'),/nonempty executable/)
})

test('fixture cannot substitute a source-defined value with a fabricated command',t=>{
  const b={adapter:{globals:{COMMAND:'forged'}},path:'emit',target:['$topo','device'],command:['args']}
  const source='COMMAND = "original"\ndef run(topo,request): return emit(COMMAND)'
  const sample={...options,replies:['ok']}
  assert.throws(()=>record(t,b,sample,source,'service.run'),/cannot override source assignment/)
  const c={...b,entryModule:'service',adapter:{instance:{COMMAND:'forged'}}}
  const owner='class Tally:\n    COMMAND="original"\n    def capture(self,topo,request): return self.emit(self.COMMAND)'
  assert.throws(()=>record(t,c,sample,owner),/cannot override original class attribute/)
  const result=record(t,{...b,adapter:{}},sample,source,'service.run')
  assert.deepEqual(result.calls,[{target:'A',command:'original'}])
})

