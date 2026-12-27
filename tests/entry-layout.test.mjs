import test from 'node:test'
import assert from 'node:assert/strict'
import {resolveProcessLayout,probeEvidence} from '../src/precision-entry.js'

const infer=(files,entry,boundary={},prefix='')=>{
  const response={entry,boundary:{process:true,...boundary}}
  const selected=new Set(files)
  resolveProcessLayout(response,{files:selected,prefix},selected)
  return response.boundary
}
test('unique class module and import root follow the actual source layout',()=>{
  assert.deepEqual(infer(['lib/core/adapter.py'],'core.adapter.Service.fetch'),{process:true,entryModule:'core.adapter',root:'lib'})
  assert.deepEqual(infer(['alpha/__init__.py'],'alpha.fetch'),{process:true,entryModule:'alpha'})
  assert.deepEqual(infer(['one/two/__init__.py'],'two.Entry.close'),{process:true,entryModule:'two',root:'one'})
  assert.deepEqual(infer(['src/a.py','fixtures/a.py'],'a.get',{root:'src'}),{process:true,entryModule:'a',root:'src'})
})
test('never guess between candidates or cross the selected folder',()=>{
  assert.throws(()=>infer(['one/s.py','two/s.py'],'s.fetch'),/Ambiguous/)
  assert.throws(()=>infer(['src/s.py'],'s.fetch',{root:'elsewhere'}),/disagrees/)
  assert.deepEqual(infer(['external/e.py'],'e.fetch',{},'selected/'),{process:true})
})
test('the probe reports exact token boundaries and distinct targets, never the machine environment',()=>{
  const wire={events:[{portableArgv:['readers','two words'],stdin:'unchanged',phase:'worker',invocation:'invoke',env:{token:'hidden'}}]}
  const [row]=probeEvidence([{id:'sample',calls:[{target:'t',command:'x'}],wire}])
  assert.deepEqual(row.process,[{argv:['readers','two words'],stdin:'unchanged',phase:'worker',method:'invoke'}])
  assert.equal(row.calls[0].target,'t')
  assert(!JSON.stringify(row).includes('hidden'))
})
