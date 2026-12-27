import test from 'node:test'
import assert from 'node:assert/strict'
import {bindingOptions} from '../src/precision-bindings.js'
import {pathParts} from '../src/precision-path.js'
import {resolveInput} from '../src/precise-runtime.js'

test('runtime derives legal key, position and field references from schema-free data',()=>{
  for(let i=0;i<64;i++){
    const key='f'+i
    const wanted='v'+i
    const value={name:'x',[key]:wanted}
    const topo={select:{col:wanted,slot:i%2},map:{[wanted]:value,other:{}},records:[value,{[key]:'other'}]}
    const paths=bindingOptions(topo)
    for(const expr of ['topo.records['+key+'=topo.select.col]','topo.map[topo.select.col]','topo.records[topo.select.slot]']){
      assert.ok(paths.includes(expr))
      assert.equal(resolveInput(pathParts(expr),topo),expr.endsWith('.slot]')?topo.records[i%2]:value)
    }
    topo.records[1][key]=wanted
    assert.ok(!bindingOptions(topo).some(expr=>expr.includes('['+key+'=')))
  }
})
test('possible paths are bounded, retain raw strings and omit non-unique values and need no scenario knowledge',()=>{
  const t={target:'REDACTED',rows:[{k:'REDACTED'},{k:'z'}],key:'z',bad:[{a:1},{}]}
  assert.ok(bindingOptions(t).includes('topo.rows[k=topo.target]'))
  assert.ok(bindingOptions({choice:1,buckets:Array.from({length:5000},()=>['a','b'])}).length<=80)
})
