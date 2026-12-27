import {test} from 'node:test'
import assert from 'node:assert/strict'
import {classifyGuard, inspectState, snapshotHash} from '../src/precision-state.js'
const reply=stdout=>({exit_code:0,stdout})
const watched=reply('in-use')
const g={version:1,resource:'r',probe:'q',before:snapshotHash(reply('{}')),after:'{"k":1,"id":"r"}',
  mode:'json',settleMs:0,dependsOn:[],watch:[{command:'u',before:snapshotHash(watched)}],digest:'1'.repeat(64)}
test('Only a complete observation with unchanged neighbours matches',()=>{
  assert.equal(classifyGuard(g,reply('{"id":"r", "k":1}'),[watched]),'owned')
  assert.equal(classifyGuard(g,reply('{}'),[watched]),'before')
  assert.equal(classifyGuard(g,reply(g.after),[reply('drift')]),'foreign')
  assert.equal(classifyGuard(g,reply(g.after),[]),'unknown')
  assert.equal(classifyGuard(g,reply('{"k":1,"id":"r","owner":"other"}'),[watched]),'foreign')
  for(const o of [reply('{"k":1,"k":1,"id":"r"}'),reply('{"k":1e0,"id":"r"}'),{...reply(g.after),stdout_truncated:true},reply('{"k":9007199254740993}')])assert.equal(classifyGuard(g,o,[watched]),'unknown')
})
test('Cyclic resource dependencies are rejected before dispatch',()=>{
  const q={name:'read',target:'t',effect:'query'}
  const a={target:'t',effect:'change',undo:{},name:'a',baseline:'read',state:{after:'a',dependsOn:['b']}}
  const b={...a,name:'b',state:{after:'b',dependsOn:['a']}}
  assert.throws(()=>inspectState(a,{},[q,b,a],()=>[]),/cyclic/)
})
