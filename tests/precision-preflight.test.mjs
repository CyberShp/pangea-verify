import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {VerificationHarness} from '../src/harness.js'
import {SshTransport} from '../src/transport-ssh.js'

const marker='echo PANGEA_PREFLIGHT_TEST_MARKER'
const modes={
  host:{authorizePrecision:()=>false},
  loopback:{precisionReplay:{digest:'a'.repeat(64),targets:['local']}}
}

const snapshot=['PANGEA_PREFLIGHT_OK','---PANGEA_SNAP_BEGIN---','DEF_DEV:mgmt0',
  'ADDR:mgmt0 inet 10.24.2.8/24','LINK:mgmt0 UP','ADDR:data0 inet 10.24.3.9/24','LINK:data0 UP',
  '---PANGEA_SNAP_END---',''].join('\n')

async function fixture(t,options){
  const dataRoot=await mkdtemp(path.join(tmpdir(),'preflight-proof-'))
  t.after(()=>rm(dataRoot,{recursive:true,force:true}))
  const resolvedTopology={id:'room',nodes:{local:{id:'local',role:'controller',ssh:{
    ip:'127.0.0.1',port:21452,username:'fixture',probe_tools:['extra_tool'],
    probe_dirs:['/fixture'],default_process:'fixture_process'
  }}}}
  const sent=[],workers=[]
  // Stop at the transport. No test starts a device, runs a script or uses SSH.
  t.mock.method(SshTransport.prototype,'exec',async(target,command)=>{
    sent.push({target,command})
    return {success:true,exit_code:0,stdout:snapshot,stderr:''}
  })
  const harness=new VerificationHarness({...options,runWorker:async({record})=>{
    workers.push(record.preflight)
    throw Error('fixture stops at worker handoff')
  }})
  const start=(input={})=>harness.runTask({dataRoot,resolved_topology:resolvedTopology,
    targets:[{target_key:'sample'}],...input})
  return {sent,workers,start,harness,resolvedTopology}
}

for(const [mode,options] of Object.entries(modes)){
  test(mode+' rejects custom stage zero before any SSH or worker',async t=>{
    const {sent,workers,start}=await fixture(t,options)
    const error=await start({custom_probe_cmd:marker}).then(()=>null,e=>e)
    const matches=sent.filter(row=>row.command.includes(marker)).length
    t.diagnostic('transport marker count='+matches+', outbound calls='+sent.length+', worker count='+workers.length)
    assert.equal(matches,0,'custom echo marker reached SSH before approval')
    assert.equal(sent.length,0)
    assert.equal(workers.length,0)
    assert.equal(error?.statusCode,403)
  })
  test(mode+' refuses general verification and injection options before startup',async t=>{
    const {sent,workers,start}=await fixture(t,options)
    for(const input of [{target_pid:'32'},{target_process:'fixture'},{target_binary:'/fixture/bin'},
      {marker_strings:['marker']},{mode:'fault_injection'},{points:[{id:'test'}]},{profiles:[{name:'test'}]}]){
      await assert.rejects(start(input),{statusCode:403})
    }
    assert.equal(sent.length,0)
    assert.equal(workers.length,0)
  })
  test(mode+' performs no generic tool search, implicit process lookup or teardown probe',async t=>{
    const {sent,workers,start}=await fixture(t,options)
    const result=await start()
    assert.equal(result.error,'fixture stops at worker handoff')
    assert.equal(workers.length,1)
    assert.equal(workers[0].baseline,null)
    assert.equal(workers[0].command_ids.length,1)
    assert.equal(sent.length,1)
    assert.match(sent[0].command,/ip -o addr show/)
    assert.doesNotMatch(sent[0].command,/fixture_process|extra_tool|\/fixture|command -v|ps -eo|\/proc\//)
    assert.ok(workers[0].snapshots.local.mgmt_nics.includes('mgmt0'))
  })
  test(mode+' rejects incomplete network snapshots, clipped receipts and failed handshakes',async t=>{
    const {harness,resolvedTopology}=await fixture(t,options)
    for(const response of [{stdout_truncated:true},{stderr_truncated:true},{timed_out:true},{success:false},
      {stdout:'NO_PANGEA_PREFLIGHT_OK'},{stdout:snapshot.split('---PANGEA_SNAP_END---')[0]}]){
      const session={execInternalSsh:async()=>({success:true,stdout:snapshot,...response}),
        applyRuntimeNodeProtection:()=>assert.fail('partial snapshot applied')}
      const preflight=await harness.runPreflight({session,record:{},resolvedTopology})
      assert.equal(preflight.ok,false,JSON.stringify(response))
    }
  })
  test(mode+' protects management interfaces and fixes recovery commands independent of user input',async t=>{
    const {harness,resolvedTopology}=await fixture(t,options)
    const calls=[],protections=[]
    const session={
      execInternalSsh:async(target,command)=>{
        calls.push(command)
        return {success:true,stdout:calls.length===1?snapshot:'PANGEA_PREFLIGHT_OK\n',command_id:'test'}
      },
      applyRuntimeNodeProtection:(target,values)=>protections.push(values)
    }
    await assert.rejects(harness.runPreflight({session,record:{custom_probe_cmd:marker},resolvedTopology}),{statusCode:403})
    const response=await harness.runPreflight({session,record:{instructions:marker},resolvedTopology})
    assert.equal(response.ok,true)
    assert.equal(response.baseline,null)
    assert.deepEqual(response.command_ids,['test'])
    assert.ok(protections[0].mgmt_nics.includes('mgmt0'))
    assert.ok(protections[0].mgmt_ips.includes('10.24.2.8'))
    resolvedTopology.nodes.local.ssh.probe_tools=['different_tool']
    const resumed=await harness.runPreflight({session,record:{},resolvedTopology})
    assert.equal(resumed.ok,true)
    assert.equal(calls.length,2)
    assert.equal(calls[0],calls[1])
    assert.ok(!calls[0].includes(marker))
  })
}

test('general verification keeps its configured stage zero and tool discovery',async t=>{
  const {workers,sent,start}=await fixture(t,{})
  await start({custom_probe_cmd:marker})
  assert.equal(workers.length,1)
  assert.ok(sent[0].command.includes(marker))
  assert.ok(sent[0].command.includes('extra_tool'))
  assert.ok(sent.some(row=>row.command.includes('fixture_process')))
})
