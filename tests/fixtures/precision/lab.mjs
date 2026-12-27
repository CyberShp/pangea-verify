import assert from 'node:assert/strict'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { generateKeyPairSync } from 'node:crypto'
import { promisify } from 'node:util'
import { execFile } from 'node:child_process'
import ssh2 from 'ssh2'
import { VerificationHarness, operationDigest } from '../../../src/index.js'

const exec = promisify(execFile)
const root = fileURLToPath(new URL('../../../',import.meta.url))

// This lab has different endpoints, port names, leases, timings and job IDs
// from every capture sample. Only exact protocol requests are accepted.
export function labSite(pair) {
  const topo = pair
    ? {deployment:'集中式',primary:'west',peer:'east',switch:'sw9',uplink:'eth49',port:'port76'}
    : {deployment:'分布式',control:'leader',workers:['rack1','rack2'],pool:'pool73',switch:'sw9',uplink:'eth49'}
  const request = {tag:'L090',seconds:13,route:'north',minimum:20}
  const expected = [
    ...(pair ? [
      ['west','pairctl show --version','PAIR-6'],
      ['west','pairctl get --port port76','READY'],
    ] : [
      ['leader','gridctl show --release','GRID-9'],
      ['rack1','gridctl status --group pool73','ONLINE'],
    ]),
    ['sw9','patchctl show --port eth49','eth49|FREE'],
    ['sw9','patchctl bind --port eth49 --lease L090','BOUND'],
    ...(pair ? [
      ['west','pairctl start --peer east --port port76 --route NORTH --seconds 13 --lease L090','ACCEPTED|J0091'],
      ['east','pairctl query --job J0091','J0091;NORTH;27'],
      ['west','pairctl stop --lease L090','released'],
    ] : [
      ['leader','gridctl launch --pool pool73 --via rack1 --path north --ttl-ms 13000 --key L090','{"ok":true,"run":{"uuid":"G0003"}}'],
      ['rack1','gridctl query --run G0003 --json','{"uid":"G0003","flow":{"destination":"north","completed":"16"}}'],
      ['rack2','gridctl query --run G0003 --json','{"uid":"G0003","flow":{"destination":"north","completed":"18"}}'],
      ['leader','gridctl cancel --key L090','released'],
    ]),
    ['sw9','patchctl unbind --port eth49 --lease L090','restored'],
  ]
  return {topo,request,expected}
}

async function device(handler) {
  const {privateKey} = generateKeyPairSync('rsa',{modulusLength:2048,privateKeyEncoding:{type:'pkcs1',format:'pem'}})
  const clients = new Set()
  const server = new ssh2.Server({hostKeys:[privateKey]}, client=>{
    clients.add(client)
    client.on('close',()=>clients.delete(client)).on('error',()=>{})
    let node
    client.on('authentication',ctx=>{
      if (ctx.method!=='password' || ctx.password!=='fixture') return ctx.reject(['password'])
      node = ctx.username
      ctx.accept()
    })
    client.on('ready',()=>client.on('session',accept=>{
      const session = accept()
      session.on('exec',(acceptExec,_reject,info)=>{
        const stream = acceptExec()
        const response = info.command.includes('PANGEA_PREFLIGHT_OK')?'PANGEA_PREFLIGHT_OK':handler(node,info.command)
        stream.write((response??'unexpected command')+'\n')
        stream.exit(response===undefined?1:0)
        stream.end()
      })
    }))
  })
  await new Promise((resolve,reject)=>server.on('error',reject).listen(0,'127.0.0.1',resolve))
  return {port:server.address().port,close:async()=>{
    for (const c of clients) c.end()
    await new Promise(resolve=>server.close(resolve))
  }}
}

export async function runLab(dir, plan, {failure=''}={}) {
  const pair = plan.deployment === '集中式'
  const {topo,request,expected} = labSite(pair)
  const client = path.join(dir,'consumer')
  await mkdir(client,{recursive:true})
  for (const name of ['src','bin','package.json']) await cp(path.join(root,name),path.join(client,name),{recursive:true})

  for (const [name,value] of Object.entries({operation:plan,topo,request})) {
    await writeFile(path.join(client,name+'.json'),JSON.stringify(value,null,2))
  }
  const seen = []
  let linked = false, running = false, output
  const ssh = await device((target,cmd)=>{
    const next = expected[seen.length]
    seen.push([target,cmd])
    if (next?.[0]!==target || next[1]!==cmd) return undefined
    if (cmd.includes(' bind ')) linked = true
    if (/ (start|launch) /.test(cmd)) running = linked
    if (cmd.includes(' query ')) {
      if (!running) return undefined
      if (failure==='identity') return next[2].replace('J0091','J91').replace('G0003','G3')
    }
    if (/ (stop|cancel) /.test(cmd)) running = false
    if (cmd.includes(' unbind ')) {
      if (failure==='cleanup') return undefined
      linked = false
    }
    return next[2]
  })
  try {
    const nodes = Object.fromEntries([...new Set(expected.map(([id])=>id))].map(id=>[id,{
      id,role:id==='sw9'?'switch':'controller',
      ssh:{ip:'127.0.0.1',port:ssh.port,username:id,auth_kind:'password',password:'fixture'},
    }]))
    const harness = new VerificationHarness({})
    const digest = operationDigest(plan)
    const record = await harness.runTask({
      resolved_topology:{id:'lab',name:'isolated',nodes},dataRoot:dir,cwd:client,targets:[{target_key:'scenario'}],
      runWorker:async ({gatewayUrl,gatewayToken})=>{
        const args = ['bin/cli.mjs','run-precision','--operation','operation.json','--topo','topo.json','--request','request.json','--approve',digest]
        // The worker is not granted host file access, Python or child processes.
        const permissions = [process.allowedNodeEnvironmentFlags.has('--permission')?'--permission':'--experimental-permission',
          '--allow-fs-read='+client]
        if (process.allowedNodeEnvironmentFlags.has('--allow-net')) permissions.push('--allow-net')
        const {stdout} = await exec(process.execPath,[...permissions,...args],{
          cwd:client,timeout:30000,env:{PATH:'',PANGEA_VERIFY_GATEWAY_URL:gatewayUrl,PANGEA_VERIFY_GATEWAY_TOKEN:gatewayToken},
        })
        output = JSON.parse(stdout)
        assert.equal(output.digest,digest)
        assert.deepEqual(output.result,{job:pair?'J0091':'G0003',completed:pair?27:34,path:'NORTH'})
        return {summary:'synthetic protocol observation',items:[{target_key:'scenario',verdict:'confirmed',
          hits:'',observed_behavior:JSON.stringify(output.result),evidence_command_ids:output.command_ids,cleanup_verified:true}]}
      },
    })
    const ledger = (await readFile(harness.transcriptFile(dir,record.id),'utf8')).trim().split('\n').map(x=>JSON.parse(x))
    const actual = ledger.filter(x=>x.phase!=='preflight')
    assert.equal(record.status,failure?'failed':'completed',record.error)
    assert.equal(record.cleanup.status,failure==='cleanup'?'failed':'ok')
    assert.equal(running,false)
    assert.equal(linked,failure==='cleanup')
    assert.deepEqual(seen,expected.map(([node,command])=>[node,command]))
    assert.deepEqual(actual.map(r=>[r.target,r.command]),seen)
    if (!failure) {
      assert.ok(actual.every(r=>r.success && !r.blocked && r.exit_code===0))
      assert.deepEqual(output.command_ids,actual.slice(0,-2).map(r=>r.command_id))
      assert.equal(record.draft_verdicts.length,1)
    } else assert.equal(record.draft_verdicts.length,0)
    const report = {status:record.status,id:record.id,digest,preflight:record.preflight.ok,cleanup:record.cleanup.status,
      output,commands:seen,restored:!linked && !running}
    await writeFile(path.join(dir,'report.json'),JSON.stringify(report,null,2))
    return report
  } finally {await ssh.close()}
}
