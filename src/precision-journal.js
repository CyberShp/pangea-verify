// The host owns these records. No worker response can mark a resource restored.
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { mkdir, open, readFile, rename, unlink, lstat, link, readdir } from 'node:fs/promises'
import path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { classifyGuard, validateGuard, resourceKey, changedProtection } from './precision-state.js'
import { orderedQueries } from './precision-observer-sequence.js'
import { checkBoundRead } from './precision-observer.js'
import { safeObservationWire } from './precision-observe.js'
import { verifyParserTemplates } from './precision-observer-parser.js'

const processKey = randomBytes(32)
const shaText = text => createHash('sha256').update(text).digest('hex')
const sha = data => shaText(JSON.stringify(data))
const leases = new Set()
const legacyUsers = new Map()
const fail = (ok, reason) => {
  if (!ok) throw Object.assign(new Error(reason), {statusCode:409})
}
const sign = (key, data) => createHmac('sha256',key).update(JSON.stringify(data)).digest('hex')
export function recoveryKey(key = processKey) {
  fail(key instanceof Uint8Array && key.length >= 32, '恢复密钥须由宿主提供，至少 32 字节')
  return Buffer.from(key)
}

export function exclusiveSet(targets = []) {
  fail(Array.isArray(targets) && targets.every(t=>typeof t==='string' && t.trim() && t===t.trim()),'无效的宿主独占授权')
  return new Set(targets)
}

async function syncDir(dir) {
  // Windows does not support opening a directory for fsync.
  if (process.platform==='win32') return
  const handle=await open(dir,'r')
  try { await handle.sync() } finally { await handle.close() }
}

async function create(file, data) {
  const fd=await open(file,'wx',0o600)
  try {
    await fd.writeFile(JSON.stringify(data)+'\n')
    await fd.sync()
  } finally {
    await fd.close()
  }
}

// Publish only fully flushed lease files. Crashing while preparing the
// temporary inode cannot leave an empty lease with no attributable owner.
async function reserveName(file, data) {
  const temp=file+'.'+randomUUID()+'.tmp'
  await create(temp,data)
  try { await link(temp,file) } finally { await unlink(temp) }
}
function journalPath(dir) { return path.join(dir,'recovery-v1.json') }
async function readJSON(file) {
  const stat = await lstat(file)
  fail(stat.isFile() && stat.size < 4*1024*1024, '恢复记录类型或大小无效')
  return JSON.parse(await readFile(file,'utf8'))
}

export async function readJournal(dir, sessionId, key) {
  const {data, signature} = await readJSON(journalPath(dir))
  const expected = sign(key, data)
  fail(typeof signature==='string' && /^[a-f0-9]{64}$/.test(signature) &&
    timingSafeEqual(Buffer.from(signature),Buffer.from(expected)) &&
    (data.version===1 || data.version===2 && data.requireObservedEffect===true ||
      data.version===3 && data.requireObservedEffect===true && data.permit?.subject?.operation===data.digest && !!data.digest) &&
    data.session===sessionId && data.dir===path.resolve(dir), '恢复记录身份或签名不一致')
  return data
}

const endpoint = node => sha([node.ssh.ip, node.ssh.port??22])
export const topologyRoute = topo => sha([topo.id,Object.entries(topo.nodes).sort(([a],[b])=>a.localeCompare(b))
  .map(([id,n])=>[id,n.id,n.role,n.ssh?.ip,n.ssh?.port??22,n.ssh?.username,n.jump_via])])
const hostID = topo => sha([topo.id, Object.entries(topo.nodes).sort(([a],[b])=>a.localeCompare(b))
  .map(([id,n])=>[id,n.id,n.role,n.ssh?.ip,n.ssh?.port??22,n.ssh?.username,n.jump_via,n.protected,n.test_resources])])
const complete = r => r && Number.isInteger(r.exit_code) && r.exit_code>=0 && r.exit_code<=255 &&
  !r.timed_out && !r.error && !r.aborted && !r.blocked && !r.stdout_truncated && !r.stderr_truncated
// Older signed entries only recorded "terminal", which cannot distinguish
// acceptance from rejection. Do not infer either result on takeover.
const rejected = entry => entry.terminal && entry.writeExit > 0

// An ordinary gateway session can already be armed when a protected job
// arrives. Both writers publish their intent first and then check for the
// other kind, so racing acquisitions cannot both pass. Legacy sessions can
// coexist with each other. They cannot take over durable recovery leases.
async function checkLegacyUsers(dir,hash){
  for(const name of await readdir(dir)){
    if(!name.startsWith(hash+'.user.'))continue
    let pid
    try {pid=await readJSON(path.join(dir,name))}
    catch(err){if(err.code==='ENOENT')continue;throw err}
    fail(Number.isSafeInteger(pid)&&pid>0,'设备会话记录无效')
    try{process.kill(pid,0)}catch(err){if(err.code==='ESRCH')continue;throw err}
    fail(false,'设备正在被其他任务使用')
  }
}

// A permanent lease remains while any record for the endpoint is unresolved.
// A short-lived claim prevents parallel takeovers after a process dies. Claims
// form a chain: nobody unlinks a possibly live recovery owner's file.
async function claim(file, owner, resume) {
  if (!resume) {
    try { await reserveName(file,owner) }
    catch(e) { if(e.code!=='EEXIST')throw e;fail(false,'设备已有未完成的恢复登记') }
    await syncDir(path.dirname(file))
  }
  fail((await readJSON(file))===owner,'恢复记录与设备独占登记不匹配')
  for (let i=0;i<128;i++) {
    const mark=file+'.'+owner+'.'+i
    try {
      await reserveName(mark,process.pid)
      try {
        fail((await readJSON(file))===owner,'恢复登记已被解除')
        return mark
      } catch(err) {
        await unlink(mark)
        throw err
      }
    } catch(e) {
      if(e.code!=='EEXIST')throw e
      const pid=await readJSON(mark)
      fail(Number.isSafeInteger(pid)&&pid>0,'设备独占登记损坏')
      try { process.kill(pid,0) } catch(err) { if(err.code==='ESRCH')continue; throw err }
      fail(false,'设备仍有活动的执行或恢复进程')
    }
  }
  fail(false,'设备接管记录过多，需核实本机状态')
}

export function openJournal({dir,lockDir,sessionId,key,topology,exclusive,exec,loaded,delay=sleep,requireObservedEffect=false,getPermit,recoveryPoll}) {
  const {attempts=1,intervalMs=200}=recoveryPoll??{}
  fail(Number.isSafeInteger(attempts)&&attempts>=1&&attempts<=6&&
    Number.isSafeInteger(intervalMs)&&intervalMs>=0&&intervalMs<=2000,'恢复轮询范围无效')
  fail(typeof requireObservedEffect==='boolean','requireObservedEffect must be boolean')
  const root=path.resolve(dir)
  const file=journalPath(root)
  const active=new Map()
  const users=new Map()
  const reserving=new Map()
  const data = loaded || {
    version:1, route:topologyRoute(topology), dir:root, session:sessionId, nonce:randomUUID(), entries:[], complete:false,
  }
  // A host can strengthen the policy, never weaken a signed intent. Keep the
  // same discovery path, but make old v1-only readers reject strict records.
  const strict=requireObservedEffect||data.version===2||data.requireObservedEffect===true
  let admitted=!loaded
  if(strict){
    data.version=data.permit?3:2
    data.requireObservedEffect=true
  }
  // A client can stop waiting after the backend has queued a change. On a
  // strict host neither zero nor nonzero proves that a baseline will persist.
  // Only a host-side refusal before dispatch rules out a delayed write.
  const synchronousSuccess=e=>!strict&&e.terminal&&e.writeExit===0
  const baselineConclusive=e=>e.notSent||(!strict&&rejected(e))||synchronousSuccess(e)
  // Recovery can succeed later, but must not turn an unobserved write or a
  // lost receipt into a successful business operation.
  const writeIssue=()=>{
    if(!strict)return
    const entry=data.entries.find(e=>e.stage!=='reserved'&&(!e.terminal||e.state!=='owned'))
    if(!entry)return
    if(entry.notSent)return '变更未发送'
    if(entry.state==='foreign')return '无法确认变更归属或保护状态'
    if(!entry.terminal)return '变更回执不完整'
    return '未能确认变更已生效'
  }
  const save=async()=>{
    data.revision=(data.revision||0)+1
    data.updated=new Date().toISOString()
    const temp=file+'.'+randomUUID()+'.tmp'
    const payload={data,signature:sign(key,data)}
    fail(Buffer.byteLength(JSON.stringify(payload))<4*1024*1024-1,'恢复记录容量不足')
    await create(temp,payload)
    await rename(temp,file)
    await syncDir(root)
  }
  const releaseUser=async hash=>{
    const mark=users.get(hash)
    if(!mark)return
    users.delete(hash)
    const n=legacyUsers.get(hash)-1
    if(n)legacyUsers.set(hash,n)
    else legacyUsers.delete(hash)
    await unlink(mark).catch(e=>{if(e.code!=='ENOENT')throw e})
  }
  const reserveUser=async hash=>{
    fail(!leases.has(hash),'设备已有独占任务')
    if(users.has(hash)){
      fail((await readJSON(users.get(hash)))===process.pid,'会话登记已改变')
      return
    }
    await mkdir(lockDir,{recursive:true,mode:0o700})
    const mark=path.join(lockDir,hash+'.user.'+data.nonce)
    await reserveName(mark,process.pid)
    users.set(hash,mark)
    legacyUsers.set(hash,(legacyUsers.get(hash)||0)+1)
    try{
      fail(!leases.has(hash),'设备已有独占任务')
      try{await lstat(path.join(lockDir,hash+'.lease'))}
      catch(err){if(err.code==='ENOENT')return;throw err}
      fail(false,'设备有未解除的恢复登记')
    }catch(err){
      await releaseUser(hash)
      throw err
    }
  }
  const legacy=async target=>{
    const node=topology.nodes[target]
    if(!node?.ssh)return
    const hash=endpoint(node)
    if(reserving.has(hash))return reserving.get(hash)
    const pending=reserveUser(hash)
    reserving.set(hash,pending)
    try{await pending}finally{reserving.delete(hash)}
  }
  const lock=async target=>{
    const hash=endpoint(topology.nodes[target])
    if(active.has(hash))return
    fail(!leases.has(hash)&&!legacyUsers.has(hash),'设备正在由其他网关使用')
    leases.add(hash)
    try {
      await mkdir(lockDir,{recursive:true,mode:0o700})
      const name=path.join(lockDir,hash+'.lease')
      const mark=await claim(name,data.nonce,!!loaded)
      active.set(hash,{name,mark})
      await checkLegacyUsers(lockDir,hash)
    } catch(err) {
      if(!active.has(hash))leases.delete(hash)
      throw err
    }
  }
  const release=async(only)=>{
    const errors=[]
    for(const [hash,{name,mark}] of active) {
      if(only&&hash!==only)continue
      try {
        const unresolved=data.entries.some(e=>!e.step?.ok && e.stage!=='reserved' &&
          endpoint(topology.nodes[e.target])===hash)
        if(admitted&&!unresolved) {
          fail((await readJSON(name))===data.nonce,'不能解除其他任务的独占登记')
          await unlink(name)
          await syncDir(lockDir)
        }
        await unlink(mark)
      } catch(err) { errors.push(err) }
      active.delete(hash)
      leases.delete(hash)
    }
    if(errors.length)throw errors[0]
  }
  const validate=(target,g)=>{
    validateGuard(g)
    if(g.parser)fail(JSON.parse(g.resource)[0]===target,'观测资源与目标不匹配')
    fail(exclusive.has(target) && Object.hasOwn(topology.nodes,target) &&
      topology.nodes[target].id===target && topology.nodes[target].ssh,'缺少目标主机独占授权')
    fail(!data.digest||data.digest===g.digest,'操作摘要不一致')
    fail(!data.host||hostID(topology)===data.host,'拓扑或保护策略已变化')
    for(const {command:cmd,index} of orderedQueries(g)) {
      if(index?g.watch[index-1].argv:g.argv)continue // validated with signed argv in validateGuard
      if(cmd.startsWith('env '))checkBoundRead(cmd,cmd.split(' '))
      const fileTool=/^(?:cat|ls|test|readlink|realpath|head|tail|stat)(?:\s|$)/i.test(cmd)
      fail(safeObservationWire(cmd)||(!fileTool&&/^[A-Za-z][A-Za-z0-9_. :,=+@%/-]{0,2047}$/.test(cmd)),
        '状态观察必须是单个只读命令')
    }
  }

  // A business exception path may consume the same real read once. Never
  // persist its payload, replay it on takeover, or derive authority from it.
  let lastProbe
  const postReceipt=id=>{
    if(closed||loaded||lastProbe?.id!==id||!lastProbe?.saved)return
    const receipt=lastProbe.receipt
    lastProbe=undefined
    return receipt
  }
  const observe=async(entry, when)=>{
    if(when==='post')lastProbe=undefined
    validate(entry.target,entry.guard)
    const g=entry.guard
    if(when==='post'||when==='verify'||when==='resume')await delay(g.settleMs)
    const results=[]
    let wrongTarget=false
    const queries=orderedQueries(g)
    for(const {command:cmd,index} of queries) {
      // A later failed probe must not erase a previously observed conflict.
      try{
        const result=await exec(entry.target,cmd,{
          safetyPhase:'probe_readonly',phaseLabel:'observe',timeoutMs:10000,execSignal:null,
        })
        if((result?.target!==undefined&&result.target!==entry.target)||
          (result?.command!==undefined&&result.command!==cmd))wrongTarget=true
        results[index]=result
      }catch{
        results[index]=null
      }
    }
    const watch=results.slice(1)
    const audit=g.parser?{parserSha256:shaText(g.parser),
      rawSha256:typeof results[0]?.stdout==='string'?shaText(results[0].stdout):null}:undefined
    const observed=wrongTarget?'foreign':await classifyGuard(g,results[0],watch,audit)
    // A failed write can coincide with an existing object. Require the
    // distinct instance already verified by classifyGuard in that case.
    // A lost receipt still uses the host's exclusive assignment.
    const refusal=(entry.terminal&&entry.writeExit!==0)||entry.reportedNonzero
    const value=observed==='owned'&&refusal&&!g.instance
      ? 'foreign' : observed
    const ownership=wrongTarget?'conflict':changedProtection(g,watch)?'shared':
      value==='unknown'?'unknown':
      when==='baseline'?(value==='before'?'eligible':'existing'):
      value==='owned'?'task':value==='before'?'baseline':'conflict'
    entry.checks.push({when,value,ownership,ids:queries.map(q=>results[q.index]?.command_id),at:new Date().toISOString(),...audit})
    if(when==='post'&&rejected(entry)&&!wrongTarget&&queries.every(({command,index})=>{
      const r=results[index]
      return complete(r)&&r.exit_code===0&&r.success===true&&typeof r.stdout==='string'&&typeof r.stderr==='string'&&
        !r.stderr.trim()&&r.command_id&&r.target===entry.target&&r.command===command
    }))lastProbe={id:entry.id,receipt:{...results[0]}}
    return value
  }
  // Repeat complete observations only while the device still shows the
  // previous state. A conflict or an incomplete read can never be polled away.
  const settle=async(entry,when,previous)=>{
    let result=await observe(entry,when)
    for(let i=1;i<attempts&&result===previous;i++){
      await save()
      await delay(intervalMs)
      result=await observe(entry,when)
    }
    return result
  }
  const begin=async(item,command)=>{
    lastProbe=undefined
    const {guard:g,target}=item
    validate(target,g)
    const probes=guard=>[guard.probe,...guard.watch.map(w=>w.command)]
    const hostEntries=data.entries.filter(e=>endpoint(topology.nodes[e.target])===endpoint(topology.nodes[target]))
    const reads=new Set([g,...hostEntries.map(e=>e.guard)].flatMap(probes))
    fail(![command,item.command,...hostEntries.flatMap(e=>[e.command,e.undo])].some(c=>reads.has(c)),
      '写入或恢复动作与观察命令冲突')
    fail(!data.complete && !writeIssue() && data.entries.length<24 && data.entries.every(x=>x.stage==='observed'&&
      ['owned','before'].includes(x.state)),'存在未核实的变更，禁止继续下发')
    const identity=resourceKey(g)
    fail(!data.entries.some(x=>endpoint(topology.nodes[x.target])===endpoint(topology.nodes[target])&&
      (x.guard.resource===g.resource||x.undo===item.command||identity&&resourceKey(x.guard)===identity)),
      '资源已登记')
    fail(g.dependsOn.every(id=>data.entries.some(x=>x.target===target&&x.guard.resource===id&&x.state==='owned')),
      '依赖对象未绑定到当前任务')
    if(!data.entries.length) {
      try {await lstat(file);fail(false,'当前任务有历史恢复记录')}catch(e){if(e.code!=='ENOENT')throw e}
    }
    const entry={target,id:randomUUID(),guard:structuredClone(g),command,undo:item.command,ack:item.ack,stage:'reserved',checks:[]}
    await verifyParserTemplates(entry.guard)
    try {
      // Reserve on disk before taking a durable lease. If the gateway dies
      // here, the next owner can retire the reservation without an undo.
      const permit=getPermit?.()
      if(permit){
        fail(strict&&permit.subject.operation===g.digest,'变更与宿主许可不符')
        data.version=3
        data.permit=permit
      }
      data.digest=g.digest
      data.host=hostID(topology)
      data.entries.push(entry)
      await save()
      await lock(target)
      const state=await observe(entry,'baseline')
      fail(state==='before','写前观察与基线或保护资源不一致 ('+entry.checks.at(-1).ownership+')')
      entry.stage='intent'
      await save()
    } catch(error) {
      // No submission can follow a failed fsync. Do not arm this action.
      if(data.entries.at(-1)===entry)data.entries.pop()
      const hash=endpoint(topology.nodes[target])
      if(!data.entries.some(x=>endpoint(topology.nodes[x.target])===hash))await release(hash)
      if(!data.entries.length)data.complete=true
      await save().catch(()=>{})
      throw error
    }
    return entry.id
  }

  const find=id=>{
    const entry=data.entries.find(x=>x.id===id)
    fail(entry,'恢复登记丢失')
    return entry
  }
  const after=async(id,receipt)=>{
    const entry=find(id)
    fail(entry.stage==='intent'&&!Object.hasOwn(entry,'terminal'),'写入回执已经登记')
    entry.terminal=!!complete(receipt)
    entry.writeExit=entry.terminal?receipt.exit_code:null
    // A truncated receipt is insufficient for success. Do not discard a
    // known failure code and accidentally treat it like a completely lost
    // reply when deciding whether the observed instance belongs to this run.
    if(strict&&!entry.terminal&&Number.isInteger(receipt?.exit_code)&&receipt.exit_code>0)
      entry.reportedNonzero=true
    entry.notSent=receipt?.blocked===true
    entry.commandID=receipt?.command_id
    // Preserve a refusal even if the process dies during the post-write read.
    if(entry.terminal||entry.reportedNonzero||entry.notSent)await save()
    entry.state=entry.notSent?'before':await settle(entry,'post','before')
    if(entry.state==='before'&&!baselineConclusive(entry))entry.state='unknown'
    entry.stage='observed'
    await save()
    if(lastProbe?.id===id)lastProbe.saved=true
    return entry.state
  }

  // If a crash lands between persistence of "undo-pending" and confirmation,
  // observation can close the record, but must never blindly repeat the undo.
  const restore=async item=>{
    lastProbe=undefined
    const entry=find(item.journal_id)
    const decision=(ok,state,reason,receipt)=>{
      const step={kind:'ssh',target:entry.target,guarded:true,resource:entry.guard.resource,
        state,ok,skipped:!receipt,description:'资源恢复核实',...(reason?{error:reason}:{}),
        ...(entry.guard.extra?{supplemental:true}:{}),
        ...(entry.checks.at(-1)?.ownership?{ownership:entry.checks.at(-1).ownership}:{}),
        ...(receipt?{command_id:receipt.command_id,exit_code:receipt.exit_code,ack_matches:receipt.ack_matches}:{})}
      return step
    }
    if(entry.step?.ok || entry.step?.receiptConflict)return entry.step
    const finish=async step=>{
      entry.step=step
      if(step.ok)entry.stage='resolved'
      await save()
      return step
    }
    if(entry.stage==='reserved')return finish(decision(true,'before'))
    const hold=(state,reason,receipt)=>finish(decision(false,state,reason,receipt))
    if(data.entries.some(x=>x.target===entry.target&&x.guard.dependsOn.includes(entry.guard.resource)&&!x.step?.ok))
      return hold('unknown','关联资源尚未恢复，保留父资源')
    const waitForChange=!baselineConclusive(entry)&&entry.state!=='owned'&&entry.stage!=='undo-pending'
    const state=await settle(entry,loaded?'resume':'prior',waitForChange?'before':undefined)
    if(state==='before') {
      if(baselineConclusive(entry)||entry.state==='owned'||entry.stage==='undo-pending')
        return finish(decision(true,state))
      return hold('unknown','尚未观察到变更，不能排除延迟生效')
    }
    // A prior conflict permanently disallows undo, even if the same value
    // reappears. Signed checks survive retries that replace the last step.
    if(entry.checks.some(check=>check.value==='foreign'))
      return hold('foreign','曾观察到归属或保护状态冲突，只能复核是否已恢复至基线')
    if(state!=='owned'||entry.notSent||(synchronousSuccess(entry)&&entry.state==='before'))
      return hold(state,'资源身份、归属或保护状态已变化')
    if(entry.stage==='undo-pending')return hold(state,'已有恢复命令可能在途，禁止重放')
    const priorStage=entry.stage
    entry.stage='undo-pending'
    await save()
    const receipt=await exec(entry.target,entry.undo,{
      safetyPhase:'armed',phaseLabel:'cleanup',timeoutMs:30000,execSignal:null,recoveryAck:entry.ack,
    })
    if(receipt?.blocked===true){
      entry.stage=priorStage
      return hold(state,'宿主在发送前拦截了恢复指令',receipt)
    }
    // Preserve a contradictory undo receipt even if verification is interrupted
    // or times out. A later baseline cannot resolve that contradiction.
    const explicitFailure=strict&&Number.isInteger(receipt?.exit_code)&&receipt.exit_code>0
    const conflict=explicitFailure||complete(receipt)&&(!receipt.success||
      (entry.ack?.mode!=='ignore'&&entry.ack&&receipt.ack_matches!==true))
    const holdConflict=state=>finish({...decision(false,state,'恢复回执与预期不一致',receipt),receiptConflict:true})
    if(conflict)await holdConflict('unknown')
    const result=await settle(entry,'verify','owned')
    if(conflict)return holdConflict(result)
    if(result!=='before')return hold(result,'未观察到资源恢复至基线',receipt)
    const step=decision(true,result,null,receipt)
    if(!complete(receipt))step.reconciled=true
    return finish(step)
  }
  const resume=async digest=>{
    fail(loaded&&!admitted&&!data.complete&&data.digest===digest,'没有与已批准操作摘要匹配的未完成记录')
    for(const x of data.entries) {
      validate(x.target,x.guard)
      if(!x.step?.ok&&x.stage!=='reserved')await verifyParserTemplates(x.guard)
      if(x.stage==='reserved'||x.step?.ok){
        const hash=endpoint(topology.nodes[x.target])
        const owner=await readJSON(path.join(lockDir,hash+'.lease')).catch(e=>{if(e.code!=='ENOENT')throw e})
        if(owner!==data.nonce)continue
      }
      await lock(x.target)
    }
    const current=await readJournal(root,sessionId,key)
    if(current.permit||data.permit)fail(JSON.stringify(current)===JSON.stringify(data),'恢复许可或记录已变化')
    fail(current.revision===data.revision&&current.nonce===data.nonce,'恢复登记已变化，拒绝复用过期快照')
    fail(strict||!current.requireObservedEffect,'禁止降低恢复观察要求')
    if(strict&&current.version===1)await save()
    admitted=true
    return data.entries.map(x=>({kind:'ssh',target:x.target,command:x.undo,guard:x.guard,
      ack:x.ack,journal_id:x.id,succeeded:x.step?.ok===true,last_step:x.step}))
  }
  const close=async()=>{
    lastProbe=undefined
    const held=active.size>0
    await Promise.allSettled([...reserving.values()])
    try{await release()}finally{await Promise.all([...users.keys()].map(releaseUser))}
    if(!admitted||loaded&&!held&&data.entries.some(x=>!x.step?.ok))return
    if(data.entries.length && data.entries.every(x=>x.step?.ok)) {
      data.complete=true
      await save()
    }
  }
  // The host and a late worker can request recovery together. Serialize
  // changes to a single signed revision, including shutdown. A deserialized
  // journal grants no authority until the lease and revision are checked.
  let closed=false,tail=Promise.resolve()
  const ordered=fn=>(...args)=>{
    const next=tail.then(()=>{
      if(fn===close){
        if(closed)return
        closed=true
      }else{
        fail(!closed,'恢复会话已关闭')
        fail(fn===resume||admitted,'尚未取得恢复登记的接管授权')
        fail(!loaded||fn===resume||fn===restore,'恢复接管期间不得再次写入')
      }
      return fn(...args)
    })
    tail=next.catch(()=>{})
    return next
  }
  return {begin:ordered(begin),after:ordered(after),restore:ordered(restore),close:ordered(close),
    resume:ordered(resume),legacy,writeIssue,strict,postReceipt}
}
