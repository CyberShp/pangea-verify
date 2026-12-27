// The only issuers are functions injected into the gateway by its owner.
// No CLI flags, JSON fields supplied by a client or model replies are grants.
import {createHash,randomUUID} from 'node:crypto'
import {topologyRoute} from './precision-journal.js'

const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex')
const deny=(ok,message)=>{
  if(!ok)throw Object.assign(new Error(message),{statusCode:403,outcome:'policy'})
}
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)
const equalSet=(ids,nodes)=>Array.isArray(ids)&&ids.length===nodes.length&&
  new Set(ids).size===nodes.length&&ids.every(id=>nodes.includes(id))

export function precisionAccess({sessionId,topology,exclusive,authorizePrecision,precisionReplay,takeover}){
  const authorization=typeof authorizePrecision==='function'
  deny(authorizePrecision===undefined||authorization,'宿主执行许可必须由宿主函数签发')
  deny(!takeover?.permit||authorization,'已登记的恢复需要原宿主重新授权')
  deny(!authorization||!takeover||takeover.permit,'专用宿主拒绝接管缺少原许可的记录')
  if(precisionReplay!==undefined){
    deny(!authorization&&!takeover&&digest(precisionReplay?.digest),'隔离复演授权无效')
    const nodes=Object.keys(topology.nodes)
    deny(nodes.length>0&&equalSet(precisionReplay.targets,nodes)&&nodes.every(id=>{
      const n=topology.nodes[id]
      return n.id===id&&!n.jump_via&&!n.http&&['127.0.0.1','::1'].includes(n.ssh?.ip)&&
        Number.isSafeInteger(n.ssh.port)&&n.ssh.port>=1024&&n.ssh.port<=65535
    }),'隔离复演只允许已指定的回环 SSH 替身')
  }
  const replay=precisionReplay?.digest
  const mode=authorization?'host':replay?'loopback':undefined
  let issued,claimed=false
  const claim=()=>{
    deny(!claimed,'本会话已消费执行机会')
    claimed=true
  }
  const admitReplay=({info,bindings})=>{
    deny(replay&&info.migration&&!info.recordOnly&&info.digest===replay&&
      bindings.every(({target})=>Object.hasOwn(topology.nodes,target)),'复演操作或目标与宿主授权不匹配')
    claim()
  }
  const authorize=async (phase,subject,details)=>{
    const decision=await authorizePrecision({phase,subject:structuredClone(subject),...details})
    deny(decision?.binding===subject.binding&&Number.isSafeInteger(decision.expiresAt)&&
      decision.expiresAt>Date.now()&&decision.expiresAt<=Date.now()+86400000,'宿主未批准本次操作或执行许可已过期')
    if(subject.change){
      deny(['isolated','guarded'].includes(decision.mode)&&decision.exclusive===true&&
        typeof decision.leaseId==='string'&&/^[a-zA-Z0-9_.:-]{1,160}$/.test(decision.leaseId),
        '真实变更要求持续独占或专用隔离资源')
      deny(decision.mode==='isolated'||subject.instanceBound,'共享资源没有可复核的任务实例')
    }else{
      deny(decision.mode==='query'&&decision.readOnly===true,'未绑定只读执行权限')
    }
    issued={subject,mode:decision.mode,leaseId:decision.leaseId,expiresAt:decision.expiresAt}
  }
  const admit=async({plan,info,ctx,bindings})=>{
    deny(authorization&&info.migration&&!info.replayOnly&&info.semantic,'此能力仅供隔离复演，不能接入真实目标')
    const steps=plan.steps.filter(s=>s.op==='send')
    deny(steps.length&&steps.every(s=>s.effect==='query'&&!s.undo||
      s.effect==='change'&&s.undo&&s.state&&!s.offline),'真实操作缺少可核实的观测或恢复条件')
    const changes=steps.filter(s=>s.effect==='change')
    const targets=[...new Set(bindings.map(b=>b.target))].sort()
    deny(typeof topology.id==='string'&&topology.id.trim()&&targets.length&&targets.every(id=>Object.hasOwn(topology.nodes,id)&&
      topology.nodes[id].id===id&&topology.nodes[id].ssh&&(!changes.length||exclusive.has(id))),
      '目标未绑定或缺少宿主独占授权')
    const subject={session:sessionId,nonce:randomUUID(),route:topologyRoute(topology),targets,
      operation:info.digest,topo:hash(ctx.topo),request:hash(ctx.request??null),
      change:!!changes.length,instanceBound:changes.every(s=>s.state.instance)}
    subject.binding=hash(subject)
    await authorize('admit',subject,{plan:structuredClone(plan),topo:structuredClone(ctx.topo),
      request:structuredClone(ctx.request),environment:topology.id})
  }
  const renew=async()=>{
    const prior=takeover?.permit
    if(!prior)return
    const {subject}=prior
    deny(authorization&&subject.session===sessionId&&subject.operation===takeover.digest&&
      subject.route===topologyRoute(topology)&&subject.change&&
      takeover.entries.every(e=>subject.targets.includes(e.target)&&exclusive.has(e.target)),
      '恢复目标或迁移摘要已改变')
    await authorize('resume',subject,{previous:structuredClone(prior),environment:topology.id})
    deny(issued.mode===prior.mode&&issued.leaseId===prior.leaseId,'恢复时独占资源已更换')
  }
  const check=async(phase,target,command)=>{
    if(!authorization)return
    deny(issued&&issued.subject.targets.includes(target)&&issued.subject.route===topologyRoute(topology)&&
      issued.expiresAt>Date.now()&&(!['cleanup','change'].includes(phase)||issued.subject.change),
      '当前操作不属于获准范围或许可已失效')
    const granted=await authorizePrecision({phase,...structuredClone(issued),target,command})
    deny(granted===true&&issued.expiresAt>Date.now()&&issued.subject.route===topologyRoute(topology),
      '实际指令、目标或独占状态未通过宿主复核')
  }
  return {mode,admit,admitReplay,renew,check,claim,
    current:()=>issued&&structuredClone(issued)}
}
