// Both bindings must reach the actual process capture. This is a local,
// finite comparison of the original project, never a device authorization.
import {isDeepStrictEqual as same} from 'node:util'
import {createHash} from 'node:crypto'

const need=(ok,message)=>{if(!ok)throw Error('External evidence: independent source invocations disagree on '+message)}
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex')
const definition=stage=>[stage.file,stage.line]
const frames=(stage,source)=>stage.nativeCalls?.filter(c=>same(definition(c),definition(source)))||[]
function forwards(outer,inner){
  const expected=frames(inner,inner)
  if(!expected.length||!same(frames(outer,inner),expected))return false
  // An alias must call the same code with the same arguments. A wrapper
  // must actually enter the other definition, even on a failed invocation.
  return !same(definition(outer),definition(inner))||outer.inputs===inner.inputs
}
export function processException(w){
  const error=w?.exception
  // The host creates a fresh discovery PATH for each run. Exceptions from
  // check_output may quote that shim path as part of the original command.
  if(!w?.path||typeof error?.message!=='string')return error
  return {...error,message:error.message.replaceAll(w.path,'<discovery-path>')}
}
function launch(e){
  const {PATH,...env}=e.env
  return {argv:e.portableArgv,env,envExplicit:e.envExplicit,stdin:e.stdin,stdio:e.stdio,phase:e.phase,
    checked:e.checked,invocationIndex:e.invocationIndex,exception:e.exception,cwdExplicit:e.cwdExplicit,cwdResolved:e.cwdResolved,
    resolution:e.resolution.kind,stdout:e.stdout,stderr:e.stderr,exit_code:e.exit_code}
}
function preparedReceiver(w){
  // Only a proven shared instance can be reached indirectly through a
  // module wrapper. Constructor and factory provenance remains mandatory.
  const first=w.stages[0]
  return w.receiverSource?.kind==='shared'&&first.onReceiver&&
    frames(first,first).some(row=>row.initializedBy?.length)
}
function effect(s,shared){
  const w=s.wire
  const [first,...tail]=w.stages
  return {
    id:s.id,topo:s.topo,request:s.request,replies:s.replies,calls:s.calls,phases:s.phases,result:s.result,
    outcome:s.outcome,exitException:w.exitException,exception:processException(w),events:w.events.map(launch),
    workspace:w.workspace,receiver:w.receiver,receiverSource:shared?undefined:w.receiverSource,
    setup:(w.setup?.calls??[]).map(({onReceiver,...call})=>shared?call:{...call,onReceiver}),
    constructors:w.constructors.map(({binding,...resolved})=>resolved),
    entry:[first.role,first.phase,first.status,first.exception],tail
  }
}
// Name the first mismatching stage or frame, never a hidden input, command,
// path or result. Keep the acceptance decision a full deep comparison.
export function differenceLocation(left,right){
  const summary=[]
  for(const key of Object.keys(left)){
    const a=left[key],b=right[key]
    if(same(a,b))continue
    let label=key
    if(Array.isArray(a)&&Array.isArray(b)){
      const index=a.findIndex((v,i)=>!same(v,b[i]))
      const i=index===-1?a.length:index
      label+='['+i+']'
      if(i>=Math.min(a.length,b.length))label+='.count'
      else if(['events','workspace','setup','initialization','constructors','stages'].includes(key)){
        for(const field of ['file','line','kind','path','after','site','role','inputs','status','onReceiver',
          'argv','env','envExplicit','stdin','stdio','phase','checked','exception','invocationIndex',
          'cwdExplicit','cwdResolved','resolution','stdout','stderr','exit_code']){
          if(!same(a[i]?.[field],b[i]?.[field])){label+='.'+field;break}
        }
      }
    }
    summary.push(label)
    if(summary.length===4)break
  }
  return summary.length?' (差异项，从 0 计数 '+summary.join(', ')+')':''
}
function provePair(a,b){
  const left=a.wire.stages[0],right=b.wire.stages[0]
  const shared=(!a.wire.receiverSource&&preparedReceiver(b.wire))||(!b.wire.receiverSource&&preparedReceiver(a.wire))
  const signature=effect(a,shared),other=effect(b,shared)
  if(!same(signature,other))need(false,a.id+differenceLocation(signature,other))
  const ab=forwards(left,right),ba=forwards(right,left)
  need(ab||ba,a.id+' (no native forwarding with identical inputs)')
  // Only additional outer frames may differ. A shared low-level transport
  // on its own is insufficient, including on exceptional release paths.
  for(const [i,e] of a.wire.events.entries()){
    const x=e.sites,y=b.wire.events[i].sites
    need(ab&&same(x.slice(0,y.length),y)||ba&&same(y.slice(0,x.length),x),
      a.id+' (divergent process site '+i+')')
  }
  return {id:a.id,behavior:digest(signature),frames:digest([left.nativeCalls,right.nativeCalls])}
}

export async function crossEntries({capture,analysis,reference,alternate,answer,vectors,trial,audit,signature,validateExternal}){
  const base=reference.samples[0]._binding
  need(audit.blind.lock&&audit.external?.assurance==='os-process-attempt'&&base.process===true&&
    answer.boundary.process===true&&answer.entry===alternate.entry&&alternate.boundary===analysis.boundary&&
    answer.terminal===analysis.boundary&&analysis.boundary==='subprocess.Popen','unsealed or unsupported boundary')
  // Host-generated perturbations precede sealing. Replay the exact consumed
  // replies (including the actual recovery branch) without synthetic fallback.
  const variants=(audit.suites??[]).flatMap(s=>s.samples)
  const expected=[...reference.samples,...variants]
  const inputs=[...vectors,...expected.map(({id,topo,request,replies})=>({id,topo,request,replies}))]
  async function run(record,binding,other){
    const samples=[]
    for(let i=0;i<inputs.length;i+=8){
      const batch=inputs.slice(i,i+8).map(x=>({...x,_binding:binding,_wire:{forward:definition(other)}}))
      const result=await capture(batch,record)
      need(result.samples.length===batch.length,'incomplete paired capture')
      validateExternal(result.samples)
      for(const [j,s] of result.samples.entries()){
        need(s.id===batch[j].id&&same(s._binding,binding),'wrong input or binding')
        for(const [file,d] of Object.entries(s.files)){
          // Extra imports of the independent wrapper are pinned to the same
          // project snapshot by the host before qualification can complete.
          if(record===alternate&&!Object.hasOwn(record.files,file))record.files[file]=analysis.files[file]??d
          need(record.files[file]===d,'changed dependency '+file)
        }
        samples.push(s)
      }
    }
    return samples
  }
  const peer=await run(alternate,answer.boundary,trial.wire.stages[0])
  const author=await run(analysis,base,peer[0].wire.stages[0])
  const pairs=author.map((s,i)=>{
    if(i>=vectors.length){
      const baseline=expected[i-vectors.length]
      need(same(s.files,baseline.files)&&same(signature(s),signature(baseline)),s.id+' (training drift)')
    }
    return provePair(s,peer[i])
  })
  audit.equivalence={count:pairs.length,variants:variants.length,author:analysis.entry,examiner:alternate.entry,pairs}
  return {original:{samples:author.slice(0,vectors.length)},rechecked:{samples:peer.slice(0,vectors.length)},
    peerTraining:peer.slice(vectors.length,vectors.length+reference.samples.length)}
}
