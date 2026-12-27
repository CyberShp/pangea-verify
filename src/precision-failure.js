// An exception-only query earns coverage from two rejected executions of the
// original. Change only the observed state, not the caller, failed command,
// exit status, or the events leading to it. Require the same pair again from
// independent challenges sealed before the candidate was evaluated.
import {isDeepStrictEqual as same} from 'node:util'
import {wire} from './precision-reply.js'

const demand=(ok,why)=>{if(!ok)throw Error('Exception path: '+why)}
const rejected=outcome=>['transport','parse','condition'].includes(outcome)

export async function verifyFailurePaths({plan,analysis,reference,compare,challenges,answer,required=[],original=[]}){
  const queries=plan.steps.filter(s=>s.failureOf)
  if(!queries.length){
    demand(!required.length,'context failure without a registered read')
    return []
  }
  demand(analysis.agent?.evidence==='external/1','need the original final transport and independent challenges')
  const samples=challenges??reference.samples
  const failures=samples.filter(s=>rejected(s.outcome))
  const results=await compare(plan,analysis,{...reference,samples:failures},{partial:true})
  const rows=[]
  const byName=new Map(plan.steps.map(s=>[s.name,s]))
  for(const [i,{failureRead}] of results.entries()){
    if(!failureRead)continue
    const sample=failures[i]
    const {at,index,state,instance,actions,undo}=failureRead
    const name=actions[index], query=byName.get(name)
    const {calls,phases,replies}=sample
    demand(query?.failureOf===actions[at]&&index===at+1&&actions.length===index+1&&
      phases?.length===calls.length&&phases.every((p,k)=>p===(k<=index?'worker':'cleanup'))&&
      wire(replies[at]).exit_code>0,'missing source phase or failed write on '+sample.id)
    // A second agent classifies the exceptional calls themselves, without
    // being shown the author's proposed actions, effect names or examples.
    if(challenges){
      const effects=answer.challenges[samples.indexOf(sample)]?.effects
      demand(same(effects,actions.map(a=>byName.get(a).effect)),
        'independent effects disagree or are absent on '+sample.id)
    }
    if(!['owned','before','foreign'].includes(state))continue
    const receipt=wire(replies[index])
    if(receipt.exit_code||receipt.stderr.trim())continue
    const recovered=calls.slice(index+1).filter(c=>same(c,undo)).length
    demand(recovered===(state==='owned'?1:0)&&
      (state!=='owned'||same(calls[index+1],undo)),'unjustified cleanup on '+sample.id)
    rows.push({name,sample,at,index,state,instance,undo})
  }
  for(const id of required){
    if(samples.some(s=>s.id===id))demand(rows.some(row=>row.sample.id===id),
      'unverified context entry failure on '+id)
  }
  const certified=[]
  for(const query of queries){
    const candidates=rows.filter(r=>r.name===query.name)
    let pair
    const known=original.filter(row=>row.name===query.name).map(row=>String(row.instance))
    for(const positive of candidates.filter(r=>r.state==='owned')){
      const {sample:a,index,undo}=positive
      if(known.includes(String(positive.instance)))continue
      const negative=candidates.find(({sample:b,index:j,state,undo:other})=>
        state!=='owned'&&index===j&&same(a.topo,b.topo)&&same(a.request,b.request)&&same(undo,other)&&
        same(a.calls.slice(0,index+1),b.calls.slice(0,index+1))&&
        same(a.replies.slice(0,index).map(wire),b.replies.slice(0,index).map(wire))&&
        !same(wire(a.replies[index]),wire(b.replies[index]))&&
        same(a.calls.slice(index+2),b.calls.slice(index+1))&&
        same(a.replies.slice(index+2).map(wire),b.replies.slice(index+1).map(wire)))
      if(negative){pair=[positive,negative];break}
    }
    demand(pair,'missing paired original rejections (owned and unchanged/foreign, distinct instance) for '+query.name)
    certified.push(...pair)
  }
  return certified
}
