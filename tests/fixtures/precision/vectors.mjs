// Independent inputs for the original Python scenarios. No operation package
// or generated command is loaded here.
export function samplesFor(site) {
  const pair = site.deployment === '集中式'
  const req = {route:'east',seconds:7,tag:'R17',minimum:10}
  const job = pair?'J007':'U0004'
  const start = pair?'ACCEPTED|'+job:JSON.stringify({ok:true,run:{uuid:job}})
  const traffic = (id, n, path='east') => pair
    ? id+';'+path.toUpperCase()+';'+n
    : JSON.stringify({uid:id,flow:{destination:path,completed:String(n)}})
  const probe = [pair?'PAIR-6':'GRID-9',pair?'READY':'ONLINE',site.uplink+'|FREE']
  const read = [traffic(job,13),...pair?[]:[traffic(job,8)]]
  const vector = (id,replies,overrides={})=>({id,topo:site,request:{...req,...overrides},replies})
  const body = (raw,rows)=>[...probe,'BOUND',raw,...rows,'released','restored']
  return [
    vector('normal',body(start,read)),
    vector('zero_time',[],{seconds:0}),
    vector('busy_port',[...probe.slice(0,2),site.uplink+'|USED']),
    vector('wrong_version',['OLD']),
    vector('rejected',body(pair?'REJECTED|denied':'{"ok":false}',[])),
    vector('missing_identifier',body(pair?'ACCEPTED':'{"ok":true,"run":{}}',[])),
    vector('wrong_job',body(start,[traffic(pair?'J7':'U4',15),...read.slice(1)])),
    vector('too_little',body(start,read),{minimum:99}),
    vector('changed_args',body(start,[traffic(job,26,'west'),...pair?[]:[traffic(job,5,'west')]]),{route:'WEST',tag:'R009',seconds:11}),
    ...pair?[]:[vector('empty_second_node',body(start,[read[0],traffic(job,0)]))],
  ]
}
