import {compileCandidate} from '../src/precision-agent.js'
const file='desk.py'
const program=`import subprocess

class Batch:
    def __init__(self, ticket):
        self.ticket=ticket
    def call(self, arg):
        return subprocess.check_output(["pressline", arg, self.ticket],text=True).strip()
    def __enter__(self):
        assert self.call("open") == "ready"
        return self
    def mark(self):
        self.call("mark")
    @property
    def summary(self):
        return {"value": self.call("read")}
    def __exit__(self, typ, err, tb):
        if self.call("status") == "held":
            self.call("close")

def open_batch(ticket):
    return Batch(ticket)
`
const flow=`def run(topo,request,act):
    assert act("begin").strip()=="ready"
    try:
        if act("mark")["exit_code"]:
            raise ConnectionError()
        record=act("read")
        if record["exit_code"]:
            raise ConnectionError()
        return {"value":record["stdout"].strip()}
    finally:
        status=act("status")
        if status["exit_code"]:
            raise RecoveryError()
        if status["stdout"].strip()=="held":
            act("close")
`
const topo={deployment:'分布式',node:'lab'}
const action=(name,after,opts={})=>({name,argv:['pressline',name==='begin'?'open':name,'{request.ticket}'],
  max:1,target:'topo.node',effect:'query',after,...opts})
const change={effect:'change',offline:true}
const actions=[
  action('begin',['start'],change),action('mark',['begin'],{...change,raw:true}),
  action('read',['mark'],{raw:true}),
  action('status',['read','mark'],{raw:true,phase:'cleanup',finish:true}),
  action('close',['status'],{...change,phase:'cleanup',finish:true}),
]
const entry='desk.open_batch'
const boundary={process:true,target:['$topo','node'],invoke:{args:[{$path:['$request','ticket']}]},
  lifecycle:{receiver:'context',release:'source',use:[{method:'mark'},{property:'summary.value'}]}}
const sample=(ticket,...replies)=>({id:ticket,request:{ticket},replies})
const proposal={action:'submit',entry,boundary,guide:'在隔离环境中执行标记并获取本次结果，保留原有的条件释放逻辑。',
  samples:[sample('a','ready','',' north ','held',''),sample('b','ready','','south','free'),sample('c','busy')],actions,flow}
const reason='The original object changes state during acquisition and mark and reads the result, with conditional cleanup in exit.'
const review={entry,terminal:'subprocess.Popen',boundary,sample:sample('d','ready','','west','held',''),selectors:[],
  risks:[],executionLimits:['Resource ownership cannot be established from the source.'],
  challenges:[{...sample('e','rejected'),reason:'Rejected acquisition does not start the context.'}],
  effects:['change','change','query'],effectEvidence:reason,
  safety:{file,excerpt:'class Batch:',reason,completeEffects:false,fixedEffects:true,rolesPreserved:true}}
const plan=()=>compileCandidate(proposal,topo.deployment,true)
export {file,program,topo,sample,proposal,review,plan}
