// Previous implementation retained only as a regression baseline for the
// original fixture. No production entrypoint imports this module.
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { inspectOperation } from '../../../src/precise-runtime.js'
import { extract, compareOperation } from '../../../src/precision.js'
import { synthesizeVectors } from './precision-vectors.js'
function need(ok, message) { if (!ok) throw new Error(message) }
const compiler = fileURLToPath(new URL('./precision.py',import.meta.url))

export async function learnStaticPrecision({project,scripts,topo,entry='',boundary='',validation,signal,trustedComparison=false}) {
  need(path.isAbsolute(project) && typeof scripts==='string' && !path.isAbsolute(scripts) && scripts.length,'请指定工程和用例相对目录')
  for (const name of [entry,boundary]) need(!name || /^[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+$/.test(name),'入口和边界请填写模块名.函数名')
  const {plan,analysis} = await extract({project,scripts,entry,boundary,deployment:topo.deployment},signal,compiler)
  const info = inspectOperation(plan)
  for (const name of info.inputs.filter(s=>s.startsWith('topo.'))) {
    let item = topo
    for (const key of name.split('.').slice(1)) {
      need(item && Object.hasOwn(item,key), 'Topo 缺少 '+name)
      item = item[key]
    }
    need(['string','number'].includes(typeof item),'Topo 需要标量 '+name)
    if (typeof item==='string' && item.length>=3) {
      need(!JSON.stringify(plan).includes(JSON.stringify(item)),'模板残留当前 Topo 标识，请改为输入参数')
    }
  }
  let vectors, vectorWarning
  if (!validation) {
    try { vectors = await synthesizeVectors(plan,topo) }
    catch (e) { vectorWarning = '无法自动生成样本，请提供独立对照。'+e.message }
    if (trustedComparison) {
      need(vectors,vectorWarning)
      validation = await extract(vectors,signal,fileURLToPath(new URL('../../../tools/precision_capture.py',import.meta.url)),
        ['--project',project,'--entry',analysis.entry,'--boundary',analysis.boundary,'--vectors','-'])
    }
  }
  const results = validation ? await compareOperation(plan,analysis,validation) : []
  const comparison = results.length ? '已与原脚本对照 '+results.length+' 组样本。' : '未提供原脚本对照，仅供阅读。'
  const skill = [
    '# '+plan.deployment+'操作指南',
    comparison+'尚无真实设备验证。执行前核对工具版本、目标、独占资源与恢复条件。',
    '## 输入','按当前环境提供 '+info.inputs.join('、')+'。保留回显标识的前导零。',
    '## 命令与回显','编号引用前面步骤的输出。条件不成立或解析失败时停止，进入已登记的恢复流程。',
    info.lines.join('\n'),
  ].join('\n\n')
  return {plan,analysis,results,skill,info,vectors,vectorWarning,validation}
}
