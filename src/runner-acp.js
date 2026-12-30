import { readFile } from 'node:fs/promises'

const posixPath = value => String(value ?? '').replaceAll('\\', '/')

export function createAcpWorkerAdapter({
  launchSession,
  maxRepairTurns = 1,
  hardDurationMs = null,
} = {}) {
  if (typeof launchSession !== 'function') {
    throw new Error('createAcpWorkerAdapter 需要提供 launchSession(context) 函数')
  }

  return async context => {
    const { outputPath, prompt, signal, validateOutput } = context
    let session = null
    let hardTimer = null

    try {
      session = await launchSession({ ...context, prompt })
      const hasHardLimit = Number.isFinite(hardDurationMs) && hardDurationMs > 0
      const deadline = hasHardLimit
        ? new Promise((_, reject) => {
            hardTimer = setTimeout(() => reject(new Error(`真机核验超过总时长上限（${Math.round(hardDurationMs / 1000)}s），已终止`)), hardDurationMs)
          })
        : null
      deadline?.catch(() => {})
      const awaitWithDeadline = promise => deadline
        ? Promise.race([Promise.resolve(promise), deadline])
        : Promise.resolve(promise)

      await awaitWithDeadline(session.result)
      signal?.throwIfAborted?.()

      const readOutputJson = async () => {
        try {
          const text = await readFile(outputPath, 'utf8')
          return text.trim() ? JSON.parse(text) : null
        } catch {
          return null
        }
      }

      let parsed = await readOutputJson()
      let checked = validateOutput(parsed)
      let repairs = 0

      while (!checked.ok && repairs < maxRepairTurns && typeof session.continuePrompt === 'function') {
        repairs += 1
        const repairPrompt = [
          `宿主对 ${posixPath(outputPath)} 的确定性证据校验未通过：${checked.error}`,
          '请保留已完成的真实核验事实，仅修正上述字段错误（确保 evidence_command_ids 均来自宿主网关实际返回的 command_id，打桩模式未命中不得判 confirmed/excluded），覆写结果文件后立即结束。',
        ].join('\n')
        await awaitWithDeadline(session.continuePrompt(repairPrompt))
        signal?.throwIfAborted?.()
        parsed = await readOutputJson()
        checked = validateOutput(parsed)
      }

      if (!checked.ok) {
        throw new Error(`核验结果校验失败：${checked.error}`)
      }
      return checked.value
    } finally {
      clearTimeout(hardTimer)
      try { await session?.dispose?.() } catch {}
    }
  }
}

export async function runAutonomousVerification({
  harness,
  taskInput = {},
  workerAdapter,
} = {}) {
  if (!harness) throw new Error('harness 实例不能为空')
  if (typeof workerAdapter !== 'function') throw new Error('workerAdapter 必须是函数')

  const record = await harness.runTask({ ...taskInput, runWorker: workerAdapter })
  return { record }
}
