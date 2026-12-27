// Recovery rules are data only. An old plan with no rule keeps exit-code semantics.
export function validateAck(rule) {
  if (rule === undefined) return
  if (rule && typeof rule === 'object' && !Array.isArray(rule) && Object.hasOwn(rule, 'mode')) {
    const keys = Object.keys(rule)
    if (rule.mode === 'ignore' && keys.length === 1) return
    if ((rule.mode === 'exact' || rule.mode === 'trim') && keys.length === 2 && Object.hasOwn(rule, 'value')) {
      const { value } = rule
      if (typeof value === 'string' && value.length <= 160 && value.trim() &&
          !/[\p{Cc}\u2028\u2029]/u.test(value.replace(/[\r\n]+$/, ''))) return
    }
  }
  throw new Error('恢复回显规则无效')
}

export function checkAck(rule, stdout) {
  validateAck(rule)
  if (!rule || rule.mode === 'ignore') return true
  if (typeof stdout !== 'string') return false
  return (rule.mode === 'trim' ? stdout.trim() : stdout) === rule.value
}

// Only explicit command statuses can disarm the paired recovery. Transport
// exceptions, missing exits and a successful exit are never evidence of refusal.
export function validateSkipOnExit(codes) {
  if (codes === undefined) return
  if (!Array.isArray(codes) || !codes.length || codes.length > 16 ||
      new Set(codes).size !== codes.length ||
      !Array.from(codes).every(code => Number.isInteger(code) && code > 0 && code <= 255)) {
    throw new Error('未生效退出码须为 1 至 16 个不重复的非零状态码')
  }
}

export function confirmedRefusal(result, codes) {
  return result.success === false && !result.blocked && !result.error && !result.aborted &&
    result.timed_out === false && codes?.includes(result.exit_code) === true
}
