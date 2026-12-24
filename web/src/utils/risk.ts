export const LEVELS = [
  { k: 'compromised', t: '疑似失陷', c: '#d92d20' },
  { k: 'high', t: '高风险', c: '#f04438' },
  { k: 'medium', t: '中风险', c: '#f79009' },
  { k: 'low', t: '低风险', c: '#3b6ef6' },
  { k: 'clean', t: '未发现异常', c: '#12b76a' },
]
export const levelColor = (l: string) => LEVELS.find((x) => x.k === l)?.c || '#98a2b3'
export const STAGES: Record<string, string> = { initial_access: '初始访问', execution: '执行', persistence: '持久化', command_and_control: '命令与控制', defense_evasion: '防御规避' }
