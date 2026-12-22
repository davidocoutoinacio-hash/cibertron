// Varredura de credenciais escritas no código-fonte (fora do .env)
export { RULES, type Rule, type Severity } from './rules.ts';
export {
  isEnvFile, MAX_FINDINGS_PER_FILE, scanDirectory, scanText,
  type EnvProblem, type Finding, type SecretScanOptions, type SecretScanResult,
} from './scan.ts';
export { scanHistory, type HistoryFinding, type HistoryScanOptions, type HistoryScanResult } from './history.ts';
export { formatHistoryReport, formatReport } from './report.ts';
