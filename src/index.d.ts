export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type RedactMode = 'mask' | 'partial' | 'hash';

export interface DetectorRule {
  id: string;
  provider?: string;
  title?: string;
  severity?: Severity;
  pattern: RegExp;
  secretGroup?: number;
  minEntropy?: number;
  validate?: (secret: string, match: RegExpExecArray) => boolean;
}

export interface ScanOptions {
  minSeverity?: Severity;
  onlyRules?: string[];
  ignoreRules?: string[];
  allowPlaceholders?: boolean;
  customRules?: DetectorRule[];
  maxFileSizeBytes?: number;
}

export interface RedactOptions extends ScanOptions {
  mode?: RedactMode;
}

export interface Finding {
  ruleId: string;
  provider: string;
  title: string;
  severity: Severity;
  match: string;
  preview: string;
  entropy: number;
  index: number;
  length: number;
  line: number;
  column: number;
  file?: string;
}

export interface RedactResult {
  text: string;
  count: number;
  findings: Finding[];
}

export interface FileScanResult {
  filesScanned: number;
  findings: Finding[];
}

export function scan(text: string, options?: ScanOptions): Finding[];
export function redact(text: string, options?: RedactOptions): RedactResult;
export function scanFiles(targetPaths: string[], options?: ScanOptions): FileScanResult;
export function loadRules(): DetectorRule[];
export function shannonEntropy(value: string): number;
export function isLikelyPlaceholder(value: string): boolean;
