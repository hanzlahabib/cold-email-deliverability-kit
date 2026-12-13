export declare function analyzeColdEmail(input: { subject?: string; body?: string }): {
  score: number
  grade: 'A' | 'B' | 'C' | 'D' | 'F'
  verdict: string
  triggers: Array<{
    phrase: string
    category: string
    severity: 'high' | 'medium'
    replacement: string
    location: 'subject' | 'body' | 'both'
    count: number
  }>
  issues: Array<{ id: string; severity: string; title: string; detail: string; penalty: number }>
}

export declare function autoFixColdEmail(input: { subject?: string; body?: string }): {
  subject: string
  body: string
  applied: string[]
}

export declare function runLiveDnsCheck(
  domain: string,
  selector?: string | null,
): Promise<{
  domain: string
  score: number
  grade: 'A' | 'B' | 'C' | 'D' | 'F'
  verdict: string
  spf: { status: string; lookupCount: number; summary: string }
  dkim: { status: string; selector: string | null; summary: string }
  dmarc: { status: string; policy: string | null; summary: string }
}>

export declare function generateDnsRecords(options?: {
  domain?: string
  providers?: string[]
  customInclude?: string
  spfQualifier?: '~all' | '-all'
  dmarcPolicy?: 'none' | 'quarantine' | 'reject'
  ruaEmail?: string
}): {
  spfHost: string
  spfValue: string
  dmarcHost: string
  dmarcValue: string
}
