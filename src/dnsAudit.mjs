export const MANAGED_CONSUMER_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com',
  'yahoo.com', 'yahoo.co.uk', 'ymail.com', 'icloud.com', 'me.com', 'mac.com',
  'aol.com', 'protonmail.com', 'proton.me', 'pm.me',
])

const RESERVED_SUFFIXES = [
  '.local', '.internal', '.lan', '.home', '.arpa', '.localhost', '.example', '.invalid', '.test',
]

const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/i

export function normalizeDomainInput(raw) {
  const input = String(raw ?? '').trim().toLowerCase()
  if (!input) return { ok: false, error: 'Enter a sending domain (for example, acme.com).' }

  let candidate = input.replace(/^mailto:/i, '')
  if (candidate.includes('@')) candidate = candidate.split('@').pop() ?? ''
  candidate = candidate.replace(/^[a-z]+:\/\//i, '')
  candidate = candidate.split('/')[0] ?? ''
  candidate = candidate.split('?')[0] ?? ''
  candidate = candidate.split('#')[0] ?? ''
  if (candidate.includes('[') || candidate.includes(']') || (candidate.match(/:/g) ?? []).length > 1) {
    return { ok: false, error: 'IPv6 addresses are not valid sending domains.' }
  }
  candidate = candidate.split(':')[0] ?? ''
  candidate = candidate.replace(/\.+$/, '')

  if (!candidate || candidate.length > 253) {
    return { ok: false, error: 'Domain must be between 1 and 253 characters.' }
  }
  if (IPV4_RE.test(candidate)) {
    return { ok: false, error: 'Enter a domain name rather than an IP address.' }
  }
  if (candidate === 'localhost' || RESERVED_SUFFIXES.some((s) => candidate.endsWith(s))) {
    return { ok: false, error: 'Internal or reserved domains cannot be audited.' }
  }

  const labels = candidate.split('.')
  if (labels.length < 2 || !labels.every((l) => DOMAIN_LABEL_RE.test(l))) {
    return { ok: false, error: 'Invalid domain format.' }
  }
  const tld = labels[labels.length - 1] ?? ''
  if (!/^[a-z]{2,24}$/.test(tld)) {
    return { ok: false, error: 'Top-level domain must be 2–24 alphabetic characters.' }
  }
  return { ok: true, domain: candidate }
}

export function validateDkimSelector(raw) {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed) return { ok: true, selector: null }
  if (!SELECTOR_RE.test(trimmed)) {
    return { ok: false, error: 'Invalid DKIM selector characters.' }
  }
  return { ok: true, selector: trimmed }
}

export function parseSpfRecord(txtRecords, recursiveLookupCount) {
  const spfRecords = txtRecords.map((r) => r.trim()).filter((r) => /^v=spf1(?:\s|$)/i.test(r))
  if (spfRecords.length === 0) {
    return {
      status: 'fail', raw: null, recordCount: 0, qualifier: null, includes: [], redirect: null,
      mechanismsCount: 0, lookupCount: 0,
      issues: ['No SPF TXT record (v=spf1) found at root domain.'],
      summary: 'Missing SPF record.',
    }
  }
  if (spfRecords.length > 1) {
    return {
      status: 'fail', raw: spfRecords[0], recordCount: spfRecords.length, qualifier: null, includes: [], redirect: null,
      mechanismsCount: 0, lookupCount: 0,
      issues: [`Multiple SPF records (${spfRecords.length}) detected — RFC 7208 mandates one.`],
      summary: `Multiple SPF records (${spfRecords.length}) cause PermError.`,
    }
  }

  const raw = spfRecords[0]
  const tokens = raw.split(/\s+/).slice(1)
  const includes = []
  let redirect = null
  let localLookups = 0
  let qualifier = 'missing'

  for (const token of tokens) {
    const lower = token.toLowerCase()
    if (/^include:(.+)$/i.test(token)) {
      includes.push(token.slice('include:'.length))
      localLookups += 1
    } else if (/^redirect=(.+)$/i.test(token)) {
      redirect = token.slice('redirect='.length)
      localLookups += 1
    } else if (/^[+\-~?]?(?:a|mx|ptr|exists)(?::|\/|$)/i.test(lower)) {
      localLookups += 1
    } else if (/^([-~?+])all$/i.test(lower)) {
      qualifier = lower
    }
  }

  const lookupCount = recursiveLookupCount ?? localLookups
  const issues = []
  let status = 'pass'

  if (lookupCount > 10) {
    issues.push(`SPF requires ${lookupCount} DNS lookups (RFC 7208 limit is 10).`)
    status = 'fail'
  } else if (lookupCount >= 8) {
    issues.push(`SPF uses ${lookupCount}/10 allowed DNS lookups.`)
    status = 'warn'
  }

  if (qualifier === '+all') {
    issues.push('SPF ends with "+all" — dangerous open relay.')
    status = 'fail'
  } else if (qualifier === '?all' || (qualifier === 'missing' && !redirect)) {
    issues.push(`SPF qualifier "${qualifier}" does not enforce sender alignment.`)
    if (status === 'pass') status = 'warn'
  }

  const summary = status === 'pass' ? `Valid SPF (${qualifier}, ${lookupCount}/10 DNS lookups).` : issues[0]
  return { status, raw, recordCount: 1, qualifier, includes, redirect, mechanismsCount: tokens.length, lookupCount, issues, summary }
}

export function estimateRsaBitsFromBase64(b64) {
  const clean = b64.replace(/\s+/g, '')
  if (!clean) return 0
  const padding = clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0
  const byteLen = Math.floor((clean.length * 3) / 4) - padding
  if (byteLen >= 270) return 2048
  if (byteLen >= 140) return 1024
  if (byteLen >= 60) return 512
  return 256
}

export function parseDkimRecord(txtRecords, selector = null) {
  const dkim = txtRecords.map((r) => r.trim()).find((r) => /\bv=DKIM1\b/i.test(r) || /\bp=/i.test(r))
  if (!dkim) {
    return {
      status: selector ? 'fail' : 'warn',
      selector,
      raw: null,
      keyType: null,
      estimatedBits: null,
      revoked: false,
      issues: [selector ? `No DKIM TXT record found at ${selector}._domainkey.` : 'No DKIM record found on common selectors.'],
      summary: selector ? `Missing DKIM for "${selector}".` : 'DKIM selector not detected automatically.',
    }
  }

  const kMatch = /\bk=([a-z0-9]+)/i.exec(dkim)
  const keyType = kMatch ? kMatch[1].toLowerCase() : 'rsa'
  const pMatch = /\bp=([^;\s]*)/i.exec(dkim)
  const pValue = pMatch ? pMatch[1].trim() : null

  if (pValue === null) {
    return { status: 'fail', selector, raw: dkim, keyType, estimatedBits: null, revoked: false, issues: ['Missing p= tag.'], summary: 'Invalid DKIM record.' }
  }
  if (pValue === '') {
    return { status: 'fail', selector, raw: dkim, keyType, estimatedBits: 0, revoked: true, issues: ['DKIM key revoked (empty p=).'], summary: 'Revoked DKIM key.' }
  }

  const estimatedBits = keyType === 'ed25519' ? 256 : estimateRsaBitsFromBase64(pValue)
  const issues = []
  let status = 'pass'
  if (keyType === 'rsa' && estimatedBits < 1024) {
    status = 'fail'
    issues.push(`RSA key is too weak (~${estimatedBits}-bit).`)
  } else if (keyType === 'rsa' && estimatedBits === 1024) {
    status = 'warn'
    issues.push('1024-bit RSA DKIM key detected — upgrade to 2048-bit.')
  }

  return {
    status,
    selector,
    raw: dkim,
    keyType,
    estimatedBits,
    revoked: false,
    issues,
    summary: status === 'pass' ? `Valid DKIM (${selector ?? 'detected'}, ~${estimatedBits}-bit).` : issues[0],
  }
}

export function parseDmarcRecord(txtRecords) {
  const dmarc = txtRecords.map((r) => r.trim()).find((r) => /^v=DMARC1\b/i.test(r))
  if (!dmarc) {
    return { status: 'fail', raw: null, policy: null, subdomainPolicy: null, pct: 100, rua: [], adkim: 'r', aspf: 'r', issues: ['Missing DMARC record at _dmarc.'], summary: 'Missing DMARC record.' }
  }
  const pMatch = /(?:^|;\s*)p=(none|quarantine|reject)\b/i.exec(dmarc)
  const pctMatch = /(?:^|;\s*)pct=(\d+)/i.exec(dmarc)
  const ruaMatch = /(?:^|;\s*)rua=([^;]+)/i.exec(dmarc)
  const adkimMatch = /(?:^|;\s*)adkim=(r|s)\b/i.exec(dmarc)
  const aspfMatch = /(?:^|;\s*)aspf=(r|s)\b/i.exec(dmarc)

  const policy = pMatch ? pMatch[1].toLowerCase() : null
  const pct = pctMatch ? Math.max(0, Math.min(100, Number(pctMatch[1]))) : 100
  const rua = ruaMatch ? ruaMatch[1].split(',').map((s) => s.trim()).filter(Boolean) : []
  const adkim = adkimMatch ? adkimMatch[1].toLowerCase() : 'r'
  const aspf = aspfMatch ? aspfMatch[1].toLowerCase() : 'r'

  const issues = []
  let status = 'pass'
  if (!policy) {
    status = 'fail'
    issues.push('DMARC missing p= tag.')
  } else if (policy === 'none') {
    status = 'warn'
    issues.push('DMARC policy is p=none (monitoring only).')
  }
  if (rua.length === 0) {
    issues.push('No rua= aggregate reporting address configured.')
    if (status === 'pass') status = 'warn'
  }

  return {
    status,
    raw: dmarc,
    policy,
    subdomainPolicy: null,
    pct,
    rua,
    adkim,
    aspf,
    issues,
    summary: status === 'pass' ? `DMARC enforced (p=${policy}, pct=${pct}%).` : issues[0],
  }
}

export function detectMailProvider(mxHosts) {
  const joined = mxHosts.join(' ').toLowerCase()
  if (!joined) return null
  if (joined.includes('google.com') || joined.includes('googlemail.com')) return 'Google Workspace'
  if (joined.includes('protection.outlook.com') || joined.includes('mail.eo.outlook.com')) return 'Microsoft 365'
  if (joined.includes('zoho.')) return 'Zoho Mail'
  if (joined.includes('protonmail.ch')) return 'Proton Mail'
  return 'Custom Mail Server'
}

export function evaluateDeliverabilityScore({ spf, dkim, dmarc, hasMx, managedProvider }) {
  if (managedProvider) {
    return { score: 65, grade: 'C', verdict: 'Consumer mailbox domain — use a custom domain for B2B cold outreach.' }
  }
  let score = 0
  if (spf.status === 'pass') score += 35
  else if (spf.status === 'warn') score += 20
  if (dkim.status === 'pass') score += 30
  else if (dkim.status === 'warn') score += 15
  if (dmarc.status === 'pass') score += 30
  else if (dmarc.status === 'warn') score += 18
  if (hasMx) score += 5
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F'
  const verdict = score >= 90 ? 'Strong DNS authentication.' : score >= 65 ? 'Partial authentication.' : 'High bounce/spam risk.'
  return { score, grade, verdict }
}

export const ESP_SPF_INCLUDES = {
  'google-workspace': 'include:_spf.google.com',
  'microsoft-365': 'include:spf.protection.outlook.com',
  zoho: 'include:zoho.com',
  postmark: 'include:spf.mtasv.net',
  sendgrid: 'include:sendgrid.net',
  'aws-ses': 'include:amazonses.com',
  mailgun: 'include:mailgun.org',
}

export function generateDnsRecords({
  domain = 'yourdomain.com',
  providers = ['google-workspace'],
  customInclude = '',
  spfQualifier = '~all',
  dmarcPolicy = 'none',
  ruaEmail = '',
} = {}) {
  const cleanDomain = String(domain).trim().toLowerCase() || 'yourdomain.com'
  const includes = providers.map((p) => ESP_SPF_INCLUDES[p]).filter(Boolean)
  const custom = String(customInclude ?? '').trim()
  if (custom) includes.push(custom.startsWith('include:') ? custom : `include:${custom}`)
  const spfValue = ['v=spf1', ...new Set(includes), spfQualifier].join(' ')
  const dmarcParts = ['v=DMARC1', `p=${dmarcPolicy}`]
  if (ruaEmail && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(ruaEmail.trim())) {
    dmarcParts.push(`rua=mailto:${ruaEmail.trim()}`)
  }
  dmarcParts.push('adkim=r', 'aspf=r')
  return {
    spfHost: cleanDomain,
    spfValue,
    dmarcHost: `_dmarc.${cleanDomain}`,
    dmarcValue: dmarcParts.join('; '),
  }
}
