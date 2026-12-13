import dnsPromises from 'node:dns/promises'
import {
  MANAGED_CONSUMER_DOMAINS,
  detectMailProvider,
  evaluateDeliverabilityScore,
  normalizeDomainInput,
  parseDkimRecord,
  parseDmarcRecord,
  parseSpfRecord,
  validateDkimSelector,
} from './dnsAudit.mjs'

export const COMMON_DKIM_SELECTORS = [
  'google', 'selector1', 'selector2', 'default', 'k1', 'dkim',
  's1', 's2', 'mail', 'hostingermail-a', 'titan1', 'protonmail',
]

const DNS_TIMEOUT_MS = 3500
const MAX_SPF_DEPTH = 3
const MAX_SPF_QUERIES = 15

function withTimeout(promise, ms, label) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms)
    promise.then(
      (val) => { clearTimeout(timer); resolve(val) },
      (err) => { clearTimeout(timer); reject(err) },
    )
  })
}

async function safeResolveTxt(resolver, hostname) {
  try {
    const chunks = await withTimeout(resolver.resolveTxt(hostname), DNS_TIMEOUT_MS, `TXT ${hostname}`)
    return chunks.map((parts) => parts.join(''))
  } catch {
    return []
  }
}

async function safeResolveMx(resolver, hostname) {
  try {
    const records = await withTimeout(resolver.resolveMx(hostname), DNS_TIMEOUT_MS, `MX ${hostname}`)
    return [...records].sort((a, b) => a.priority - b.priority)
  } catch {
    return []
  }
}

async function countSpfLookupsRecursive(resolver, txtRecords, visited, depth = 0, budget = { queries: 0 }) {
  const parsed = parseSpfRecord(txtRecords)
  if (!parsed.raw || parsed.recordCount !== 1) return 0
  const tokens = parsed.raw.split(/\s+/).slice(1)
  let total = 0
  const targets = []

  for (const token of tokens) {
    if (/^include:(.+)$/i.test(token)) {
      total += 1
      targets.push(token.slice('include:'.length).toLowerCase())
    } else if (/^redirect=(.+)$/i.test(token)) {
      total += 1
      targets.push(token.slice('redirect='.length).toLowerCase())
    } else if (/^[+\-~?]?(?:a|mx|ptr|exists)(?::|\/|$)/i.test(token)) {
      total += 1
    }
  }

  if (depth >= MAX_SPF_DEPTH) return total
  for (const target of targets) {
    if (visited.has(target) || budget.queries >= MAX_SPF_QUERIES) continue
    visited.add(target)
    budget.queries += 1
    const childTxt = await safeResolveTxt(resolver, target)
    total += await countSpfLookupsRecursive(resolver, childTxt, visited, depth + 1, budget)
  }
  return total
}

export async function runLiveDnsCheck(rawDomain, rawSelector = null, resolver = dnsPromises) {
  const norm = normalizeDomainInput(rawDomain)
  if (!norm.ok) throw new Error(norm.error)
  const selCheck = validateDkimSelector(rawSelector)
  if (!selCheck.ok) throw new Error(selCheck.error)

  const domain = norm.domain
  const explicitSelector = selCheck.selector
  const checkedAt = new Date().toISOString()

  if (MANAGED_CONSUMER_DOMAINS.has(domain)) {
    const spf = { ...parseSpfRecord([]), status: 'info', issues: [], summary: 'Managed by provider.' }
    const dkim = { ...parseDkimRecord([], null), status: 'info', issues: [], summary: 'Managed by provider.' }
    const dmarc = { ...parseDmarcRecord([]), status: 'info', issues: [], summary: 'Managed by provider.' }
    const evalRes = evaluateDeliverabilityScore({ spf, dkim, dmarc, hasMx: true, managedProvider: true })
    return { domain, checkedAt, managedConsumerDomain: true, ...evalRes, mx: { records: [], provider: 'Managed Consumer Mailbox' }, spf, dkim, dmarc }
  }

  const [rootTxt, mxRecords, dmarcTxt] = await Promise.all([
    safeResolveTxt(resolver, domain),
    safeResolveMx(resolver, domain),
    safeResolveTxt(resolver, `_dmarc.${domain}`),
  ])

  const lookupCount = await countSpfLookupsRecursive(resolver, rootTxt, new Set([domain]))
  const spf = parseSpfRecord(rootTxt, lookupCount)
  const dmarc = parseDmarcRecord(dmarcTxt)

  let dkim
  if (explicitSelector) {
    dkim = parseDkimRecord(await safeResolveTxt(resolver, `${explicitSelector}._domainkey.${domain}`), explicitSelector)
  } else {
    const probes = await Promise.all(
      COMMON_DKIM_SELECTORS.map(async (sel) => ({
        sel,
        parsed: parseDkimRecord(await safeResolveTxt(resolver, `${sel}._domainkey.${domain}`), sel),
      })),
    )
    dkim =
      probes.find((p) => p.parsed.status === 'pass')?.parsed ??
      probes.find((p) => p.parsed.raw && !p.parsed.revoked)?.parsed ??
      parseDkimRecord([], null)
  }

  const evalRes = evaluateDeliverabilityScore({ spf, dkim, dmarc, hasMx: mxRecords.length > 0, managedProvider: false })
  return {
    domain,
    checkedAt,
    managedConsumerDomain: false,
    ...evalRes,
    mx: { records: mxRecords, provider: detectMailProvider(mxRecords.map((m) => m.exchange)) },
    spf,
    dkim,
    dmarc,
  }
}
