export const SPAM_TRIGGER_RULES = [
  { phrase: 'act now', category: 'urgency', severity: 'high', replacement: 'when convenient' },
  { phrase: 'urgent', category: 'urgency', severity: 'high', replacement: 'timely' },
  { phrase: 'limited time', category: 'urgency', severity: 'high', replacement: 'this quarter' },
  { phrase: 'offer expires', category: 'urgency', severity: 'high', replacement: 'open through Friday' },
  { phrase: 'last chance', category: 'urgency', severity: 'high', replacement: 'quick follow-up' },
  { phrase: "don't miss out", category: 'urgency', severity: 'medium', replacement: 'worth a look' },
  { phrase: 'immediately', category: 'urgency', severity: 'medium', replacement: 'soon' },
  { phrase: 'expires today', category: 'urgency', severity: 'high', replacement: 'available this week' },
  { phrase: 'apply now', category: 'urgency', severity: 'medium', replacement: 'get started' },
  { phrase: 'free', category: 'promotional', severity: 'medium', replacement: 'complimentary' },
  { phrase: 'free trial', category: 'promotional', severity: 'medium', replacement: 'open sandbox' },
  { phrase: 'buy now', category: 'promotional', severity: 'high', replacement: 'review details' },
  { phrase: 'order now', category: 'promotional', severity: 'high', replacement: 'see details' },
  { phrase: 'click here', category: 'promotional', severity: 'high', replacement: 'see the overview' },
  { phrase: 'click below', category: 'promotional', severity: 'high', replacement: 'review below' },
  { phrase: 'special promotion', category: 'promotional', severity: 'high', replacement: 'team update' },
  { phrase: 'discount', category: 'promotional', severity: 'medium', replacement: 'preferred rate' },
  { phrase: 'exclusive deal', category: 'promotional', severity: 'high', replacement: 'tailored option' },
  { phrase: 'subscribe now', category: 'promotional', severity: 'medium', replacement: 'opt in' },
  { phrase: '100% free', category: 'financial', severity: 'high', replacement: 'no-cost' },
  { phrase: 'cash', category: 'financial', severity: 'high', replacement: 'budget' },
  { phrase: 'earn money', category: 'financial', severity: 'high', replacement: 'grow revenue' },
  { phrase: 'make money', category: 'financial', severity: 'high', replacement: 'generate pipeline' },
  { phrase: 'save big', category: 'financial', severity: 'high', replacement: 'reduce spend' },
  { phrase: 'lowest price', category: 'financial', severity: 'medium', replacement: 'transparent pricing' },
  { phrase: 'double your', category: 'financial', severity: 'high', replacement: 'improve your' },
  { phrase: 'increase sales', category: 'financial', severity: 'medium', replacement: 'lift conversion' },
  { phrase: 'guaranteed', category: 'overpromise', severity: 'high', replacement: 'dependable' },
  { phrase: '100% guaranteed', category: 'overpromise', severity: 'high', replacement: 'backed by SLA' },
  { phrase: 'risk free', category: 'overpromise', severity: 'high', replacement: 'low-commitment' },
  { phrase: 'risk-free', category: 'overpromise', severity: 'high', replacement: 'low-commitment' },
  { phrase: 'no obligation', category: 'overpromise', severity: 'medium', replacement: 'no commitment' },
  { phrase: 'no catch', category: 'overpromise', severity: 'high', replacement: 'straightforward' },
  { phrase: 'miracle', category: 'overpromise', severity: 'high', replacement: 'measurable' },
  { phrase: 'revolutionary', category: 'overpromise', severity: 'medium', replacement: 'practical' },
  { phrase: 'game changer', category: 'overpromise', severity: 'medium', replacement: 'useful shift' },
  { phrase: 'winner', category: 'shady', severity: 'high', replacement: 'selected team' },
  { phrase: 'congratulations', category: 'shady', severity: 'high', replacement: 'quick note' },
  { phrase: 'unsubscribe here', category: 'shady', severity: 'medium', replacement: 'reply stop to opt out' },
  { phrase: 'not spam', category: 'shady', severity: 'high', replacement: 'direct outreach' },
  { phrase: 'bulk email', category: 'shady', severity: 'high', replacement: 'outbound campaign' },
  { phrase: 'dear friend', category: 'shady', severity: 'high', replacement: 'hi' },
  { phrase: 'quick question', category: 'sales_cliche', severity: 'medium', replacement: 'question on' },
  { phrase: 'just checking in', category: 'sales_cliche', severity: 'medium', replacement: 'following up on' },
  { phrase: 'bumping this', category: 'sales_cliche', severity: 'medium', replacement: 'circling back' },
  { phrase: 'pick your brain', category: 'sales_cliche', severity: 'medium', replacement: 'compare notes' },
]

export const SAFE_ACRONYMS = new Set([
  'B2B', 'B2C', 'CRM', 'ROI', 'ARR', 'MRR', 'CAC', 'LTV', 'SQL', 'MQL',
  'SDR', 'BDR', 'GTM', 'KPI', 'SLA', 'API', 'SDK', 'SSO', 'SOC', 'GDPR',
  'SPF', 'DKIM', 'DMARC', 'DNS', 'CSV', 'URL', 'CEO', 'CFO', 'CTO', 'COO',
  'CRO', 'CMO', 'USA', 'USD', 'EUR', 'GBP', 'SaaS', 'AI', 'Q1', 'Q2', 'Q3', 'Q4',
])

const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'rb.gy', 'shorturl.at', 'cutt.ly', 'is.gd', 'goo.gl',
]

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function findAllCapsWords(text) {
  const matches = text.match(/\b[A-Z]{3,}\b/g) ?? []
  return [...new Set(matches.filter((w) => !SAFE_ACRONYMS.has(w)))]
}

function countSyllables(word) {
  const clean = word.toLowerCase().replace(/[^a-z]/g, '')
  if (!clean) return 0
  if (clean.length <= 3) return 1
  const stripped = clean.replace(/(?:[^laeiouy]es|ed|[^laeiouy]e)$/, '').replace(/^y/, '')
  const groups = stripped.match(/[aeiouy]{1,2}/g)
  return Math.max(1, groups ? groups.length : 1)
}

function stripHtmlTags(text) {
  return text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
}

function extractUrls(text) {
  return text.match(/https?:\/\/[^\s<>"')]+/gi) ?? []
}

function extractUnresolvedTokens(text) {
  const patterns = [
    /\{\{[^}]+\}\}/g,
    /\{%[^%]+%\}/g,
    /\[(First Name|Last Name|Company|Name|Title|Email|Your Name|Prospect Name)\]/gi,
    /\{[a-z_][a-z0-9_]{1,30}\}/gi,
  ]
  const found = new Set()
  for (const re of patterns) {
    for (const m of text.match(re) ?? []) found.add(m)
  }
  return [...found]
}

export function analyzeColdEmail({ subject = '', body = '' } = {}) {
  const subj = String(subject ?? '')
  const rawBody = String(body ?? '')
  const plainBody = stripHtmlTags(rawBody)

  let score = 100
  const issues = []
  const triggers = []
  const sortedRules = [...SPAM_TRIGGER_RULES].sort((a, b) => b.phrase.length - a.phrase.length)

  for (const rule of sortedRules) {
    const re = new RegExp(`\\b${escapeRegex(rule.phrase)}\\b`, 'gi')
    const subMatches = (subj.match(re) ?? []).length
    const bodyMatches = (plainBody.match(re) ?? []).length
    const total = subMatches + bodyMatches
    if (total > 0) {
      const location = subMatches > 0 && bodyMatches > 0 ? 'both' : subMatches > 0 ? 'subject' : 'body'
      triggers.push({ ...rule, location, count: total })
    }
  }

  if (triggers.length > 0) {
    let penalty = 0
    for (const t of triggers) {
      penalty += (t.severity === 'high' ? 8 : 4) + (t.location === 'subject' || t.location === 'both' ? 3 : 0)
    }
    penalty = Math.min(penalty, 45)
    score -= penalty
    issues.push({
      id: 'spam-triggers',
      severity: triggers.some((t) => t.severity === 'high') ? 'high' : 'medium',
      title: `${triggers.length} spam-trigger phrase${triggers.length === 1 ? '' : 's'} detected`,
      detail: triggers.slice(0, 5).map((t) => `"${t.phrase}" -> "${t.replacement}"`).join(', '),
      penalty,
    })
  }

  const subjTrimmed = subj.trim()
  const subjWordCount = subjTrimmed ? subjTrimmed.split(/\s+/).length : 0
  const subjAllCaps = findAllCapsWords(subj)
  const subjExclamations = (subj.match(/!/g) ?? []).length
  const hasFakeReplyPrefix = /^\s*(re|fwd|fw)\s*:/i.test(subj)

  if (subjTrimmed.length === 0) {
    score -= 10
    issues.push({
      id: 'subject-empty',
      severity: 'high',
      title: 'Missing subject line',
      detail: 'Emails without a subject line trigger bulk-mail heuristics.',
      penalty: 10,
    })
  } else if (subjTrimmed.length > 60) {
    score -= 6
    issues.push({
      id: 'subject-length',
      severity: 'medium',
      title: `Subject line is ${subjTrimmed.length} characters (recommended <= 60)`,
      detail: 'Long subjects truncate on mobile inboxes.',
      penalty: 6,
    })
  }

  if (hasFakeReplyPrefix) {
    score -= 12
    issues.push({
      id: 'fake-reply-prefix',
      severity: 'high',
      title: 'Misleading Re:/Fwd: prefix in subject',
      detail: 'Deceptive thread prefixes hurt trust and increase spam complaints.',
      penalty: 12,
    })
  }

  const combinedCaps = [...new Set([...subjAllCaps, ...findAllCapsWords(plainBody)])]
  if (combinedCaps.length > 0) {
    const penalty = Math.min(14, combinedCaps.length * 4)
    score -= penalty
    issues.push({
      id: 'all-caps',
      severity: combinedCaps.length >= 2 ? 'high' : 'medium',
      title: `ALL-CAPS shouting detected (${combinedCaps.slice(0, 4).join(', ')})`,
      detail: 'Uppercase words outside standard B2B acronyms look promotional.',
      penalty,
    })
  }

  const totalExclamations = (subj.match(/!/g) ?? []).length + (plainBody.match(/!/g) ?? []).length
  const hasPunctCluster = /(!{2,}|\?!|!\?)/.test(`${subj} ${plainBody}`)
  if (totalExclamations > 2 || hasPunctCluster) {
    const penalty = hasPunctCluster ? 9 : 5
    score -= penalty
    issues.push({
      id: 'punctuation',
      severity: hasPunctCluster ? 'high' : 'medium',
      title: 'Excessive exclamation marks or ?! clusters',
      detail: `Found ${totalExclamations} exclamation marks.`,
      penalty,
    })
  }

  const words = plainBody ? plainBody.split(/\s+/).filter(Boolean) : []
  const wordCount = words.length
  const sentences = plainBody.split(/[.!?]+/).map((s) => s.trim()).filter(Boolean)
  const sentenceCount = Math.max(1, sentences.length)
  const syllableCount = words.reduce((sum, w) => sum + countSyllables(w), 0)
  const rawFk = wordCount > 0 ? 0.39 * (wordCount / sentenceCount) + 11.8 * (syllableCount / wordCount) - 15.59 : 0
  const readingGrade = Math.max(1, Math.min(18, Math.round(rawFk * 10) / 10))
  const readingTimeSeconds = Math.max(1, Math.round((wordCount / 220) * 60))

  if (wordCount > 175) {
    score -= 8
    issues.push({ id: 'body-long', severity: 'medium', title: `Email body is ${wordCount} words (aim for 50–125)`, detail: 'Long first-touch emails get lower reply rates.', penalty: 8 })
  } else if (wordCount > 0 && wordCount < 15) {
    score -= 5
    issues.push({ id: 'body-short', severity: 'low', title: `Email body is very short (${wordCount} words)`, detail: 'Ultra-short emails with links look automated.', penalty: 5 })
  }

  if (wordCount >= 20 && readingGrade > 11) {
    score -= 5
    issues.push({ id: 'reading-grade', severity: 'low', title: `Dense reading level (Grade ${readingGrade})`, detail: 'Aim for Grade 6–9.', penalty: 5 })
  }

  const urls = extractUrls(rawBody)
  const shortenerLinks = urls.filter((u) => {
    try {
      const host = new URL(u).hostname.toLowerCase().replace(/^www\./, '')
      return URL_SHORTENERS.includes(host)
    } catch {
      return false
    }
  })

  if (shortenerLinks.length > 0) {
    score -= 15
    issues.push({ id: 'url-shortener', severity: 'high', title: 'URL shortener detected', detail: 'Shorteners are flagged by spam filters.', penalty: 15 })
  }
  if (urls.length > 2) {
    score -= 8
    issues.push({ id: 'link-count', severity: 'medium', title: `${urls.length} links in first-touch email (keep <= 1–2)`, detail: 'Multiple outbound links look like marketing blasts.', penalty: 8 })
  }

  const htmlTagCount = (rawBody.match(/<[a-z!/][^>]*>/gi) ?? []).length
  if (htmlTagCount >= 6) {
    score -= 7
    issues.push({ id: 'html-heavy', severity: 'medium', title: `Heavy HTML markup (${htmlTagCount} tags)`, detail: 'Prefer plain text or minimal markup.', penalty: 7 })
  }

  const unresolvedTokens = extractUnresolvedTokens(`${subj} ${rawBody}`)
  if (unresolvedTokens.length > 0) {
    score -= 14
    issues.push({ id: 'unresolved-tokens', severity: 'high', title: `Unresolved personalization tokens (${unresolvedTokens.join(', ')})`, detail: 'Broken merge tags signal automation.', penalty: 14 })
  }

  const selfPronounCount = (plainBody.match(/\b(i|we|our|us|my|myself|ourselves)\b/gi) ?? []).length
  const prospectPronounCount = (plainBody.match(/\b(you|your|yours|yourself)\b/gi) ?? []).length
  if (wordCount >= 30 && selfPronounCount > Math.max(4, prospectPronounCount * 2)) {
    score -= 4
    issues.push({ id: 'pronoun-ratio', severity: 'low', title: `Self-focused copy (${selfPronounCount} "I/we/our" vs ${prospectPronounCount} "you/your")`, detail: 'Lead with the prospect.', penalty: 4 })
  }

  const hasOptOutCue = /\b(unsubscribe|opt[\s-]?out|stop|let me know|no longer|not interested|won't follow up|not on your radar|remove)\b/i.test(plainBody)
  if (wordCount >= 25 && !hasOptOutCue) {
    score -= 4
    issues.push({ id: 'opt-out-cue', severity: 'low', title: 'No plain-language opt-out cue found', detail: 'Adding a low-friction opt-out reduces spam complaints.', penalty: 4 })
  }

  score = Math.max(0, Math.min(100, Math.round(score)))
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F'
  const verdict =
    score >= 85
      ? 'Inbox-ready — clean cold-email copy with minimal filter risk.'
      : score >= 65
        ? 'Needs polish — fix the highlighted triggers before launching a sequence.'
        : 'High spam risk — rewrite triggers, caps, or links before sending.'

  return {
    score,
    grade,
    verdict,
    triggers,
    subjectMetrics: {
      charCount: subjTrimmed.length,
      wordCount: subjWordCount,
      allCapsWords: subjAllCaps,
      exclamationCount: subjExclamations,
      hasFakeReplyPrefix,
    },
    bodyMetrics: {
      wordCount,
      sentenceCount,
      readingGrade,
      readingTimeSeconds,
      linkCount: urls.length,
      shortenerLinks,
      htmlTagCount,
      unresolvedTokens,
      selfPronounCount,
      prospectPronounCount,
      hasOptOutCue,
    },
    issues,
  }
}

function softenSpamText(text) {
  let hit = false
  let out = text
  const sortedRules = [...SPAM_TRIGGER_RULES].sort((a, b) => b.phrase.length - a.phrase.length)
  for (const rule of sortedRules) {
    const re = new RegExp(`\\b${escapeRegex(rule.phrase)}\\b`, 'gi')
    if (re.test(out)) {
      hit = true
      out = out.replace(re, rule.replacement)
    }
  }
  return { text: out, hit }
}

function fixAllCapsText(text) {
  let hit = false
  const out = text.replace(/\b[A-Z]{3,}\b/g, (word) => {
    if (SAFE_ACRONYMS.has(word)) return word
    hit = true
    return word.charAt(0) + word.slice(1).toLowerCase()
  })
  return { text: out, hit }
}

function trimPunctuation(text) {
  let hit = false
  let out = text.replace(/([!?]){2,}/g, (_m, first) => {
    hit = true
    return first === '?' ? '?' : '.'
  })
  if ((out.match(/!/g) ?? []).length > 1) {
    hit = true
    let kept = 0
    out = out.replace(/!/g, () => {
      if (kept === 0) { kept += 1; return '!' }
      return '.'
    })
  }
  return { text: out, hit }
}

export function autoFixColdEmail({ subject = '', body = '' } = {}) {
  const applied = []
  let nextSubject = String(subject ?? '')
  let nextBody = String(body ?? '')

  if (/^\s*(re|fwd|fw)\s*:/i.test(nextSubject)) {
    nextSubject = nextSubject.replace(/^\s*(re|fwd|fw)\s*:\s*/i, '')
    applied.push('Removed misleading Re:/Fwd: prefix')
  }

  const spamSub = softenSpamText(nextSubject)
  const spamBody = softenSpamText(nextBody)
  if (spamSub.hit || spamBody.hit) {
    nextSubject = spamSub.text
    nextBody = spamBody.text
    applied.push('Replaced spam-trigger phrases with neutral B2B phrasing')
  }

  const capsSub = fixAllCapsText(nextSubject)
  const capsBody = fixAllCapsText(nextBody)
  if (capsSub.hit || capsBody.hit) {
    nextSubject = capsSub.text
    nextBody = capsBody.text
    applied.push('Normalized ALL-CAPS words (preserved B2B acronyms)')
  }

  const punctSub = trimPunctuation(nextSubject)
  const punctBody = trimPunctuation(nextBody)
  if (punctSub.hit || punctBody.hit) {
    nextSubject = punctSub.text
    nextBody = punctBody.text
    applied.push('Trimmed excessive exclamation marks and punctuation clusters')
  }

  return { subject: nextSubject, body: nextBody, applied }
}
