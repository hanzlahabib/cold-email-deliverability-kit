#!/usr/bin/env node
import { analyzeColdEmail, autoFixColdEmail, runLiveDnsCheck } from '../src/index.mjs'

const args = process.argv.slice(2)
const command = args[0]

function getFlag(name) {
  const idx = args.indexOf(`--${name}`)
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : ''
}

const asJson = args.includes('--json')

if (!command || command === '--help' || command === '-h') {
  console.log(`cold-email-audit — LeadLyze Open-Source Deliverability CLI
Web tools: https://leadlyze.com/tools

Usage:
  cold-email-audit copy --subject "..." --body "..." [--fix] [--json]
  cold-email-audit dns <domain> [--selector <dkim-selector>] [--json]`)
  process.exit(0)
}

if (command === 'copy') {
  const subject = getFlag('subject')
  const body = getFlag('body')
  const audit = analyzeColdEmail({ subject, body })
  const output = args.includes('--fix') ? { audit, fixed: autoFixColdEmail({ subject, body }) } : audit
  if (asJson) {
    console.log(JSON.stringify(output, null, 2))
  } else {
    console.log(`Score: ${audit.score}/100 (Grade ${audit.grade}) — ${audit.verdict}`)
    for (const issue of audit.issues) {
      console.log(`  [${issue.severity.toUpperCase()}] ${issue.title} (-${issue.penalty})`)
    }
    console.log('\nFull web analyzer: https://leadlyze.com/tools/cold-email-spam-checker')
  }
  process.exit(0)
}

if (command === 'dns') {
  const domain = args[1] && !args[1].startsWith('--') ? args[1] : ''
  const selector = getFlag('selector') || null
  try {
    const res = await runLiveDnsCheck(domain, selector)
    if (asJson) {
      console.log(JSON.stringify(res, null, 2))
    } else {
      console.log(`${res.domain} — Score: ${res.score}/100 (Grade ${res.grade})`)
      console.log(`  SPF:   [${res.spf.status}] ${res.spf.summary}`)
      console.log(`  DKIM:  [${res.dkim.status}] ${res.dkim.summary}`)
      console.log(`  DMARC: [${res.dmarc.status}] ${res.dmarc.summary}`)
      console.log('\nFull web checker & builder: https://leadlyze.com/tools/spf-dkim-dmarc-checker')
    }
  } catch (err) {
    console.error(`Error: ${err.message}`)
    process.exit(1)
  }
  process.exit(0)
}

console.error(`Unknown command: ${command}`)
process.exit(1)
