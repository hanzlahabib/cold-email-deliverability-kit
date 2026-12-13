# cold-email-deliverability-kit

Zero-dependency JavaScript library and CLI for auditing B2B cold email copy and sending-domain DNS authentication (**SPF**, **DKIM**, **DMARC**, and **MX**).

> **Try the free hosted web tools (no login required):**
> - [Cold Email Spam & Deliverability Checker](https://leadlyze.com/tools/cold-email-spam-checker)
> - [SPF, DKIM & DMARC Deliverability Checker & DNS Builder](https://leadlyze.com/tools/spf-dkim-dmarc-checker)
> - [LeadLyze Free Tools Hub](https://leadlyze.com/tools)

Built and maintained by [LeadLyze](https://leadlyze.com) for outbound sales teams, RevOps engineers, and CI preflight checks.

## Features

1. **Cold Email Copy Analyzer & Deterministic Auto-Fixer**
   - 45+ curated B2B spam-trigger phrases across urgency, promotional, financial, overpromise, and sales-cliche categories
   - Preserves legitimate B2B acronyms (`CRM`, `ROI`, `SaaS`, `API`, `SPF`, `DKIM`, `DMARC`, `SDR`, `B2B`, `AI`, etc.) while catching shouting `ALL-CAPS`
   - Detects misleading `Re:` / `Fwd:` prefixes, URL shorteners (`bit.ly`, `tinyurl.com`, etc.), unresolved merge tags (`{{first_name}}`, `[Company]`), heavy HTML, and missing opt-out cues
   - One-call `autoFixColdEmail()` rewrites triggers and shouting deterministically
2. **Live SPF / DKIM / DMARC Auditor & Record Generator**
   - Recursive SPF lookup counter against the **RFC 7208 10-DNS-lookup limit**
   - Common DKIM selector probing, revoked key detection (`p=` empty), and RSA bit-length estimation
   - DMARC policy (`none` / `quarantine` / `reject`), `pct`, `rua`, and alignment checks
   - Rejects internal/private/IP hosts and short-circuits managed consumer mailboxes (`gmail.com`, `outlook.com`, etc.)
   - Offline `generateDnsRecords()` builder for Google Workspace, Microsoft 365, Zoho, Postmark, SendGrid, AWS SES, and Mailgun

## CLI Usage

```bash
# Audit cold email copy
node bin/cli.mjs copy --subject "Outbound at Acme" --body "Hi Maya, noticed Acme is hiring..."

# Audit live DNS records for a sending domain
node bin/cli.mjs dns leadlyze.com

# JSON output for CI pipelines
node bin/cli.mjs dns leadlyze.com --json
```

## Programmatic API

```js
import {
  analyzeColdEmail,
  autoFixColdEmail,
  runLiveDnsCheck,
  generateDnsRecords,
} from 'cold-email-deliverability-kit'

const copyAudit = analyzeColdEmail({
  subject: 'Outbound deliverability at Acme',
  body: 'Hi Maya, noticed Acme is scaling SDRs. Reply no if not relevant.',
})

console.log(copyAudit.score, copyAudit.grade)

const dnsAudit = await runLiveDnsCheck('leadlyze.com')
console.log(dnsAudit.spf.lookupCount, dnsAudit.dmarc.policy)
```

## Embed the Hosted Tools on Your Blog

Want to embed the interactive tools directly in a RevOps article or documentation page?

- [Embeddable Cold Email Spam Checker](https://leadlyze.com/tools/cold-email-spam-checker)
- [Embeddable SPF, DKIM & DMARC Checker](https://leadlyze.com/tools/spf-dkim-dmarc-checker)

```html
<iframe
  src="https://leadlyze.com/embed/cold-email-spam-checker?theme=auto"
  title="Cold Email Spam & Deliverability Checker — LeadLyze"
  width="100%"
  height="780"
  loading="lazy"
  style="border:1px solid #e4e4e7;border-radius:12px;max-width:100%;background:transparent;"
></iframe>
<p style="font-family:system-ui,sans-serif;font-size:12px;margin-top:8px;color:#71717a;">
  Free tool: <a href="https://leadlyze.com/tools/cold-email-spam-checker">Cold Email Spam &amp; Deliverability Checker</a> — Powered by <a href="https://leadlyze.com">LeadLyze</a>
</p>
```

## License

MIT — see [LICENSE](./LICENSE).
