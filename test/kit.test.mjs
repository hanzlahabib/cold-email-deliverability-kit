import test from 'node:test'
import assert from 'node:assert/strict'
import {
  analyzeColdEmail,
  autoFixColdEmail,
  generateDnsRecords,
  normalizeDomainInput,
  runLiveDnsCheck,
} from '../src/index.mjs'

test('analyzeColdEmail scores risky copy low and autoFixColdEmail lifts score', () => {
  const risky = {
    subject: 'Re: URGENT!! 100% FREE GUARANTEED',
    body: 'Click here for a limited time deal: https://bit.ly/demo {{first_name}}',
  }
  const before = analyzeColdEmail(risky)
  assert.ok(before.score < 50)
  const fixed = autoFixColdEmail(risky)
  const after = analyzeColdEmail(fixed)
  assert.ok(after.score > before.score)
})

test('normalizeDomainInput rejects internal hosts and parses URLs', () => {
  assert.deepEqual(normalizeDomainInput('https://Acme.com/team'), { ok: true, domain: 'acme.com' })
  assert.equal(normalizeDomainInput('localhost').ok, false)
  assert.equal(normalizeDomainInput('127.0.0.1').ok, false)
})

test('runLiveDnsCheck counts recursive SPF lookups with mocked resolver', async () => {
  const fake2048 = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A' + 'A'.repeat(360)
  const resolver = {
    async resolveMx() {
      return [{ exchange: 'aspmx.l.google.com', priority: 1 }]
    },
    async resolveTxt(host) {
      if (host === 'acme.com') return [['v=spf1 include:_spf.google.com ~all']]
      if (host === '_spf.google.com') return [['v=spf1 include:_netblocks.google.com ~all']]
      if (host === '_netblocks.google.com') return [['v=spf1 ip4:64.233.160.0/19 ~all']]
      if (host === 'google._domainkey.acme.com') return [[`v=DKIM1; k=rsa; p=${fake2048}`]]
      if (host === '_dmarc.acme.com') return [['v=DMARC1; p=reject; rua=mailto:d@acme.com']]
      return []
    },
  }
  const res = await runLiveDnsCheck('acme.com', null, resolver)
  assert.equal(res.score, 100)
  assert.equal(res.spf.lookupCount, 2)
  assert.equal(res.dmarc.policy, 'reject')
})

test('generateDnsRecords emits valid SPF + DMARC records', () => {
  const out = generateDnsRecords({
    domain: 'mail.acme.com',
    providers: ['google-workspace', 'postmark'],
    dmarcPolicy: 'quarantine',
    ruaEmail: 'dmarc@acme.com',
  })
  assert.equal(out.spfHost, 'mail.acme.com')
  assert.match(out.spfValue, /include:_spf\.google\.com/)
  assert.match(out.spfValue, /include:spf\.mtasv\.net/)
  assert.equal(out.dmarcHost, '_dmarc.mail.acme.com')
  assert.match(out.dmarcValue, /p=quarantine/)
})
