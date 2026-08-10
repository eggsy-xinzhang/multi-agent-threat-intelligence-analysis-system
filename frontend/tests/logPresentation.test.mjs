import test from 'node:test'
import assert from 'node:assert/strict'

import {
  formatLogDetail,
  logActionLabel,
  logTier,
  skipReasonLabel,
  sourceStatusLabel,
  summarizeSourceGroup,
} from '../src/domain/logPresentation.ts'

function log(overrides = {}) {
  return {
    id: 'log-1',
    investigation_id: 'inv-1',
    step: 1,
    component: 'shodan',
    action: 'skipped',
    detail: '{"skip_reason":"no_fetcher","detail":"no fetcher registered"}',
    timestamp: '2026-01-01T00:00:00Z',
    parsedDetail: {
      skip_reason: 'no_fetcher',
      detail: 'no fetcher registered',
    },
    skipReason: 'no_fetcher',
    ...overrides,
  }
}

function group(overrides = {}) {
  return {
    source: 'shodan',
    status: 'not_implemented',
    evidence: [],
    logs: [log()],
    skipReason: 'no_fetcher',
    label: 'Shodan',
    ...overrides,
  }
}

test('skip logs show parsed skip reason and never raw JSON', () => {
  const detail = formatLogDetail(log())

  assert.equal(detail, '未实现：no fetcher registered')
  assert.doesNotMatch(detail, /skip_reason/)
  assert.doesNotMatch(detail, /^\{/)
})

test('structured evidence logs render readable evidence-chain text', () => {
  const started = formatLogDetail(log({
    component: 'virustotal',
    action: 'source_query_started',
    detail: '{"kind":"source_query_started","source":"virustotal","target":"1.2.3.4","summary":"提交 1.2.3.4 至多引擎信誉 API"}',
    parsedDetail: {
      kind: 'source_query_started',
      source: 'virustotal',
      target: '1.2.3.4',
      summary: '提交 1.2.3.4 至多引擎信誉 API',
    },
    skipReason: null,
  }))

  assert.equal(started, '提交 1.2.3.4 至多引擎信誉 API')
  assert.doesNotMatch(started, /^\{/)

  const observed = formatLogDetail(log({
    component: 'virustotal',
    action: 'source_observed',
    detail: '{"kind":"source_observed","source":"virustotal","evidence_id":"ev-1","title":"VirusTotal 命中","summary":"93 个引擎中 62 个标记","source_verdict":"malicious","source_score":0.91}',
    parsedDetail: {
      kind: 'source_observed',
      source: 'virustotal',
      evidence_id: 'ev-1',
      title: 'VirusTotal 命中',
      summary: '93 个引擎中 62 个标记',
      source_verdict: 'malicious',
      source_score: 0.91,
    },
    skipReason: null,
  }))

  assert.equal(observed, 'VirusTotal 命中：93 个引擎中 62 个标记')
  assert.doesNotMatch(observed, /evidence_id/)

  const claim = formatLogDetail(log({
    component: 'reasoning',
    action: 'claim_grounded',
    detail: '{"kind":"claim_grounded","claim":"DNS 与 WHOIS 证据支持该基础设施判断","evidence_refs":["ev-1","ev-2"]}',
    parsedDetail: {
      kind: 'claim_grounded',
      claim: 'DNS 与 WHOIS 证据支持该基础设施判断',
      evidence_refs: ['ev-1', 'ev-2'],
    },
    skipReason: null,
  }))

  assert.equal(claim, '证据链：DNS 与 WHOIS 证据支持该基础设施判断')
  assert.doesNotMatch(claim, /^\{/)
})

test('log actions and source statuses have clear labels', () => {
  assert.equal(logActionLabel('queried'), '查询完成')
  assert.equal(logActionLabel('failed'), '查询失败')
  assert.equal(logActionLabel('skipped'), '已跳过')
  assert.equal(logActionLabel('source_query_started'), '查询中')
  assert.equal(logActionLabel('source_observed'), '证据观察')
  assert.equal(logActionLabel('claim_grounded'), '证据链')
  assert.equal(logActionLabel('llm_context'), '上下文接地')
  assert.equal(logActionLabel('execution_contract'), '执行契约')
  assert.equal(logActionLabel('execution_completed'), '执行完成')
  assert.equal(logActionLabel('error'), '错误')
  assert.equal(logActionLabel('anything-new'), '未知')

  assert.equal(sourceStatusLabel('missing_key'), '缺密钥')
  assert.equal(sourceStatusLabel('not_implemented'), '未实现')
  assert.equal(sourceStatusLabel('failed'), '失败')
  assert.equal(sourceStatusLabel('unknown'), '未知')
})

test('structured source outcomes render without exposing raw JSON', () => {
  const log = {
    component: 'virustotal',
    action: 'queried',
    detail: '{"kind":"source_query_outcome","evidence_id":"ev-1","source":"virustotal","target":"example.com","status":"queried","error":null}',
    parsedDetail: {
      kind: 'source_query_outcome',
      evidence_id: 'ev-1',
      source: 'virustotal',
      target: 'example.com',
      status: 'queried',
      error: null,
    },
  }

  assert.equal(formatLogDetail(log), 'VirusTotal · example.com')
})

test('context and execution audit logs render compact debug summaries', () => {
  const context = formatLogDetail(log({
    action: 'llm_context',
    detail: '{"call":"assess","evidence_count":2,"context_sha256":"1234567890abcdef"}',
    parsedDetail: {
      call: 'assess',
      evidence_count: 2,
      context_sha256: '1234567890abcdef',
    },
    skipReason: null,
  }))
  const contract = formatLogDetail(log({
    action: 'execution_contract',
    detail: '{}',
    parsedDetail: {
      subgoal: { target: 'example.com' },
      budget: { remaining_iterations: 3 },
    },
    skipReason: null,
  }))
  const completed = formatLogDetail(log({
    action: 'execution_completed',
    detail: '{}',
    parsedDetail: {
      sources_queried: ['dns', 'whois'],
      evidence_ids: ['ev-1', 'ev-2'],
    },
    skipReason: null,
  }))

  assert.equal(context, 'assess · 2 条可追踪证据 · 1234567890ab')
  assert.equal(contract, '授权目标：example.com · 剩余 3 轮')
  assert.equal(completed, '2 次来源查询 · 2 条证据已记录')
  assert.equal(logTier('llm_context'), 'debug')
  assert.equal(logTier('execution_contract'), 'debug')
})

test('source summaries prefer skip reason labels and source signal verdicts', () => {
  assert.equal(summarizeSourceGroup(group()), '未实现')
  assert.equal(
    summarizeSourceGroup(group({
      skipReason: null,
      status: 'flagged',
      evidence: [{ sourceSignalVerdict: 'malicious', error: null }],
      logs: [],
    })),
    'source verdict: malicious',
  )
})

test('skip reason labels cover no_key disabled and no_fetcher', () => {
  assert.equal(skipReasonLabel('no_key'), '缺少密钥')
  assert.equal(skipReasonLabel('disabled'), '已禁用')
  assert.equal(skipReasonLabel('no_fetcher'), '未实现')
})
