'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseRabbitTopology,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/rabbitmq');
const { RabbitViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('RabbitMQ Topology & Config parser and view model', () => {
  const sampleDefs = fs.readFileSync(path.join(__dirname, '..', 'samples', 'definitions.json'), 'utf8');
  const sampleConf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'rabbitmq.conf'), 'utf8');

  it('parses definitions.json with exchanges, queues, bindings and security findings', () => {
    const parsed = parseRabbitTopology(sampleDefs, 'definitions.json');
    assert.equal(parsed.meta.format, 'RabbitMQ definitions.json');
    assert.equal(parsed.stats.exchangeCount, 3);
    assert.equal(parsed.stats.queueCount, 3);
    assert.equal(parsed.stats.bindingCount, 3);
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-default-guest-user'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-admin-wildcard-perms'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-unrouted-exchange'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-queue-missing-dlx'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-queue-unbounded'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-classic-queue'));
  });

  it('parses rabbitmq.conf and flags guest loopback, TLS verify_none and high watermark', () => {
    const parsed = parseRabbitTopology(sampleConf, 'rabbitmq.conf');
    assert.equal(parsed.meta.format, 'RabbitMQ rabbitmq.conf');
    assert.ok(parsed.stats.rowCount >= 10);
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-default-guest-user'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-tls-verify-none'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-tls-no-peer-cert'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-high-watermark-unsafe'));
  });

  it('parses advanced.config Erlang tuples and detects verify_none', () => {
    const erl = '[{rabbit, [{ssl_options, [{verify, verify_none}]}]}].\n';
    const parsed = parseRabbitTopology(erl, 'advanced.config');
    assert.ok(parsed.meta.format.includes('Erlang'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rmq-tls-verify-none'));
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parseRabbitTopology(sampleDefs, 'definitions.json');
    const vm = new RabbitViewModel(parsed, 'definitions.json', sampleDefs.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    assert.equal(vm.setFilter({ kind: 'queue' }), 3);
    assert.equal(vm.setFilter({ kind: 'binding' }), 3);
    assert.ok(vm.setFilter({ kind: 'findings' }) >= 3);
    assert.ok(vm.setFilter({ text: 'fulfillment' }) >= 1);
    const detail = vm.detail(0);
    assert.ok(detail && detail.attrs.length > 0);
  });

  it('builds Markdown audit, diff, inventory and CSV reports', () => {
    const left = parseRabbitTopology(sampleDefs, 'definitions.json');
    const right = parseRabbitTopology(sampleConf, 'rabbitmq.conf');
    const audit = buildAuditMarkdown([{ fileName: 'definitions.json', parsed: left }]);
    assert.ok(audit.includes('# RabbitMQ Topology & Security Hygiene Audit'));
    assert.ok(audit.includes('rmq-default-guest-user'));

    const diff = buildDiffMarkdown('definitions.json', left, 'rabbitmq.conf', right);
    assert.ok(diff.includes('# RabbitMQ Topology Diff'));

    const invMd = buildInventoryMarkdown(left, 'definitions.json');
    assert.ok(invMd.includes('orders.fulfillment'));

    const invCsv = buildInventoryCsv(left);
    assert.ok(invCsv.startsWith('kind,scope,name,'));
    assert.ok(invCsv.includes('orders.events'));
  });

  it('renders strict CSP HTML with nonce', () => {
    const policy = csp('vscode-webview:', 'xyz789');
    assert.ok(policy.includes("default-src 'none'"));
    assert.ok(policy.includes("script-src 'nonce-xyz789'"));
    const html = editorHtml({ cspSource: 'vscode-webview:', script: 'v.js', styleUri: 'v.css', title: 'definitions.json', nonce: 'xyz789' });
    assert.ok(html.includes('nonce="xyz789"'));
    assert.ok(html.includes('definitions.json'));
  });
});
