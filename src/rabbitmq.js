'use strict';
// Offline RabbitMQ parser for definitions.json, rabbitmq.conf, advanced.config, and enabled_plugins.
// Zero network calls, zero subprocesses.

function escCsv(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function parseDefinitionsJson(data, totalLines) {
  const rows = [];
  const findings = [];
  const hygieneItems = [];
  const entityItems = [];
  const bindingItems = [];
  const userConfigItems = [];
  let rowIdx = 0;

  function addFinding(severity, category, rule, line, target, message) {
    const f = { severity, category, rule, line, target, message };
    findings.push(f);
    hygieneItems.push({ line, target, check: rule, status: severity, detail: message });
    return f;
  }

  const vhosts = Array.isArray(data.vhosts) ? data.vhosts : [];
  const users = Array.isArray(data.users) ? data.users : [];
  const permissions = Array.isArray(data.permissions) ? data.permissions : [];
  const policies = Array.isArray(data.policies) ? data.policies : [];
  const exchanges = Array.isArray(data.exchanges) ? data.exchanges : [];
  const queues = Array.isArray(data.queues) ? data.queues : [];
  const bindings = Array.isArray(data.bindings) ? data.bindings : [];

  const boundSources = new Set(bindings.map((b) => `${b.vhost || '/'}:${b.source}`));

  // Vhosts
  for (const v of vhosts) {
    const name = v.name || '/';
    userConfigItems.push({ line: 1, name, scope: 'vhost', kind: 'vhost', status: 'ok', value: v.description || 'virtual host' });
    rows.push({
      index: rowIdx++,
      line: 1,
      name,
      scope: 'cluster',
      kind: 'vhost',
      value: v.description || 'Virtual host',
      security: 'vhost',
      badge: 'VHOST',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      raw: JSON.stringify(v, null, 2),
      attrs: [
        { key: 'Vhost', value: name },
        { key: 'Description', value: v.description || 'none' },
        { key: 'Default Queue Type', value: v.default_queue_type || 'classic' },
      ],
    });
  }

  // Users
  for (const u of users) {
    const uFindings = [];
    const name = u.name || 'unnamed';
    const tags = Array.isArray(u.tags) ? u.tags.join(', ') : String(u.tags || '');
    if (name === 'guest') {
      uFindings.push(addFinding('error', 'Credentials', 'rmq-default-guest-user', 1, name, 'Default "guest" user is present in definitions.json; remove or disable in production.'));
    }
    if (u.password && !u.password_hash) {
      uFindings.push(addFinding('error', 'Credentials', 'rmq-plaintext-password', 1, name, `User "${name}" stores a plaintext password instead of a salted password_hash.`));
    }
    const uPerms = permissions.filter((p) => p.user === name);
    for (const p of uPerms) {
      if (p.configure === '.*' && p.write === '.*' && p.read === '.*') {
        uFindings.push(addFinding('warning', 'Access', 'rmq-admin-wildcard-perms', 1, `${name}@${p.vhost || '/'}`, `User "${name}" has wildcard (.*) configure, write and read permissions on vhost "${p.vhost || '/'}".`));
      }
    }
    const errC = uFindings.filter((f) => f.severity === 'error').length;
    const warnC = uFindings.filter((f) => f.severity === 'warning').length;
    userConfigItems.push({
      line: 1,
      name,
      scope: tags || 'none',
      kind: 'user',
      status: errC ? 'error' : (warnC ? 'warning' : 'ok'),
      value: u.password_hash ? `hash:${u.hashing_algorithm || 'sha256'}` : (u.password ? 'PLAINTEXT' : 'no-password'),
    });
    rows.push({
      index: rowIdx++,
      line: 1,
      name,
      scope: tags || 'user',
      kind: 'user',
      value: `tags: ${tags || 'none'}`,
      security: u.password_hash ? 'hashed' : 'plaintext/none',
      badge: 'USER',
      risk: errC ? `${errC} error(s)` : (warnC ? `${warnC} warning(s)` : 'ok'),
      errorCount: errC,
      warningCount: warnC,
      findings: uFindings,
      raw: JSON.stringify(u, null, 2),
      attrs: [
        { key: 'Username', value: name },
        { key: 'Tags', value: tags || 'none' },
        { key: 'Hashing Algorithm', value: u.hashing_algorithm || 'none' },
        { key: 'Permissions Count', value: String(uPerms.length) },
      ],
    });
  }

  // Exchanges
  for (const ex of exchanges) {
    const eFindings = [];
    const name = ex.name || '(default)';
    const vhost = ex.vhost || '/';
    const type = ex.type || 'direct';
    const durable = ex.durable !== false;
    if (!boundSources.has(`${vhost}:${ex.name}`)) {
      eFindings.push(addFinding('warning', 'Topology', 'rmq-unrouted-exchange', 1, `${vhost}:${name}`, `Exchange "${name}" has no outbound bindings in definitions.json.`));
    }
    if (!durable) {
      eFindings.push(addFinding('warning', 'Durability', 'rmq-exchange-not-durable', 1, `${vhost}:${name}`, `Exchange "${name}" is non-durable and will be lost on broker restart.`));
    }
    const errC = eFindings.filter((f) => f.severity === 'error').length;
    const warnC = eFindings.filter((f) => f.severity === 'warning').length;
    entityItems.push({
      name,
      vhost,
      entityType: 'exchange',
      detail: `${type} · ${durable ? 'durable' : 'transient'}`,
      dlx: '-',
      ttl: '-',
      findingCount: eFindings.length,
    });
    rows.push({
      index: rowIdx++,
      line: 1,
      name,
      scope: vhost,
      kind: 'exchange',
      value: `type=${type}, durable=${durable}`,
      security: ex.auto_delete ? 'auto_delete' : 'persistent',
      badge: 'EXCHANGE',
      risk: errC ? `${errC} error(s)` : (warnC ? `${warnC} warning(s)` : 'ok'),
      errorCount: errC,
      warningCount: warnC,
      findings: eFindings,
      raw: JSON.stringify(ex, null, 2),
      attrs: [
        { key: 'Exchange', value: name },
        { key: 'Vhost', value: vhost },
        { key: 'Type', value: type },
        { key: 'Durable', value: String(durable) },
        { key: 'Auto Delete', value: String(!!ex.auto_delete) },
        { key: 'Internal', value: String(!!ex.internal) },
      ],
    });
  }

  // Queues
  for (const q of queues) {
    const qFindings = [];
    const name = q.name || 'unnamed-queue';
    const vhost = q.vhost || '/';
    const durable = q.durable !== false;
    const autoDelete = !!q.auto_delete;
    const args = q.arguments || {};
    const qType = args['x-queue-type'] || 'classic';
    const dlx = args['x-dead-letter-exchange'] || '';
    const ttl = args['x-message-ttl'] != null ? String(args['x-message-ttl']) : '';
    const maxLen = args['x-max-length'] != null ? String(args['x-max-length']) : '';

    if (!durable || autoDelete) {
      qFindings.push(addFinding('warning', 'Durability', 'rmq-queue-not-durable', 1, `${vhost}:${name}`, `Queue "${name}" is ${!durable ? 'non-durable' : 'auto-delete'} and risks message loss on restart.`));
    }
    if (!dlx && !/dlq|dead[-_]?letter/i.test(name)) {
      qFindings.push(addFinding('warning', 'Resilience', 'rmq-queue-missing-dlx', 1, `${vhost}:${name}`, `Queue "${name}" has no x-dead-letter-exchange configured.`));
    }
    if (!ttl && !maxLen) {
      qFindings.push(addFinding('warning', 'Capacity', 'rmq-queue-unbounded', 1, `${vhost}:${name}`, `Queue "${name}" has neither x-message-ttl nor x-max-length; backlog can grow without bound.`));
    }
    if (qType === 'classic' && durable) {
      qFindings.push(addFinding('warning', 'Availability', 'rmq-classic-queue', 1, `${vhost}:${name}`, `Queue "${name}" uses classic queue type; consider x-queue-type: quorum for replicated durability.`));
    }

    const errC = qFindings.filter((f) => f.severity === 'error').length;
    const warnC = qFindings.filter((f) => f.severity === 'warning').length;
    entityItems.push({
      name,
      vhost,
      entityType: 'queue',
      detail: `${qType} · ${durable ? 'durable' : 'transient'}`,
      dlx: dlx || 'none',
      ttl: ttl ? `${ttl}ms` : (maxLen ? `max:${maxLen}` : 'none'),
      findingCount: qFindings.length,
    });
    rows.push({
      index: rowIdx++,
      line: 1,
      name,
      scope: vhost,
      kind: 'queue',
      value: `type=${qType}, durable=${durable}${dlx ? `, dlx=${dlx}` : ''}`,
      security: ttl ? `ttl=${ttl}ms` : (maxLen ? `max=${maxLen}` : 'unbounded'),
      badge: 'QUEUE',
      risk: errC ? `${errC} error(s)` : (warnC ? `${warnC} warning(s)` : 'ok'),
      errorCount: errC,
      warningCount: warnC,
      findings: qFindings,
      raw: JSON.stringify(q, null, 2),
      attrs: [
        { key: 'Queue', value: name },
        { key: 'Vhost', value: vhost },
        { key: 'Queue Type', value: qType },
        { key: 'Durable', value: String(durable) },
        { key: 'Auto Delete', value: String(autoDelete) },
        { key: 'Dead-Letter Exchange', value: dlx || 'None' },
        { key: 'Message TTL (ms)', value: ttl || 'None' },
        { key: 'Max Length', value: maxLen || 'None' },
      ],
    });
  }

  // Bindings
  for (const b of bindings) {
    const vhost = b.vhost || '/';
    const src = b.source || '(default)';
    const dst = b.destination || '';
    const dstType = b.destination_type || 'queue';
    const rkey = b.routing_key || '#';
    bindingItems.push({ vhost, source: src, destination: dst, destinationType: dstType, routingKey: rkey });
    rows.push({
      index: rowIdx++,
      line: 1,
      name: `${src} -> ${dst}`,
      scope: vhost,
      kind: 'binding',
      value: `routing_key="${rkey}"`,
      security: dstType,
      badge: 'BINDING',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      raw: JSON.stringify(b, null, 2),
      attrs: [
        { key: 'Source Exchange', value: src },
        { key: 'Destination', value: `${dst} (${dstType})` },
        { key: 'Vhost', value: vhost },
        { key: 'Routing Key', value: rkey },
      ],
    });
  }

  // Policies
  for (const pol of policies) {
    const vhost = pol.vhost || '/';
    rows.push({
      index: rowIdx++,
      line: 1,
      name: pol.name || 'policy',
      scope: vhost,
      kind: 'policy',
      value: `pattern="${pol.pattern || ''}" (${pol['apply-to'] || 'all'})`,
      security: `priority=${pol.priority || 0}`,
      badge: 'POLICY',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      raw: JSON.stringify(pol, null, 2),
      attrs: [
        { key: 'Policy', value: pol.name || 'policy' },
        { key: 'Vhost', value: vhost },
        { key: 'Pattern', value: pol.pattern || '' },
        { key: 'Apply To', value: pol['apply-to'] || 'all' },
        { key: 'Definition', value: JSON.stringify(pol.definition || {}) },
      ],
    });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format: 'RabbitMQ definitions.json', brokerVersion: data.rabbit_version || 'unknown' },
    totalLines,
    rows,
    entityItems,
    bindingItems,
    userConfigItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      exchangeCount: exchanges.length,
      queueCount: queues.length,
      bindingCount: bindings.length,
      userConfigCount: userConfigItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function parseRabbitConf(text, fileName) {
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const rows = [];
  const findings = [];
  const hygieneItems = [];
  const userConfigItems = [];
  let rowIdx = 0;

  function addFinding(severity, category, rule, line, target, message) {
    const f = { severity, category, rule, line, target, message };
    findings.push(f);
    hygieneItems.push({ line, target, check: rule, status: severity, detail: message });
    return f;
  }

  const isErlang = /advanced\.config|enabled_plugins/i.test(fileName);
  const format = isErlang ? `RabbitMQ Erlang (${fileName})` : 'RabbitMQ rabbitmq.conf';

  let hasTlsListener = false;
  let hasTcpListener = false;
  let tcpLine = 1;
  let hasDiskFreeLimit = false;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    const lineNo = i + 1;
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('%')) continue;

    if (isErlang) {
      const m = trimmed.match(/\{?\s*([a-zA-Z0-9_]+)\s*,\s*(.+)/);
      const key = m ? m[1] : trimmed.slice(0, 40);
      const val = m ? m[2] : trimmed;
      const dFindings = [];
      if (/verify_none/i.test(trimmed)) {
        dFindings.push(addFinding('error', 'TLS', 'rmq-tls-verify-none', lineNo, key, 'TLS peer verification is set to verify_none.'));
      }
      if (/default_pass|password/i.test(trimmed) && /"[^"]{3,}"/.test(trimmed)) {
        dFindings.push(addFinding('error', 'Credentials', 'rmq-plaintext-password', lineNo, key, 'Hardcoded password string found in Erlang config.'));
      }
      const errC = dFindings.filter((f) => f.severity === 'error').length;
      const warnC = dFindings.filter((f) => f.severity === 'warning').length;
      userConfigItems.push({ line: lineNo, name: key, scope: fileName, kind: 'directive', status: errC ? 'error' : (warnC ? 'warning' : 'ok'), value: val });
      rows.push({
        index: rowIdx++,
        line: lineNo,
        name: key,
        scope: fileName,
        kind: 'directive',
        value: val,
        security: 'erlang',
        badge: 'CONFIG',
        risk: errC ? `${errC} error(s)` : (warnC ? `${warnC} warning(s)` : 'ok'),
        errorCount: errC,
        warningCount: warnC,
        findings: dFindings,
        raw,
        attrs: [
          { key: 'Line', value: String(lineNo) },
          { key: 'Key', value: key },
          { key: 'Value', value: val },
        ],
      });
      continue;
    }

    const eq = trimmed.indexOf('=');
    if (eq < 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).replace(/\s+#.*$/, '').trim();
    const section = key.split('.')[0] || 'general';
    const dFindings = [];

    if (key === 'listeners.ssl.default' || key.startsWith('listeners.ssl.')) hasTlsListener = true;
    if (key === 'listeners.tcp.default' && val !== 'none') { hasTcpListener = true; tcpLine = lineNo; }
    if (key.startsWith('disk_free_limit')) hasDiskFreeLimit = true;

    if (key === 'loopback_users.guest' && val.toLowerCase() === 'false') {
      dFindings.push(addFinding('error', 'Credentials', 'rmq-default-guest-user', lineNo, key, 'loopback_users.guest = false allows remote logins with the default guest user.'));
    }
    if (key === 'loopback_users' && val.toLowerCase() === 'none') {
      dFindings.push(addFinding('error', 'Credentials', 'rmq-default-guest-user', lineNo, key, 'loopback_users = none disables loopback restriction for default guest credentials.'));
    }
    if (key === 'default_pass' && val) {
      dFindings.push(addFinding('error', 'Credentials', 'rmq-plaintext-password', lineNo, key, 'Plaintext default_pass is configured in rabbitmq.conf.'));
    }
    if (key === 'ssl_options.verify' && val === 'verify_none') {
      dFindings.push(addFinding('error', 'TLS', 'rmq-tls-verify-none', lineNo, key, 'ssl_options.verify = verify_none disables TLS certificate verification.'));
    }
    if (key === 'ssl_options.fail_if_no_peer_cert' && val.toLowerCase() === 'false') {
      dFindings.push(addFinding('warning', 'TLS', 'rmq-tls-no-peer-cert', lineNo, key, 'ssl_options.fail_if_no_peer_cert = false accepts clients without a TLS client certificate.'));
    }
    if (/ssl_options\.versions/i.test(key) && /tlsv1(\.1)?\b/i.test(val) && !/tlsv1\.[23]/i.test(val)) {
      dFindings.push(addFinding('error', 'TLS', 'rmq-tls-legacy-version', lineNo, key, `Legacy TLS version "${val}" enabled; use tlsv1.2 or tlsv1.3.`));
    }
    if (key === 'vm_memory_high_watermark.relative') {
      const num = parseFloat(val);
      if (!Number.isNaN(num) && num > 0.7) {
        dFindings.push(addFinding('warning', 'Capacity', 'rmq-high-watermark-unsafe', lineNo, key, `vm_memory_high_watermark.relative = ${num} exceeds recommended 0.4-0.7 range.`));
      }
    }

    const errC = dFindings.filter((f) => f.severity === 'error').length;
    const warnC = dFindings.filter((f) => f.severity === 'warning').length;
    userConfigItems.push({
      line: lineNo,
      name: key,
      scope: section,
      kind: 'directive',
      status: errC ? 'error' : (warnC ? 'warning' : 'ok'),
      value: key.includes('pass') ? '***' : val,
    });
    rows.push({
      index: rowIdx++,
      line: lineNo,
      name: key,
      scope: section,
      kind: 'directive',
      value: key.includes('pass') ? '*** (redacted)' : val,
      security: section,
      badge: 'CONF',
      risk: errC ? `${errC} error(s)` : (warnC ? `${warnC} warning(s)` : 'ok'),
      errorCount: errC,
      warningCount: warnC,
      findings: dFindings,
      raw,
      attrs: [
        { key: 'Line', value: String(lineNo) },
        { key: 'Directive', value: key },
        { key: 'Section', value: section },
        { key: 'Value', value: key.includes('pass') ? '*** (redacted)' : val },
      ],
    });
  }

  if (!isErlang && hasTcpListener && !hasTlsListener) {
    addFinding('warning', 'TLS', 'rmq-plaintext-amqp', tcpLine, 'listeners.tcp.default', 'Plaintext AMQP listener enabled without a TLS listener (listeners.ssl.default).');
  }
  if (!isErlang && rows.length > 0 && !hasDiskFreeLimit) {
    addFinding('warning', 'Capacity', 'rmq-missing-disk-limit', 1, 'disk_free_limit', 'No disk_free_limit configured; set disk_free_limit.absolute or relative for production stability.');
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format, brokerVersion: 'config' },
    totalLines: lines.length,
    rows,
    entityItems: [],
    bindingItems: [],
    userConfigItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      exchangeCount: 0,
      queueCount: 0,
      bindingCount: 0,
      userConfigCount: userConfigItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function parseRabbitTopology(input, fileName = 'definitions.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const trimmed = text.trim();
  if (!trimmed) throw new Error('File is empty.');
  const totalLines = text.replace(/\r\n/g, '\n').split('\n').length;

  if (/\.json$/i.test(fileName) || trimmed.startsWith('{')) {
    let data;
    try {
      data = JSON.parse(text);
    } catch (e) {
      throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
    }
    return parseDefinitionsJson(data, totalLines);
  }
  return parseRabbitConf(text, fileName);
}

function buildAuditMarkdown(entries) {
  const lines = ['# RabbitMQ Topology & Security Hygiene Audit', ''];
  let totalEx = 0;
  let totalQ = 0;
  let totalBind = 0;
  let totalErr = 0;
  let totalWarn = 0;
  for (const e of entries) {
    totalEx += e.parsed.stats.exchangeCount;
    totalQ += e.parsed.stats.queueCount;
    totalBind += e.parsed.stats.bindingCount;
    totalErr += e.parsed.stats.findingErrors;
    totalWarn += e.parsed.stats.findingWarnings;
  }
  lines.push(`- Files audited: ${entries.length}`);
  lines.push(`- Exchanges: ${totalEx}`);
  lines.push(`- Queues: ${totalQ}`);
  lines.push(`- Bindings: ${totalBind}`);
  lines.push(`- Errors: ${totalErr}`);
  lines.push(`- Warnings: ${totalWarn}`);
  lines.push('');

  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName}`);
    lines.push('');
    lines.push(`Format: \`${p.meta.format}\` | Items: ${p.stats.rowCount} | Errors: ${p.stats.findingErrors} | Warnings: ${p.stats.findingWarnings}`);
    lines.push('');
    if (p.findings.length) {
      lines.push('| Severity | Category | Rule | Target | Message |');
      lines.push('| --- | --- | --- | --- | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | \`${f.target}\` | ${f.message} |`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [`# RabbitMQ Topology Diff: ${leftName} vs ${rightName}`, ''];
  lines.push(`| Metric | ${leftName} | ${rightName} |`);
  lines.push('| --- | ---: | ---: |');
  lines.push(`| Exchanges | ${left.stats.exchangeCount} | ${right.stats.exchangeCount} |`);
  lines.push(`| Queues | ${left.stats.queueCount} | ${right.stats.queueCount} |`);
  lines.push(`| Bindings | ${left.stats.bindingCount} | ${right.stats.bindingCount} |`);
  lines.push(`| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} |`);
  lines.push(`| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} |`);
  lines.push('');

  const lNames = new Set(left.rows.map((r) => `${r.kind}:${r.scope}:${r.name}`));
  const rNames = new Set(right.rows.map((r) => `${r.kind}:${r.scope}:${r.name}`));
  const added = [...rNames].filter((k) => !lNames.has(k));
  const removed = [...lNames].filter((k) => !rNames.has(k));
  lines.push(`- Added entries: ${added.length ? added.map((x) => `\`${x}\``).join(', ') : 'none'}`);
  lines.push(`- Removed entries: ${removed.length ? removed.map((x) => `\`${x}\``).join(', ') : 'none'}`);
  lines.push('');
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [`# RabbitMQ Topology Inventory: ${fileName}`, ''];
  lines.push(`Format: \`${parsed.meta.format}\` | Exchanges: ${parsed.stats.exchangeCount} | Queues: ${parsed.stats.queueCount} | Bindings: ${parsed.stats.bindingCount}`);
  lines.push('');
  if (parsed.bindingItems.length) {
    lines.push('## Bindings');
    lines.push('');
    lines.push('| Vhost | Source | Destination | Type | Routing Key |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const b of parsed.bindingItems) {
      lines.push(`| \`${b.vhost}\` | \`${b.source}\` | \`${b.destination}\` | ${b.destinationType} | \`${b.routingKey}\` |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = ['kind', 'scope', 'name', 'value', 'security', 'risk', 'errors', 'warnings'];
  const out = [header.join(',')];
  for (const r of parsed.rows) {
    out.push([
      escCsv(r.kind),
      escCsv(r.scope),
      escCsv(r.name),
      escCsv(r.value),
      escCsv(r.security),
      escCsv(r.risk),
      r.errorCount,
      r.warningCount,
    ].join(','));
  }
  return out.join('\n') + '\n';
}

module.exports = {
  parseRabbitTopology,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
