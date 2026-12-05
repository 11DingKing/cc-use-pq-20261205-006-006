import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { exchange } from '../lib/channel/client.js';
import { close, listen, newServer } from '../lib/channel/server.js';
import { collect } from '../lib/sealed/recipient.js';
import { continueHandover } from '../lib/yard/handover.js';
import { listHandedReports, readHandedReport } from '../lib/yard/reading.js';
import { yardDispositions, yardStatus } from '../lib/yard/status.js';
import { prepareYard, readingReportPath } from '../lib/yard/workspace.js';
import { ROUTE, workbench } from './yard.js';

const RELAY_CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'relay.js');
const contentDigest = (bytes) => createHash('sha256').update(bytes).digest('hex');

function yardSetup(y, name) {
  const yard = join(y.root, name);
  prepareYard(yard);
  return { yard, journal: join(y.root, `${name}.diary.sqlite`) };
}

function collectConfig(y, net, delivery, yard, journal) {
  return {
    address: net.address,
    tls: y.certs.receiver,
    openKey: y.key.privateKey,
    journal,
    delivery,
    out: join(yard, 'staging', `delivery-${String(delivery).padStart(8, '0')}.report`),
  };
}

function handoverConfig(y, net, delivery, { yard, journal, now }) {
  return { address: net.address, tls: y.certs.receiver, journal, yard, delivery, now };
}

async function startNet(y, wrap) {
  const server = newServer(wrap ?? y.relay, y.certs.server, () => {});
  const address = await listen(server, 0);
  return { server, address, port: Number(new URL(address).port) };
}

async function stopNet(net) {
  await close(net.server);
}

async function restartNet(y, port, wrap) {
  const server = newServer(wrap ?? y.relay, y.certs.server, () => {});
  const address = await listen(server, port);
  return { server, address, port };
}

// Wraps the relay so the receipt call fails after the local program has
// already downloaded and verified the report (the staged-only situation).
function receiptFault(relay, state) {
  return {
    ...relay,
    acknowledge(peer, delivery, input) {
      if (state.drop) {
        state.drop = false;
        throw new Error('simulated interruption before receipt commit');
      }
      return relay.acknowledge(peer, delivery, input);
    },
  };
}

// Same fault for the first `remaining` receipt attempts (multiple staged files).
function receiptFaults(relay, remaining) {
  const state = { remaining };
  return {
    ...relay,
    acknowledge(peer, delivery, input) {
      if (state.remaining > 0) {
        state.remaining -= 1;
        throw new Error('simulated interruption before receipt commit');
      }
      return relay.acknowledge(peer, delivery, input);
    },
  };
}

test('happy path: receipted collect -> gated handover -> duplicate -> offline reopen -> entrance refusals', async (t) => {
  const y = workbench(t);
  const payload = Buffer.from('yard happy path report bytes');
  const d = y.deposit(y.capsule({ bytes: payload }));
  const http = await y.network();
  const { yard, journal } = yardSetup(y, 'happy-yard');
  const config = collectConfig(y, http, d.delivery, yard, journal);

  const receipt = await collect(config);
  assert.equal(receipt.receipt.result, 'accepted');
  assert.deepEqual(readFileSync(config.out), payload);

  const handed = await continueHandover(
    handoverConfig(y, http, d.delivery, { yard, journal, now: 1_797_000_100_000 }));
  assert.equal(handed.decision, 'handed');
  assert.equal(handed.server.status, 'acknowledged');
  assert.equal(handed.attestation.kind, 'formal-receipt');
  assert.equal(handed.basis.contentDigest, contentDigest(payload));
  assert.equal(handed.basis.envelopeDigest, d.envelopeDigest);
  assert.ok(existsSync(handed.reading.path));
  assert.ok(existsSync(handed.reading.basis));
  assert.deepEqual(readFileSync(handed.reading.path), payload);

  const again = await continueHandover(
    handoverConfig(y, http, d.delivery, { yard, journal, now: 1_797_000_200_000 }));
  assert.equal(again.decision, 'already-handed');
  const reports = readdirSync(join(yard, 'reading')).filter((name) => name.endsWith('.report'));
  assert.deepEqual(reports, ['delivery-00000001.report']);

  const reopened = readHandedReport({
    yard, journal, delivery: d.delivery, out: join(y.root, 'reopen-happy.bin'),
  });
  assert.deepEqual(reopened.bytes, payload);
  assert.deepEqual(readFileSync(join(y.root, 'reopen-happy.bin')), payload);
  const listing = listHandedReports({ yard, journal });
  assert.equal(listing.reports.length, 1);
  assert.equal(listing.reports[0].delivery, d.delivery);

  assert.throws(() => readHandedReport({ yard, file: config.out }), { code: 'reading_area_only' });
  assert.throws(() => readHandedReport({ yard, journal, delivery: 999 }), { code: 'not_handed' });
  const byFile = readHandedReport({ yard, file: handed.reading.path });
  assert.deepEqual(byFile.bytes, payload);

  const status = yardStatus({ journal, yard, now: 1_797_000_300_000 });
  const item = status.items.find((entry) => entry.delivery === d.delivery);
  assert.equal(item.stages.networkRecorded, true);
  assert.equal(item.stages.downloadVerified, true);
  assert.equal(item.stages.receiptRecorded, true);
  assert.equal(item.handover.handedAt, 1_797_000_100_000);
  assert.equal(status.counts.handed, 1);
});

test('outage makes a staged-only handover wait; recovery plus withdrawal blocks it and keeps the scope queryable', async (t) => {
  const y = workbench(t);
  const payload = Buffer.from('yard staged only report');
  const d = y.deposit(y.capsule({ bytes: payload }));
  const fault = { drop: true };
  let net = await startNet(y, receiptFault(y.relay, fault));
  t.after(async () => { if (net) { await close(net.server); } });
  const address = net.address;
  const port = net.port;
  const { yard, journal } = yardSetup(y, 'outage-yard');
  const config = collectConfig(y, net, d.delivery, yard, journal);

  await assert.rejects(collect(config), { code: 'relay_failure' });
  assert.ok(existsSync(config.out));
  assert.deepEqual(readFileSync(config.out), payload);

  await stopNet(net);
  net = null;
  const waiting = await continueHandover({
    journal, yard, address, tls: y.certs.receiver, delivery: d.delivery, now: 1_797_000_100_000,
  });
  assert.equal(waiting.decision, 'waiting');
  assert.equal(waiting.wait.code, 'network_unreachable');
  assert.match(waiting.guidance, /restore connectivity/i);
  assert.equal(existsSync(readingReportPath(join(yard, 'reading'), d.delivery)), false);
  assert.ok(existsSync(config.out));
  assert.throws(() => readHandedReport({ yard, journal, delivery: d.delivery }), { code: 'not_handed' });

  net = await restartNet(y, port);
  const withdrawn = await exchange(net.address, y.certs.sender, 'POST',
    `/v1/deliveries/${d.delivery}/withdraw`, { reason: 'superseded-copy' });
  assert.equal(withdrawn.status, 200);
  assert.equal(withdrawn.value.status, 'withdrawn');

  const scope = await yardDispositions({
    journal, yard, address: net.address, tls: y.certs.receiver, now: 1_797_000_200_000,
  });
  assert.equal(scope.online, true);
  assert.equal(scope.scope.blockedInStaging.length, 1);
  assert.equal(scope.scope.blockedInStaging[0].reason, 'superseded-copy');
  assert.equal(scope.scope.handedRetained.length, 0);
  assert.equal(scope.sweep[0].status, 'withdrawn');

  const offlineScope = await yardDispositions({ journal, yard, now: 1_797_000_250_000 });
  assert.equal(offlineScope.online, false);
  assert.equal(offlineScope.scope.blockedInStaging.length, 1);

  const blocked = await continueHandover(
    handoverConfig(y, net, d.delivery, { yard, journal, now: 1_797_000_300_000 }));
  assert.equal(blocked.decision, 'blocked');
  assert.equal(blocked.blockedBy.status, 'withdrawn');
  assert.equal(blocked.blockedBy.reason, 'superseded-copy');
  assert.equal(blocked.blockedBy.withdrawal.facts.reason, 'superseded-copy');
  assert.equal(existsSync(readingReportPath(join(yard, 'reading'), d.delivery)), false);

  const diary = new DatabaseSync(journal);
  try {
    assert.equal(diary.prepare('SELECT COUNT(*) AS c FROM collections').get().c, 1);
    assert.ok(diary.prepare('SELECT COUNT(*) AS c FROM yard_dispositions').get().c >= 1);
    assert.deepEqual(
      diary.prepare('SELECT outcome FROM yard_checks ORDER BY id').all().map((row) => row.outcome),
      ['waiting', 'blocked'],
    );
  } finally {
    diary.close();
  }

  const status = yardStatus({ journal, yard });
  assert.equal(status.items[0].disposition.status, 'withdrawn');
  assert.equal(status.counts.blockedInStaging, 1);
  assert.ok(existsSync(journal));
});

test('a report handed while eligible stays openable after a later withdrawal and keeps its original basis', async (t) => {
  const y = workbench(t);
  const payload = Buffer.from('yard handed before withdrawal');
  const d = y.deposit(y.capsule({ bytes: payload }));
  const fault = { drop: true };
  const net = await startNet(y, receiptFault(y.relay, fault));
  t.after(() => close(net.server));
  const { yard, journal } = yardSetup(y, 'handed-then-withdrawn');
  const config = collectConfig(y, net, d.delivery, yard, journal);
  await assert.rejects(collect(config), { code: 'relay_failure' });

  const handed = await continueHandover(
    handoverConfig(y, net, d.delivery, { yard, journal, now: 1_797_000_100_000 }));
  assert.equal(handed.decision, 'handed');
  assert.equal(handed.server.status, 'available');
  assert.equal(handed.attestation.kind, 'live-available');

  const withdrawn = await exchange(net.address, y.certs.sender, 'POST',
    `/v1/deliveries/${d.delivery}/withdraw`, { reason: 'wrong-context' });
  assert.equal(withdrawn.value.status, 'withdrawn');

  const scope = await yardDispositions({
    journal, yard, address: net.address, tls: y.certs.receiver, now: 1_797_000_200_000,
  });
  assert.equal(scope.scope.handedRetained.length, 1);
  const retained = scope.scope.handedRetained[0];
  assert.equal(retained.attestation.kind, 'live-available');
  assert.equal(retained.subsequentDisposition.status, 'withdrawn');
  assert.equal(retained.subsequentDisposition.reason, 'wrong-context');

  const again = await continueHandover(
    handoverConfig(y, net, d.delivery, { yard, journal, now: 1_797_000_300_000 }));
  assert.equal(again.decision, 'already-handed');
  assert.equal(again.subsequentDisposition.reason, 'wrong-context');

  const reopened = readHandedReport({
    yard, journal, delivery: d.delivery, out: join(y.root, 'reopen-after-withdrawal.bin'),
  });
  assert.deepEqual(reopened.bytes, payload);
  assert.equal(reopened.basis.attestation.kind, 'live-available');
  assert.equal(reopened.basis.attestation.status, 'available');
});

test('route revision and expiry block an unhanded staged file and record the learned disposition', async (t) => {
  const y = workbench(t);
  const d = y.deposit(y.capsule({ bytes: Buffer.from('yard supersession case') }));
  const expired = y.deposit(y.capsule({ bytes: Buffer.from('yard expiry case') }));
  let net = await startNet(y, receiptFaults(y.relay, 2));
  t.after(async () => { if (net) { await close(net.server); } });
  const { yard, journal } = yardSetup(y, 'superseded-yard');

  const config = collectConfig(y, net, d.delivery, yard, journal);
  await assert.rejects(collect(config), { code: 'relay_failure' });
  const config2 = collectConfig(y, net, expired.delivery, yard, journal);
  await assert.rejects(collect(config2), { code: 'relay_failure' });

  // First the lifetime elapses for the second delivery.
  y.moveTime(1_797_000_000_000 + 80_000);
  const expiredBlocked = await continueHandover({
    journal, yard, address: net.address, tls: y.certs.receiver,
    delivery: expired.delivery, now: 1_797_000_080_000,
  });
  assert.equal(expiredBlocked.decision, 'blocked');
  assert.equal(expiredBlocked.blockedBy.status, 'expired');
  assert.equal(expiredBlocked.blockedBy.reason, 'lifetime-expired');

  // Then the route is revised and disabled, superseding the first delivery.
  y.moveTime(1_797_000_000_000);
  y.relay.admin.revise({
    route: ROUTE, expectedRevision: 1, purpose: 'review',
    sealingKey: y.key.publicKey, maxLifetimeMs: 90_000, enabled: false,
  });
  const blocked = await continueHandover(
    handoverConfig(y, net, d.delivery, { yard, journal, now: 1_797_000_100_000 }));
  assert.equal(blocked.decision, 'blocked');
  assert.equal(blocked.blockedBy.status, 'superseded');
  assert.equal(blocked.blockedBy.reason, 'route-disabled');
  assert.equal(existsSync(readingReportPath(join(yard, 'reading'), d.delivery)), false);
});

test('handover refuses a delivery that the diary never collected', async (t) => {
  const y = workbench(t);
  const http = await y.network();
  const { yard, journal } = yardSetup(y, 'empty-yard');
  await assert.rejects(
    continueHandover({ journal, yard, address: http.address, tls: y.certs.receiver, delivery: 42 }),
    { code: 'not_collected' },
  );
});

test('yard and read CLI subcommands wire the same workflow over real subprocesses', async (t) => {
  const y = workbench(t);
  const payload = Buffer.from('yard cli subprocess report');
  const d = y.deposit(y.capsule({ bytes: payload }));
  const http = await y.network();
  const { yard, journal } = yardSetup(y, 'cli-yard');
  const config = collectConfig(y, http, d.delivery, yard, journal);
  await collect(config);
  await continueHandover(handoverConfig(y, http, d.delivery, { yard, journal, now: 1_797_000_100_000 }));

  const run = (args) => spawnSync(process.execPath, [RELAY_CLI, ...args], { encoding: 'utf8' });

  const status = run(['yard', 'status', '--journal', journal, '--yard', yard]);
  assert.equal(status.status, 0, status.stderr);
  assert.equal(JSON.parse(status.stdout).counts.handed, 1);

  const listing = run(['read', '--yard', yard, '--journal', journal]);
  assert.equal(listing.status, 0, listing.stderr);
  assert.equal(JSON.parse(listing.stdout).reports.length, 1);

  const reopen = run(['read', '--yard', yard, '--journal', journal,
    '--delivery', String(d.delivery), '--out', join(y.root, 'cli-reopen.bin')]);
  assert.equal(reopen.status, 0, reopen.stderr);
  assert.deepEqual(readFileSync(join(y.root, 'cli-reopen.bin')), payload);

  const refused = run(['read', '--yard', yard, '--file', config.out]);
  assert.notEqual(refused.status, 0);
  assert.match(refused.stderr, /reading directory/);

  const duplicate = run(['handover', '--journal', journal, '--yard', yard,
    '--delivery', String(d.delivery), '--address', http.address,
    '--cert', y.certs.receiver.paths.cert, '--key', y.certs.receiver.paths.key,
    '--ca', y.certs.receiver.paths.ca]);
  assert.equal(duplicate.status, 0, duplicate.stderr);
  assert.equal(JSON.parse(duplicate.stdout).decision, 'already-handed');

  const dispositions = run(['yard', 'dispositions', '--journal', journal, '--yard', yard,
    '--address', http.address, '--cert', y.certs.receiver.paths.cert,
    '--key', y.certs.receiver.paths.key, '--ca', y.certs.receiver.paths.ca]);
  assert.equal(dispositions.status, 0, dispositions.stderr);
  const report = JSON.parse(dispositions.stdout);
  assert.equal(report.online, true);
  assert.equal(report.scope.handedRetained.length, 1);
});
