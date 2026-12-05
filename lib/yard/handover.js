import { resolve } from 'node:path';
import { certificateFingerprint } from '../control/trust.js';
import { expect, MAX_BLOB, number } from '../format.js';
import { sha } from '../sealed/capsule.js';
import { readLocal, saveNewFile } from '../sealed/files.js';
import { openCollectionStore } from '../sealed/recipient-store.js';
import {
  ADVERSE_STATUSES, acceptedReceiptEvidence, dispositionFromObservation, observeEligibility,
} from './eligibility.js';
import { openYardLedger } from './ledger.js';
import {
  basisPathForReport, digestOfFile, prepareYard, readingReportPath, requireInside,
  verifyFileDigest,
} from './workspace.js';

function parseReceipt(value) {
  if (!value) {
    return null;
  }
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

function keyFor(config) {
  return {
    endpoint: new URL(config.address).origin,
    credential: certificateFingerprint(config.tls.cert),
    delivery: number(config.delivery, 'delivery', 1, Number.MAX_SAFE_INTEGER),
  };
}

function existingHandoverResult(ledger, key, row, now) {
  const basis = JSON.parse(row.basis);
  const integrity = {
    readingPath: row.reading_path,
    reportDigestMatches: verifyFileDigest(row.reading_path, basis.contentDigest),
    basisPath: basisPathForReport(row.reading_path),
  };
  expect(integrity.reportDigestMatches, 'reading_file_conflict',
    'The handed report in the reading area is missing or differs from its frozen basis', 409);
  const subsequent = ledger.latestDisposition(key);
  ledger.addCheck({
    ...key, at: now, outcome: 'already-handed', serverStatus: null, reason: null,
    detail: { readingPath: row.reading_path, contentDigest: row.content_digest },
  });
  return {
    decision: 'already-handed',
    delivery: key.delivery,
    handedAt: row.handed_at,
    reading: { path: row.reading_path, basis: basisPathForReport(row.reading_path),
      contentDigest: row.content_digest },
    basis,
    subsequentDisposition: subsequent ? {
      status: subsequent.observed_status, reason: subsequent.reason,
      learnedAt: subsequent.learned_at, eventId: subsequent.event_id,
    } : null,
  };
}

// Continuation operation: take a verified report from the staging area and
// hand it to the reading area only after a current, verifiable eligibility
// check against the relay. Every attempt is recorded in the diary.
export async function continueHandover(config) {
  const now = config.now ?? Date.now();
  const yard = prepareYard(config.yard);
  const key = keyFor(config);
  const journal = openCollectionStore(config.journal);
  const ledger = openYardLedger(config.journal);
  try {
    const prior = ledger.getHandover(key);
    if (prior) {
      return existingHandoverResult(ledger, key, prior, now);
    }

    const row = journal.find({ endpoint: key.endpoint, peer: key.credential, delivery: key.delivery });
    expect(row, 'not_collected',
      'Diary has no network collection for this delivery and certificate; run collect first', 409);
    expect(row.capsule && row.plaintext, 'not_verified',
      'The report has not completed local verification and staging yet', 409);
    expect(/^[0-9a-f]{64}$/.test(row.capsule) && /^[0-9a-f]{64}$/.test(row.plaintext),
      'local_evidence_invalid', 'Diary verification digests are invalid', 409);

    const stagingPath = requireInside(yard.staging, row.output, 'staging_area_only',
      'Collection output must live inside the yard staging directory; collect with --out under staging/');
    expect(verifyFileDigest(stagingPath, row.plaintext), 'staging_digest_mismatch',
      'Staged report is missing or does not match the locally verified content digest', 409);
    const bytes = readLocal(stagingPath, MAX_BLOB);

    const observation = await observeEligibility(config.address, config.tls, key.delivery);
    if (!observation.reachable) {
      const checkId = ledger.addCheck({
        ...key, at: now, outcome: 'waiting', serverStatus: null,
        reason: observation.wait.code, detail: { wait: observation.wait, stagingPath },
      });
      return {
        decision: 'waiting',
        delivery: key.delivery,
        evaluatedAt: now,
        checkId,
        staging: { path: stagingPath, contentDigest: row.plaintext },
        wait: observation.wait,
        guidance: 'Current claim eligibility cannot be verified (network or relay unreachable). '
          + 'The report stays in staging; restore connectivity and run handover again.',
      };
    }

    const { meta } = observation;
    expect(meta.delivery === key.delivery && meta.envelopeDigest === row.capsule,
      'server_mismatch', 'Relay identity or envelope digest does not match the local diary', 409);
    const status = meta.status;

    if (ADVERSE_STATUSES.has(status)) {
      const disposition = dispositionFromObservation(observation, now);
      ledger.upsertDisposition({
        ...key,
        observedStatus: disposition.observedStatus,
        reason: disposition.reason,
        eventId: disposition.eventId,
        learnedAt: now,
        facts: disposition.facts,
      });
      const checkId = ledger.addCheck({
        ...key, at: now, outcome: 'blocked', serverStatus: status,
        reason: disposition.reason, detail: { disposition },
      });
      return {
        decision: 'blocked',
        delivery: key.delivery,
        evaluatedAt: now,
        checkId,
        server: { status, route: meta.route, revision: meta.revision },
        blockedBy: {
          status, reason: disposition.reason, eventId: disposition.eventId,
          withdrawal: disposition.facts.withdrawn ?? null,
        },
        staging: { path: stagingPath, contentDigest: row.plaintext },
        guidance: 'The relay reports the delivery is no longer claimable in its current form. '
          + 'The report remains in staging and the reading entrance must not open it; '
          + 'the learned disposition is kept in the diary for the scope query.',
      };
    }

    let attestation;
    if (status === 'acknowledged') {
      const evidence = acceptedReceiptEvidence(observation, parseReceipt(row.receipt));
      expect(evidence, 'receipt_evidence_missing',
        'Relay shows a terminal receipt without a matching accepted receipt for this envelope', 409);
      attestation = { kind: 'formal-receipt', status, evaluatedAt: now, ...evidence };
    } else {
      expect(status === 'available', 'unexpected_status',
        `Unsupported current delivery status ${status}`, 409);
      attestation = { kind: 'live-available', status, evaluatedAt: now };
    }

    const readingPath = readingReportPath(yard.reading, key.delivery);
    const basisPath = basisPathForReport(readingPath);
    saveNewFile(readingPath, bytes);
    expect(digestOfFile(readingPath) === row.plaintext, 'reading_digest_mismatch',
      'Published reading report failed its digest check', 409);

    const basis = {
      schema: 'clinic-relay.yard-basis.v1',
      delivery: key.delivery,
      endpoint: key.endpoint,
      recipientCredential: key.credential,
      request: meta.request,
      route: meta.route,
      revision: meta.revision,
      purpose: observation.route?.purpose ?? null,
      envelopeDigest: row.capsule,
      contentDigest: row.plaintext,
      stagingPath: resolve(stagingPath),
      readingPath: resolve(readingPath),
      network: {
        journalLease: row.lease,
        journalReceipt: parseReceipt(row.receipt),
        claimed: observation.events.find((event) => event.action === 'claimed') ?? null,
        downloadAuthorized: observation.events.find((event) => event.action === 'download-authorized') ?? null,
        receiptRecorded: observation.events.find((event) => event.action === 'receipt-recorded') ?? null,
        withdrawal: observation.events.find((event) => event.action === 'withdrawn') ?? null,
        currentRoute: observation.route,
      },
      attestation,
      handedAt: now,
    };
    saveNewFile(basisPath, `${JSON.stringify(basis, null, 2)}\n`);
    ledger.putHandover({
      ...key,
      stagingPath: resolve(stagingPath),
      readingPath: resolve(readingPath),
      contentDigest: row.plaintext,
      envelopeDigest: row.capsule,
      basis,
      handedAt: now,
    });
    const checkId = ledger.addCheck({
      ...key, at: now, outcome: 'handed', serverStatus: status, reason: null,
      detail: { readingPath: resolve(readingPath), basisPath: resolve(basisPath), attestation },
    });

    return {
      decision: 'handed',
      delivery: key.delivery,
      handedAt: now,
      checkId,
      yard: { staging: yard.staging, reading: yard.reading },
      staging: { path: resolve(stagingPath), contentDigest: row.plaintext },
      reading: { path: resolve(readingPath), basis: resolve(basisPath), contentDigest: row.plaintext },
      server: { status, route: meta.route, revision: meta.revision, evaluatedAt: now },
      attestation,
      basis,
    };
  } finally {
    ledger.close();
    journal.close();
  }
}
