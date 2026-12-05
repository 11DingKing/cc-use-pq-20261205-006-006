import { certificateFingerprint } from '../control/trust.js';
import { openCollectionStore } from '../sealed/recipient-store.js';
import {
  ADVERSE_STATUSES, dispositionFromObservation, observeEligibility,
} from './eligibility.js';
import { openYardLedger } from './ledger.js';
import { isInside, regularFile, verifyFileDigest, yardPaths } from './workspace.js';

function parseJson(value, fallback = null) {
  if (!value) {
    return fallback;
  }
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function stagingView(row, stagingDir) {
  const path = row.output;
  const exists = regularFile(path);
  return {
    path,
    insideStagingArea: isInside(stagingDir, path),
    exists,
    contentDigestMatches: exists ? verifyFileDigest(path, row.plaintext) : null,
  };
}

function buildItem(row, context) {
  const { paths, handoverByDelivery, dispositionByDelivery, checkByDelivery } = context;
  const delivery = row.delivery;
  const handoverRow = handoverByDelivery.get(delivery) ?? null;
  const dispositionRow = dispositionByDelivery.get(delivery) ?? null;
  const checkRow = checkByDelivery.get(delivery) ?? null;
  return {
    delivery,
    endpoint: row.endpoint,
    credential: row.credential,
    contentDigest: row.plaintext ?? null,
    stages: {
      networkRecorded: true,
      downloadVerified: Boolean(row.capsule && row.plaintext),
      receiptRecorded: Boolean(row.receipt),
    },
    claimToken: row.lease,
    receipt: parseJson(row.receipt),
    staging: stagingView(row, paths.staging),
    handover: handoverRow ? {
      readingPath: handoverRow.reading_path,
      handedAt: handoverRow.handed_at,
      contentDigest: handoverRow.content_digest,
      basis: parseJson(handoverRow.basis),
    } : null,
    latestCheck: checkRow ? {
      at: checkRow.at,
      outcome: checkRow.outcome,
      serverStatus: checkRow.server_status,
      reason: checkRow.reason,
    } : null,
    disposition: dispositionRow ? {
      status: dispositionRow.observed_status,
      reason: dispositionRow.reason,
      eventId: dispositionRow.event_id,
      learnedAt: dispositionRow.learned_at,
      facts: parseJson(dispositionRow.facts),
    } : null,
  };
}

// Local-only reconciliation of the three custody results. It reads the diary
// and the two yard directories; it never contacts the relay.
export function yardStatus({ journal, yard, now = Date.now() }) {
  const paths = yardPaths(yard);
  const store = openCollectionStore(journal);
  const ledger = openYardLedger(journal);
  try {
    const rows = store.list();
    const handoverByDelivery = new Map();
    for (const row of ledger.listHandovers()) {
      handoverByDelivery.set(row.delivery, row);
    }
    const dispositionByDelivery = new Map();
    for (const row of ledger.listDispositions()) {
      const previous = dispositionByDelivery.get(row.delivery);
      if (!previous || row.learned_at >= previous.learned_at) {
        dispositionByDelivery.set(row.delivery, row);
      }
    }
    const checkByDelivery = new Map();
    for (const row of ledger.listChecks()) {
      checkByDelivery.set(row.delivery, row);
    }
    const context = { paths, handoverByDelivery, dispositionByDelivery, checkByDelivery };
    const items = rows.map((row) => buildItem(row, context));
    for (const handover of handoverByDelivery.values()) {
      if (!items.some((item) => item.delivery === handover.delivery)) {
        items.push(buildItem({
          delivery: handover.delivery, endpoint: handover.endpoint,
          credential: handover.credential, capsule: handover.envelope_digest,
          plaintext: handover.content_digest, lease: null, receipt: null,
          output: handover.staging_path,
        }, context));
      }
    }
    items.sort((a, b) => a.delivery - b.delivery);
    const counts = {
      tracked: items.length,
      locallyVerified: items.filter((item) => item.stages.downloadVerified).length,
      handed: items.filter((item) => item.handover).length,
      blockedInStaging: items.filter((item) => !item.handover && item.disposition
        && ADVERSE_STATUSES.has(item.disposition.status)).length,
      awaitingEligibility: items.filter((item) => !item.handover
        && !(item.disposition && ADVERSE_STATUSES.has(item.disposition.status))).length,
    };
    return { generatedAt: now, journal, yard: paths, counts, items };
  } finally {
    ledger.close();
    store.close();
  }
}

function scopeOf(items) {
  const handedRetained = [];
  const blockedInStaging = [];
  const awaitingEligibility = [];
  for (const item of items) {
    const disposition = item.disposition && ADVERSE_STATUSES.has(item.disposition.status)
      ? item.disposition : null;
    if (item.handover) {
      handedRetained.push({
        delivery: item.delivery,
        readingPath: item.handover.readingPath,
        handedAt: item.handover.handedAt,
        attestation: item.handover.basis?.attestation ?? null,
        contentDigest: item.handover.contentDigest,
        subsequentDisposition: disposition ? {
          status: disposition.status,
          reason: disposition.reason,
          eventId: disposition.eventId,
          learnedAt: disposition.learnedAt,
          withdrawal: disposition.facts?.withdrawn ?? null,
        } : null,
      });
    } else if (disposition) {
      blockedInStaging.push({
        delivery: item.delivery,
        stagingPath: item.staging.path,
        contentDigest: item.contentDigest,
        serverStatus: disposition.status,
        reason: disposition.reason,
        eventId: disposition.eventId,
        learnedAt: disposition.learnedAt,
        withdrawal: disposition.facts?.withdrawn ?? null,
      });
    } else {
      awaitingEligibility.push({
        delivery: item.delivery,
        stagingPath: item.staging.path,
        lastCheck: item.latestCheck,
      });
    }
  }
  return { handedRetained, blockedInStaging, awaitingEligibility };
}

// Recovery sweep: with credentials it re-checks every tracked delivery and
// records newly learned adverse dispositions in the diary. Without network
// settings it reports the last locally learned scope.
export async function yardDispositions({ journal, yard, address, tls, now = Date.now() }) {
  const local = yardStatus({ journal, yard, now });
  const online = Boolean(address && tls);
  const sweep = [];
  if (online) {
    const endpoint = new URL(address).origin;
    const credential = certificateFingerprint(tls.cert);
    const ledger = openYardLedger(journal);
    try {
      for (const item of local.items) {
        const observation = await observeEligibility(address, tls, item.delivery);
        if (!observation.reachable) {
          sweep.push({ delivery: item.delivery, reachable: false, wait: observation.wait });
          continue;
        }
        const status = observation.meta.status;
        if (ADVERSE_STATUSES.has(status)) {
          const disposition = dispositionFromObservation(observation, now);
          ledger.upsertDisposition({
            endpoint, credential, delivery: item.delivery,
            observedStatus: disposition.observedStatus,
            reason: disposition.reason, eventId: disposition.eventId,
            learnedAt: now, facts: disposition.facts,
          });
          sweep.push({
            delivery: item.delivery, reachable: true, status,
            reason: disposition.reason, eventId: disposition.eventId,
          });
        } else {
          sweep.push({ delivery: item.delivery, reachable: true, status });
        }
      }
    } finally {
      ledger.close();
    }
  }
  const refreshed = yardStatus({ journal, yard, now });
  return {
    generatedAt: now,
    online,
    address: address ?? null,
    journal,
    yard: refreshed.yard,
    sweep,
    scope: scopeOf(refreshed.items),
    items: refreshed.items.map((item) => ({
      delivery: item.delivery,
      stages: item.stages,
      handover: item.handover ? {
        readingPath: item.handover.readingPath, handedAt: item.handover.handedAt,
        attestation: item.handover.basis?.attestation ?? null,
      } : null,
      disposition: item.disposition ? {
        status: item.disposition.status, reason: item.disposition.reason,
        eventId: item.disposition.eventId, learnedAt: item.disposition.learnedAt,
      } : null,
      latestCheck: item.latestCheck,
    })),
  };
}
