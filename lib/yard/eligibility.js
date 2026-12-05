import { exchange } from '../channel/client.js';

// Current claim eligibility is always re-checked against the relay at the
// moment of handover. A stored lease or a complete local file is evidence of
// a past collection step, never a standing entitlement to promote.
export const ADVERSE_STATUSES = new Set(['withdrawn', 'superseded', 'expired', 'rejected']);

const WAIT_CODES = {
  ECONNREFUSED: 'network_unreachable',
  ENOTFOUND: 'network_unreachable',
  EAI_AGAIN: 'network_unreachable',
  EHOSTUNREACH: 'network_unreachable',
  ENETUNREACH: 'network_unreachable',
  ECONNRESET: 'connection_reset',
  EPIPE: 'connection_reset',
  ETIMEDOUT: 'request_timeout',
  ESOCKETTIMEDOUT: 'request_timeout',
  CERT_HAS_EXPIRED: 'tls_untrusted',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'tls_untrusted',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'tls_untrusted',
  SELF_SIGNED_CERT_IN_CHAIN: 'tls_untrusted',
};

export function waitReason(error) {
  const code = error?.code ?? 'eligibility_unverifiable';
  return {
    code: WAIT_CODES[code] ?? code,
    message: error?.message ?? String(error),
  };
}

function compactEvents(history) {
  return (history?.items ?? []).map((event) => ({
    id: event.id,
    at: event.at,
    action: event.action,
    actor: event.actor,
    route: event.route,
    delivery: event.delivery,
    facts: event.facts,
  }));
}

export async function observeEligibility(address, tls, delivery) {
  let inspect;
  try {
    inspect = await exchange(address, tls, 'GET', `/v1/deliveries/${delivery}`);
  } catch (error) {
    return { reachable: false, wait: waitReason(error) };
  }
  if (inspect.status !== 200 || !inspect.value || typeof inspect.value !== 'object') {
    return {
      reachable: false,
      wait: {
        code: `http_${inspect.status}`,
        message: inspect.value?.message ?? `Relay answered with status ${inspect.status}`,
        error: inspect.value ?? null,
      },
    };
  }
  let history = null;
  try {
    const response = await exchange(address, tls, 'GET',
      `/v1/deliveries/${delivery}/history?limit=100`);
    if (response.status === 200) {
      history = response.value;
    }
  } catch {
    // History enriches the basis; the metadata status alone decides the gate.
  }
  let route = null;
  try {
    const response = await exchange(address, tls, 'GET',
      `/v1/routes/${encodeURIComponent(inspect.value.route)}`);
    if (response.status === 200) {
      route = response.value;
    }
  } catch {
    // Route description is optional enrichment for the frozen basis.
  }
  return { reachable: true, meta: inspect.value, history, route, events: compactEvents(history) };
}

function lastEvent(events, action) {
  for (let index = events.length - 1; index >= 0; index -= 1) {
    if (events[index].action === action) {
      return events[index];
    }
  }
  return null;
}

// Turns a live observation into the learned disposition fact set that is
// persisted in the diary when eligibility has changed against a local file.
export function dispositionFromObservation(observation, learnedAt) {
  const { meta, events, route } = observation;
  const withdrawn = lastEvent(events, 'withdrawn');
  const receipt = lastEvent(events, 'receipt-recorded');
  const claimed = lastEvent(events, 'claimed');
  const downloaded = lastEvent(events, 'download-authorized');
  let reason = meta.status;
  if (meta.status === 'withdrawn') {
    reason = withdrawn?.facts?.reason ?? 'withdrawal-not-recorded';
  } else if (meta.status === 'superseded') {
    reason = route?.enabled === false ? 'route-disabled' : 'route-revision';
  } else if (meta.status === 'expired') {
    reason = 'lifetime-expired';
  } else if (meta.status === 'rejected') {
    reason = receipt?.facts?.outcome ?? 'unreadable-receipt';
  }
  return {
    observedStatus: meta.status,
    reason,
    eventId: withdrawn?.id ?? null,
    learnedAt,
    facts: {
      evaluatedAt: learnedAt,
      metadata: meta,
      route,
      claimed,
      downloaded,
      receipt,
      withdrawn,
      events,
    },
  };
}

export function acceptedReceiptEvidence(observation, localReceipt) {
  const receiptEvent = lastEvent(observation.events, 'receipt-recorded');
  if (receiptEvent?.facts?.outcome === 'accepted' &&
      receiptEvent.facts.envelopeDigest === observation.meta.envelopeDigest) {
    return { source: 'server-history', lease: receiptEvent.facts.lease ?? null, at: receiptEvent.at };
  }
  if (localReceipt && localReceipt.result === 'accepted' &&
      localReceipt.envelopeDigest === observation.meta.envelopeDigest) {
    return { source: 'diary-receipt', lease: localReceipt.lease ?? null,
      at: localReceipt.finishedAt ?? null };
  }
  return null;
}
