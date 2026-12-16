/*
 * Renewal timing and order options for ACME certificates.
 *
 * - ARI (RFC 9773): the CA suggests a renewal window per certificate. We pick
 *   a uniform random moment inside it, re-check after Retry-After, and send
 *   `replaces` on the renewal order. The lifetime rule stays as a fallback,
 *   so a certificate renews at whichever moment comes first.
 * - Profiles (ACME profiles extension): `profile` on newOrder, offered only
 *   when the CA's directory advertises it.
 * - Failed automatic renewals retry after 1, 2, 4, 8 and 16 hours, then fall
 *   back to the daily check.
 */
const crypto = require('node:crypto');

const HOUR = 3600_000;
const directories = new Map();

function directoryUrl(env, ca) {
  const acme = require('acme-client');
  return ca === 'zerossl' ? acme.directory.zerossl.production : acme.directory.letsencrypt[env === 'production' ? 'production' : 'staging'];
}

async function directory(env, ca) {
  const url = directoryUrl(env, ca);
  const cached = directories.get(url);
  if (cached && cached.until > Date.now()) return cached.value;
  const res = await fetch(url, { signal: AbortSignal.timeout(15000) });
  if (!res.ok) throw new Error('The certificate authority directory returned HTTP ' + res.status + '.');
  const value = await res.json();
  directories.set(url, { value, until: Date.now() + 6 * HOUR });
  return value;
}

async function profiles(env, ca) {
  const offered = (await directory(env, ca)).meta?.profiles || {};
  return Object.entries(offered).filter(([name]) => /^[a-z0-9][a-z0-9_-]{0,63}$/i.test(name))
    .map(([name, about]) => ({ name, about: typeof about === 'string' && /^https:\/\//.test(about) ? about : '' }));
}

function profileName(value) {
  const name = String(value || '').trim();
  if (name && !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(name)) throw new Error('Choose a valid certificate profile.');
  return name;
}

async function checkProfile(env, ca, value) {
  const name = profileName(value);
  if (name && !(await profiles(env, ca)).some(p => p.name === name)) {
    throw new Error(`This certificate authority does not offer the "${name}" profile.`);
  }
  return name;
}

/** RFC 9773 §4.1: base64url(AKI keyIdentifier) "." base64url(serial DER content). */
function certIdentifier(pem) {
  const forge = require('node-forge');
  const { asn1 } = forge;
  const der = new crypto.X509Certificate(pem).raw.toString('binary');
  const tbs = asn1.fromDer(der).value[0];
  const context = (node, type) => node.tagClass === asn1.Class.CONTEXT_SPECIFIC && node.type === type;
  const serial = tbs.value[context(tbs.value[0], 0) ? 1 : 0].value;
  const extensions = tbs.value.find(v => context(v, 3))?.value[0]?.value || [];
  const aki = extensions.find(e => asn1.derToOid(e.value[0].value) === '2.5.29.35');
  if (!aki) throw new Error('The certificate has no authority key identifier.');
  const keyId = asn1.fromDer(aki.value.at(-1).value).value.find(v => context(v, 0));
  if (!keyId) throw new Error('The certificate has no authority key identifier.');
  const b64 = s => Buffer.from(s, 'binary').toString('base64url');
  return b64(keyId.value) + '.' + b64(serial);
}

function retryAfter(header, now) {
  if (!header) return 6 * HOUR;
  const seconds = Number(header);
  const ms = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(header) - now;
  return Math.min(24 * HOUR, Math.max(HOUR, Number.isFinite(ms) ? ms : 6 * HOUR));
}

/**
 * Refreshes the stored ARI window when it is stale or belongs to an older
 * certificate. Returns { ari, early } — `early` when the CA moved the window
 * forward by more than a day (typically ahead of a revocation).
 */
async function refresh(auto, cert, pem, fingerprint, now = Date.now()) {
  const current = cert.ari?.fingerprint === fingerprint ? cert.ari : null;
  if (current && Date.parse(current.nextCheck) > now) return { ari: current, early: false };
  let next;
  let early = false;
  try {
    const dir = await directory(cert.env, cert.ca);
    if (!dir.renewalInfo) {
      next = { fingerprint, unsupported: true, nextCheck: new Date(now + 7 * 24 * HOUR).toISOString() };
    } else {
      const res = await fetch(String(dir.renewalInfo).replace(/\/$/, '') + '/' + module.exports.certIdentifier(pem), { signal: AbortSignal.timeout(15000) });
      if (!res.ok) throw new Error('Renewal information returned HTTP ' + res.status + '.');
      const body = await res.json();
      const start = Date.parse(body?.suggestedWindow?.start);
      const end = Date.parse(body?.suggestedWindow?.end);
      if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) throw new Error('The renewal window is invalid.');
      const same = current && Date.parse(current.start) === start && Date.parse(current.end) === end && current.at;
      const at = same ? current.at : new Date(start + Math.random() * (end - start)).toISOString();
      early = !!current?.start && start < Date.parse(current.start) - 24 * HOUR;
      next = {
        fingerprint, start: new Date(start).toISOString(), end: new Date(end).toISOString(), at,
        explanationURL: typeof body.explanationURL === 'string' && /^https:\/\//.test(body.explanationURL) ? body.explanationURL : '',
        checkedAt: new Date(now).toISOString(), nextCheck: new Date(now + retryAfter(res.headers.get('retry-after'), now)).toISOString(),
      };
    }
  } catch (err) {
    next = { ...(current || { fingerprint }), error: auto.friendlyError(err), nextCheck: new Date(now + HOUR).toISOString() };
  }
  auto.updateCertificate(cert.id, { ari: next });
  return { ari: next, early };
}

const ariTime = (cert, info) => info && cert.ari?.fingerprint === info.fingerprint && cert.ari.at ? Date.parse(cert.ari.at) : NaN;

function lifetimeTime(info) {
  const start = new Date(info.notBefore).getTime();
  return start + ((new Date(info.notAfter).getTime() - start) * 2) / 3;
}

/** The moment this certificate should renew: the earlier of the ARI choice and the lifetime rule. */
function renewAt(cert, info) {
  if (!info) return null;
  const ari = ariTime(cert, info);
  const fallback = lifetimeTime(info);
  return { at: new Date(Number.isFinite(ari) ? Math.min(ari, fallback) : fallback), source: Number.isFinite(ari) && ari <= fallback ? 'ari' : 'lifetime' };
}

function due(cert, info, now = Date.now()) {
  if (!info) return true;
  return renewAt(cert, info).at.getTime() <= now;
}

const RETRY_HOURS = [1, 2, 4, 8, 16];
function failedRetry(previous, fingerprint, now = Date.now()) {
  const count = (previous?.fingerprint === fingerprint ? previous.count || 0 : 0) + 1;
  const hours = RETRY_HOURS[count - 1];
  return { count, fingerprint, at: hours ? new Date(now + hours * HOUR).toISOString() : null };
}

/** Pending retry: 'wait' (backing off), 'now' (retry due) or null (none). */
function retryStatus(cert, fingerprint, now = Date.now()) {
  const retry = cert.renewRetry;
  if (!retry?.at || retry.fingerprint !== fingerprint) return null;
  return Date.parse(retry.at) <= now ? 'now' : 'wait';
}

/**
 * Adds `profile` and `replaces` to newOrder on this client instance only.
 * acme-client's auto() builds the payload itself and calls client.createOrder.
 * A CA that rejects `replaces` (already replaced, unknown) gets a plain order.
 */
function orderOptions(client, { profile, replaces } = {}, log = () => {}) {
  if (!profile && !replaces) return client;
  const original = client.createOrder.bind(client);
  client.createOrder = async (payload) => {
    const body = { ...payload, ...(profile && { profile }), ...(replaces && { replaces }) };
    try { return await original(body); }
    catch (err) {
      if (!replaces || !/replace/i.test(err.message || '')) throw err;
      log('The CA did not accept the renewal link. Placing a regular order.');
      delete body.replaces;
      return original(body);
    }
  };
  return client;
}

module.exports = { directory, directoryUrl, profiles, profileName, checkProfile, certIdentifier, refresh, renewAt, due, failedRetry, retryStatus, orderOptions, RETRY_HOURS };
