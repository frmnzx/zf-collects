const crypto = require('crypto');
const admin = require('firebase-admin');

function getAdmin() {
  if (!admin.apps.length) {
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
    if (!raw) {
      throw new Error('FIREBASE_SERVICE_ACCOUNT belum dikonfigurasi di Netlify Environment Variables');
    }
    const parsed = raw.trim().startsWith('{')
      ? JSON.parse(raw)
      : JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
    admin.initializeApp({
      credential: admin.credential.cert(parsed),
    });
  }
  return admin;
}

function hashKey(raw) {
  return crypto.createHash('sha256').update(String(raw)).digest('hex').slice(0, 32);
}

async function checkRateLimit(key, maxHits = 20, windowMs = 60000) {
  const adm = getAdmin();
  const db = adm.firestore();
  const docId = hashKey(key);
  const ref = db.collection('_rate_limits').doc(docId);
  const now = Date.now();

  return db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    let count = 0;
    let resetAt = now + windowMs;
    if (snap.exists) {
      const data = snap.data() || {};
      if (typeof data.resetAt === 'number' && now <= data.resetAt) {
        count = Number(data.count || 0);
        resetAt = data.resetAt;
      }
    }
    count += 1;
    tx.set(ref, { count, resetAt, updatedAt: now });
    const allowed = count <= maxHits;
    const retryAfterSec = allowed ? 0 : Math.max(1, Math.ceil((resetAt - now) / 1000));
    return { allowed, retryAfterSec };
  });
}

function getClientIp(event) {
  const h = event.headers || {};
  return (h['x-nf-client-connection-ip'] || h['x-forwarded-for'] || 'unknown').split(',')[0].trim();
}

function getUserAgent(event) {
  const h = event.headers || {};
  return String(h['user-agent'] || h['User-Agent'] || 'unknown').slice(0, 180);
}

async function verifyBearerToken(event, checkRevoked = true) {
  const h = event.headers || {};
  const authHeader = h.authorization || h.Authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice(7).trim();
  if (!token) return null;
  const adm = getAdmin();
  return adm.auth().verifyIdToken(token, checkRevoked);
}

async function isAdminUid(uid, decodedToken) {
  if (decodedToken && decodedToken.admin === true) return true;
  const adm = getAdmin();
  const snap = await adm.firestore().collection('admins').doc(uid).get();
  return snap.exists && snap.data().role === 'admin';
}

function json(statusCode, body, extraHeaders = {}) {
  return {
    statusCode,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
    body: JSON.stringify(body),
  };
}

function rateLimitResponse(retryAfterSec, message = 'Terlalu banyak permintaan. Coba lagi sebentar.') {
  return json(
    429,
    { error: message, retryAfter: retryAfterSec },
    { 'Retry-After': String(retryAfterSec || 60) }
  );
}

module.exports = {
  getAdmin,
  hashKey,
  checkRateLimit,
  getClientIp,
  getUserAgent,
  verifyBearerToken,
  isAdminUid,
  json,
  rateLimitResponse,
};
