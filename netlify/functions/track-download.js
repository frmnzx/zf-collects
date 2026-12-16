const {
  getAdmin,
  hashKey,
  checkRateLimit,
  getClientIp,
  getUserAgent,
  verifyBearerToken,
  json,
  rateLimitResponse,
} = require('./_firebaseAdmin');

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  let body;
  try {
    body = JSON.parse(event.body || '{}');
  } catch {
    return json(400, { error: 'Payload tidak valid' });
  }

  const itemId = String(body.itemId || '').trim();
  if (!itemId || itemId.length > 120) {
    return json(400, { error: 'ID aset tidak valid' });
  }

  const ip = getClientIp(event);
  const ua = getUserAgent(event);

  let decoded = null;
  try {
    decoded = await verifyBearerToken(event, false);
  } catch {
    decoded = null;
  }

  const actorKey = decoded && decoded.uid
    ? 'uid:' + decoded.uid
    : 'vis:' + hashKey(ip + '|' + ua);

  try {
    const globalLimit = await checkRateLimit('dl_global:' + hashKey(ip), 40, 60000);
    if (!globalLimit.allowed) {
      return rateLimitResponse(globalLimit.retryAfterSec, 'Terlalu banyak permintaan unduhan');
    }

    const itemLimit = await checkRateLimit('dl_item:' + actorKey + ':' + itemId, 3, 60000);
    if (!itemLimit.allowed) {
      return json(200, { ok: true, throttled: true });
    }

    const adm = getAdmin();
    const db = adm.firestore();
    const contentSnap = await db.collection('content').doc(itemId).get();
    if (!contentSnap.exists) {
      return json(404, { error: 'Aset tidak ditemukan' });
    }

    const dlRef = db.collection('dlcounts').doc(itemId);
    await dlRef.set({ count: adm.firestore.FieldValue.increment(1) }, { merge: true });
    return json(200, { ok: true });
  } catch {
    return json(500, { error: 'Gagal mencatat unduhan' });
  }
};
