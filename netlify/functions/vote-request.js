const { getAdmin, verifyBearerToken, checkRateLimit, json, rateLimitResponse } = require('./_firebaseAdmin');

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  let decoded;
  try {
    decoded = await verifyBearerToken(event, true);
  } catch (err) {
    if (err && (err.code === 'auth/id-token-expired' || err.code === 'auth/id-token-revoked')) {
      return json(401, { error: 'Sesi login berakhir, silakan login ulang' });
    }
    return json(401, { error: 'Token tidak valid' });
  }
  if (!decoded) return json(401, { error: 'Login diperlukan' });

  let body;
  try {
    body = JSON.parse(event.body || '{}');
  } catch {
    return json(400, { error: 'Payload tidak valid' });
  }

  const reqId = String(body.reqId || '').trim();
  if (!reqId || reqId.length > 120) return json(400, { error: 'ID request tidak valid' });

  try {
    const adm = getAdmin();
    const userRecord = await adm.auth().getUser(decoded.uid).catch(() => null);
    if (!userRecord || userRecord.disabled) {
      return json(403, { error: 'Akun ini telah dinonaktifkan' });
    }
    const isVerified = userRecord.emailVerified === true || decoded.email_verified === true || decoded.admin === true;
    if (!isVerified) {
      return json(403, { error: 'Email harus diverifikasi terlebih dahulu untuk melakukan voting' });
    }

    const limit = await checkRateLimit('vote:' + decoded.uid, 30, 60000);
    if (!limit.allowed) {
      return rateLimitResponse(limit.retryAfterSec, 'Terlalu banyak permintaan vote. Tunggu sebentar.');
    }

    const db = adm.firestore();
    const reqRef = db.collection('requests').doc(reqId);
    const voterRef = reqRef.collection('voters').doc(decoded.uid);

    const result = await db.runTransaction(async (tx) => {
      const [reqSnap, voterSnap] = await Promise.all([tx.get(reqRef), tx.get(voterRef)]);
      if (!reqSnap.exists) throw new Error('NOT_FOUND');
      const data = reqSnap.data() || {};
      const curCount = voterSnap.exists ? Number(voterSnap.data().count || 0) : 0;
      if (curCount >= 1000) throw new Error('MAX_VOTES');
      const nextCount = curCount + 1;
      tx.update(reqRef, {
        votes: adm.firestore.FieldValue.increment(1),
      });
      tx.set(voterRef, {
        uid: decoded.uid,
        count: nextCount,
        updatedAt: Date.now(),
      });
      return { votes: Number(data.votes || 0) + 1, myVotes: nextCount };
    });

    return json(200, { ok: true, ...result });
  } catch (err) {
    if (err.message === 'NOT_FOUND') return json(404, { error: 'Request tidak ditemukan' });
    if (err.message === 'MAX_VOTES') return json(400, { error: 'Batas maksimal 1000 vote tercapai' });
    return json(500, { error: 'Gagal memproses vote' });
  }
};
