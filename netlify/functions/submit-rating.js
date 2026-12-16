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

  const itemId = String(body.itemId || '').trim();
  const star = Number(body.star);
  if (!itemId || itemId.length > 120 || !Number.isInteger(star) || star < 0 || star > 5) {
    return json(400, { error: 'Rating harus berupa bilangan bulat 0-5' });
  }

  try {
    const adm = getAdmin();
    const userRecord = await adm.auth().getUser(decoded.uid).catch(() => null);
    if (!userRecord || userRecord.disabled) {
      return json(403, { error: 'Akun ini telah dinonaktifkan' });
    }
    const isVerified = userRecord.emailVerified === true || decoded.email_verified === true || decoded.admin === true;
    if (!isVerified) {
      return json(403, { error: 'Email harus diverifikasi terlebih dahulu' });
    }

    const limit = await checkRateLimit('rate:' + decoded.uid, 30, 60000);
    if (!limit.allowed) {
      return rateLimitResponse(limit.retryAfterSec, 'Terlalu banyak permintaan rating');
    }

    const db = adm.firestore();
    const ratingRef = db.collection('ratings').doc(itemId);
    const userRatingRef = ratingRef.collection('user_ratings').doc(decoded.uid);

    const result = await db.runTransaction(async (tx) => {
      const [aggSnap, userSnap] = await Promise.all([tx.get(ratingRef), tx.get(userRatingRef)]);
      const agg = aggSnap.exists ? aggSnap.data() : { total: 0, count: 0 };
      const prevStar = userSnap.exists ? Number(userSnap.data().star || 0) : 0;

      let total = Number(agg.total || 0);
      let count = Number(agg.count || 0);

      if (star === 0) {
        if (prevStar > 0) {
          total = Math.max(0, total - prevStar);
          count = Math.max(0, count - 1);
          tx.delete(userRatingRef);
        }
      } else {
        if (prevStar > 0) {
          total = Math.max(0, total - prevStar + star);
        } else {
          total += star;
          count += 1;
        }
        tx.set(userRatingRef, { uid: decoded.uid, star, updatedAt: Date.now() });
      }
      tx.set(ratingRef, { total, count });
      return { total, count };
    });

    return json(200, { ok: true, ...result });
  } catch {
    return json(500, { error: 'Gagal menyimpan rating' });
  }
};
