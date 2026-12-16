const { getAdmin, verifyBearerToken, checkRateLimit, json, rateLimitResponse } = require('./_firebaseAdmin');

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  let decoded;
  try {
    decoded = await verifyBearerToken(event, true);
  } catch (err) {
    if (err && err.code === 'auth/id-token-revoked') {
      return json(401, { error: 'Sesi telah dicabut, silakan login ulang' });
    }
    return json(401, { error: 'Token tidak valid atau kedaluwarsa' });
  }
  if (!decoded) return json(401, { error: 'Autentikasi diperlukan' });

  try {
    const limit = await checkRateLimit('del_acc:' + decoded.uid, 5, 600000);
    if (!limit.allowed) return rateLimitResponse(limit.retryAfterSec);

    const adm = getAdmin();
    const db = adm.firestore();
    const userRef = db.collection('users').doc(decoded.uid);
    const userSnap = await userRef.get();

    if (userSnap.exists) {
      const data = userSnap.data() || {};
      if (data.normalizedUsername) {
        await db.collection('username_registry').doc(data.normalizedUsername).delete().catch(() => {});
      }
      await userRef.delete();
    }

    await adm.auth().deleteUser(decoded.uid);
    return json(200, { ok: true });
  } catch {
    return json(500, { error: 'Gagal menghapus akun secara permanen' });
  }
};
