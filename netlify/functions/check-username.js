const { getAdmin, checkRateLimit, getClientIp, json, rateLimitResponse } = require('./_firebaseAdmin');

const USERNAME_REGEX = /^[a-z0-9^_*#$]{3,24}$/;

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  const ip = getClientIp(event);
  let body;
  try {
    body = JSON.parse(event.body || '{}');
  } catch {
    return json(400, { error: 'Payload tidak valid' });
  }

  const norm = String(body.username || '').trim().toLowerCase();
  if (!USERNAME_REGEX.test(norm)) {
    return json(400, { error: 'Format username tidak valid' });
  }

  try {
    const limit = await checkRateLimit('chk_uname:' + ip, 25, 60000);
    if (!limit.allowed) {
      return rateLimitResponse(limit.retryAfterSec);
    }

    const adm = getAdmin();
    const snap = await adm.firestore().collection('username_registry').doc(norm).get();
    return json(200, { available: !snap.exists });
  } catch (err) {
    if (err.message && err.message.includes('FIREBASE_SERVICE_ACCOUNT')) {
      return json(503, { error: 'Layanan server belum dikonfigurasi' });
    }
    return json(500, { error: 'Gagal memeriksa ketersediaan username' });
  }
};
