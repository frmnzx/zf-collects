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
  const password = typeof body.password === 'string' ? body.password : '';
  if (!USERNAME_REGEX.test(norm) || !password) {
    return json(400, { error: 'Email/username atau password salah' });
  }

  const webApiKey = process.env.FIREBASE_WEB_API_KEY;
  if (!webApiKey) {
    return json(503, { error: 'FIREBASE_WEB_API_KEY belum dikonfigurasi di server' });
  }

  try {
    const ipLimit = await checkRateLimit('login_ip:' + ip, 20, 60000);
    if (!ipLimit.allowed) {
      return rateLimitResponse(ipLimit.retryAfterSec, 'Terlalu banyak percobaan login. Coba lagi sebentar.');
    }
    const pairLimit = await checkRateLimit('login_pair:' + norm + ':' + ip, 8, 60000);
    if (!pairLimit.allowed) {
      return rateLimitResponse(pairLimit.retryAfterSec, 'Terlalu banyak percobaan gagal untuk akun ini. Coba lagi sebentar.');
    }

    const adm = getAdmin();
    const db = adm.firestore();
    const regSnap = await db.collection('username_registry').doc(norm).get();
    if (!regSnap.exists || !regSnap.data().uid) {
      return json(401, { error: 'Email/username atau password salah' });
    }

    const uid = regSnap.data().uid;
    const userRecord = await adm.auth().getUser(uid).catch(() => null);
    if (!userRecord || !userRecord.email) {
      return json(401, { error: 'Email/username atau password salah' });
    }
    if (userRecord.disabled) {
      return json(403, { error: 'Akun ini telah dinonaktifkan' });
    }

    const authRes = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(webApiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: userRecord.email,
          password,
          returnSecureToken: false,
        }),
      }
    );

    if (!authRes.ok) {
      return json(401, { error: 'Email/username atau password salah' });
    }

    const customToken = await adm.auth().createCustomToken(uid);
    return json(200, { customToken });
  } catch (err) {
    if (err.message && err.message.includes('FIREBASE_SERVICE_ACCOUNT')) {
      return json(503, { error: 'Layanan autentikasi server belum dikonfigurasi' });
    }
    return json(500, { error: 'Gagal memproses login' });
  }
};
