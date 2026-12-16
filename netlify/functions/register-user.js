const { getAdmin, checkRateLimit, getClientIp, json, rateLimitResponse } = require('./_firebaseAdmin');

const USERNAME_REGEX = /^[a-zA-Z0-9^_*#$]{3,24}$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  const ip = getClientIp(event);
  let body;
  try {
    body = JSON.parse(event.body || '{}');
  } catch {
    return json(400, { error: 'Payload tidak valid' });
  }

  const cleanUsername = String(body.username || '').trim();
  const norm = cleanUsername.toLowerCase();
  const cleanEmail = String(body.email || '').trim().toLowerCase();
  const password = typeof body.password === 'string' ? body.password : '';

  if (!USERNAME_REGEX.test(cleanUsername)) {
    return json(400, { error: 'Format username tidak valid (3-24 karakter: huruf, angka, ^ _ * # $)' });
  }
  if (!EMAIL_REGEX.test(cleanEmail)) {
    return json(400, { error: 'Format email tidak valid' });
  }
  if (!password || password.length < 8) {
    return json(400, { error: 'Password minimal 8 karakter' });
  }

  let createdUid = null;
  try {
    const limit = await checkRateLimit('reg_ip:' + ip, 8, 600000);
    if (!limit.allowed) {
      return rateLimitResponse(limit.retryAfterSec, 'Terlalu banyak percobaan pendaftaran. Coba lagi nanti.');
    }

    const adm = getAdmin();
    const db = adm.firestore();
    const regRef = db.collection('username_registry').doc(norm);

    const existing = await regRef.get();
    if (existing.exists) {
      return json(409, { error: 'Username sudah digunakan' });
    }

    const userRecord = await adm.auth().createUser({
      email: cleanEmail,
      password,
      displayName: cleanUsername,
      emailVerified: false,
    });
    createdUid = userRecord.uid;

    const now = Date.now();
    const userRef = db.collection('users').doc(createdUid);

    await db.runTransaction(async (tx) => {
      const snap = await tx.get(regRef);
      if (snap.exists) {
        throw new Error('USERNAME_TAKEN');
      }
      tx.set(regRef, { uid: createdUid, createdAt: now });
      tx.set(userRef, {
        uid: createdUid,
        username: cleanUsername,
        normalizedUsername: norm,
        email: cleanEmail,
        role: 'user',
        createdAt: now,
        updatedAt: now,
        emailVerified: false,
        verificationReminderDismissed: false,
        wishlist: [],
        history: [],
      });
    });

    const customToken = await adm.auth().createCustomToken(createdUid);
    return json(201, { customToken });
  } catch (err) {
    if (createdUid) {
      try {
        await getAdmin().auth().deleteUser(createdUid);
      } catch {}
    }
    if (err && err.message === 'USERNAME_TAKEN') {
      return json(409, { error: 'Username sudah digunakan' });
    }
    if (err && err.code === 'auth/email-already-exists') {
      return json(409, { error: 'Email sudah terdaftar' });
    }
    if (err && err.code === 'auth/invalid-password') {
      return json(400, { error: 'Password minimal 8 karakter' });
    }
    if (err && err.message && err.message.includes('FIREBASE_SERVICE_ACCOUNT')) {
      return json(503, { error: 'Layanan pendaftaran server belum dikonfigurasi' });
    }
    return json(500, { error: 'Gagal mendaftarkan akun' });
  }
};
