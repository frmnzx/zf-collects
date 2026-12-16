const crypto = require('crypto');
const { verifyBearerToken, isAdminUid, checkRateLimit, json, rateLimitResponse } = require('./_firebaseAdmin');

const ALLOWED_EXTENSIONS = new Set([
  'png', 'jpg', 'jpeg', 'webp', 'gif',
  'mcpack', 'mcaddon', 'mcworld', 'mctemplate',
  'zip', 'bbmodel', 'json', 'obj', 'gltf', 'glb', 'mp4',
]);

const IMAGE_EXTENSIONS = new Set(['png', 'jpg', 'jpeg', 'webp', 'gif']);

const ALLOWED_MIME_PREFIXES = [
  'image/', 'video/', 'application/zip', 'application/x-zip-compressed',
  'application/json', 'application/octet-stream', 'model/',
];

const MAX_IMGBB_BYTES = 4 * 1024 * 1024; // Aman di bawah batas payload 6 MB Netlify Functions
const MAX_CLOUDINARY_BYTES = 25 * 1024 * 1024; // Direct upload ke Cloudinary

function detectImageMagic(buf) {
  if (!buf || buf.length < 12) return false;
  // PNG: 89 50 4E 47
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return true;
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return true;
  // GIF: GIF87a / GIF89a
  if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) return true;
  // WEBP: RIFF....WEBP
  if (buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') return true;
  return false;
}

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  let decoded;
  try {
    decoded = await verifyBearerToken(event, true);
  } catch {
    return json(401, { error: 'Token tidak valid atau kedaluwarsa' });
  }
  if (!decoded) return json(401, { error: 'Autentikasi diperlukan' });

  const adminOk = await isAdminUid(decoded.uid, decoded).catch(() => false);
  if (!adminOk) return json(403, { error: 'Hanya Admin yang diizinkan mengunggah file' });

  let body;
  try {
    body = JSON.parse(event.body || '{}');
  } catch {
    return json(400, { error: 'Payload tidak valid' });
  }

  const action = body.action || '';
  const target = body.target || 'cloudinary';
  const fileName = String(body.fileName || 'file.bin').trim();
  const mimeType = String(body.mimeType || 'application/octet-stream').trim().toLowerCase();
  const ext = fileName.includes('.') ? fileName.split('.').pop().toLowerCase() : '';

  if (!ALLOWED_EXTENSIONS.has(ext)) {
    return json(400, { error: 'Ekstensi file tidak diizinkan: .' + ext });
  }
  if (!ALLOWED_MIME_PREFIXES.some((p) => mimeType.startsWith(p))) {
    return json(400, { error: 'Tipe MIME tidak diizinkan' });
  }

  try {
    const limit = await checkRateLimit('upload:' + decoded.uid, 20, 60000);
    if (!limit.allowed) {
      return rateLimitResponse(limit.retryAfterSec, 'Batas frekuensi upload tercapai, tunggu sebentar');
    }

    // 1. Signed Direct Upload ke Cloudinary (menghindari batas payload 6 MB Netlify Functions)
    if (action === 'sign-cloudinary') {
      const fileSize = Number(body.fileSize || 0);
      if (!Number.isFinite(fileSize) || fileSize <= 0 || fileSize > MAX_CLOUDINARY_BYTES) {
        return json(413, { error: 'Ukuran file maksimal 25 MB untuk Cloudinary' });
      }
      const cloudName = process.env.CLOUDINARY_CLOUD_NAME;
      const apiKey = process.env.CLOUDINARY_API_KEY;
      const apiSecret = process.env.CLOUDINARY_API_SECRET;
      const uploadPreset = process.env.CLOUDINARY_UPLOAD_PRESET;

      if (!cloudName) {
        return json(503, { error: 'CLOUDINARY_CLOUD_NAME belum diset di Netlify Environment Variables' });
      }

      const safeId = body.fileId
        ? String(body.fileId).replace(/[^a-zA-Z0-9_-]/g, '')
        : 'file_' + Date.now();
      const folder = body.folder === 'profile' ? 'profile' : 'vault';
      const publicId = folder + '/' + safeId;

      if (apiKey && apiSecret) {
        const timestamp = Math.floor(Date.now() / 1000);
        const paramsToSign = `public_id=${publicId}&timestamp=${timestamp}${apiSecret}`;
        const signature = crypto.createHash('sha1').update(paramsToSign).digest('hex');
        return json(200, {
          mode: 'signed',
          uploadUrl: `https://api.cloudinary.com/v1_1/${encodeURIComponent(cloudName)}/auto/upload`,
          apiKey,
          timestamp,
          signature,
          publicId,
        });
      }

      if (uploadPreset) {
        return json(200, {
          mode: 'unsigned',
          uploadUrl: `https://api.cloudinary.com/v1_1/${encodeURIComponent(cloudName)}/auto/upload`,
          uploadPreset,
          publicId,
        });
      }

      return json(503, { error: 'Konfigurasi Cloudinary (API Key/Secret atau Upload Preset) belum diset di server' });
    }

    // 2. Proxy upload untuk ImgBB (maks 4 MB agar aman di bawah batas 6 MB Netlify Functions)
    const { base64Data, fileId } = body;
    if (!base64Data || typeof base64Data !== 'string') {
      return json(400, { error: 'Data file tidak ditemukan' });
    }

    const cleanB64 = base64Data.includes(',') ? base64Data.split(',')[1] : base64Data;
    const buf = Buffer.from(cleanB64, 'base64');

    if (target === 'imgbb') {
      if (!IMAGE_EXTENSIONS.has(ext) || !detectImageMagic(buf)) {
        return json(400, { error: 'File harus berupa gambar PNG, JPG, GIF, atau WEBP yang valid' });
      }
      if (buf.length > MAX_IMGBB_BYTES) {
        return json(413, { error: 'Ukuran gambar ImgBB maksimal 4 MB melalui proxy server' });
      }
      const imgbbKey = process.env.IMGBB_API_KEY;
      if (!imgbbKey) return json(503, { error: 'IMGBB_API_KEY belum dikonfigurasi di Netlify' });

      const form = new URLSearchParams();
      form.append('image', cleanB64);
      const res = await fetch('https://api.imgbb.com/1/upload?key=' + encodeURIComponent(imgbbKey), {
        method: 'POST',
        body: form,
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        return json(502, { error: (data.error && data.error.message) || 'Upload ImgBB gagal' });
      }
      return json(200, { url: data.data.url });
    }

    return json(400, { error: 'Gunakan action sign-cloudinary untuk upload Cloudinary' });
  } catch {
    return json(500, { error: 'Terjadi kesalahan saat memproses upload' });
  }
};
