const { useState, useEffect, useContext, createContext, useRef, useCallback, useMemo } = React;

const APP_VERSION = '2.3.0';

async function getAuthToken() {
  const auth = window.__auth;
  if (!auth || !auth.currentUser) return null;
  try {
    return await auth.currentUser.getIdToken();
  } catch {
    return null;
  }
}

function isSafeHttpUrl(url) {
  return typeof url === 'string' && /^https?:\/\//i.test(url.trim());
}

async function uploadViaBackend({ target = 'cloudinary', fileOrBlob, fileName = 'file.bin', fileId, folder = 'vault', onProgress }) {
  const token = await getAuthToken();
  if (!token) throw new Error('Sesi autentikasi tidak valid');
  const mimeType = (fileOrBlob && fileOrBlob.type) || 'application/octet-stream';
  const fileSize = (fileOrBlob && fileOrBlob.size) || 0;

  if (target === 'cloudinary') {
    if (fileSize > 25 * 1024 * 1024) {
      throw new Error('Ukuran file maksimal 25 MB');
    }
    const signRes = await fetch('/.netlify/functions/upload-media', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + token,
      },
      body: JSON.stringify({
        action: 'sign-cloudinary',
        fileName: fileName || 'file.bin',
        mimeType,
        fileSize,
        fileId: fileId || undefined,
        folder,
      }),
    });
    const signData = await signRes.json().catch(() => ({}));
    if (!signRes.ok || !signData.uploadUrl) {
      throw new Error(signData.error || 'Gagal menyiapkan upload aman');
    }

    const fd = new FormData();
    fd.append('file', fileOrBlob, fileName || 'file.bin');
    if (signData.publicId) fd.append('public_id', signData.publicId);
    if (signData.mode === 'signed') {
      fd.append('api_key', signData.apiKey);
      fd.append('timestamp', String(signData.timestamp));
      fd.append('signature', signData.signature);
    } else if (signData.uploadPreset) {
      fd.append('upload_preset', signData.uploadPreset);
    }

    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', signData.uploadUrl);
      xhr.timeout = 90000;
      xhr.upload.onprogress = (e) => {
        if (onProgress && e.lengthComputable) {
          onProgress(Math.min(99, Math.round((e.loaded / e.total) * 100)));
        }
      };
      xhr.onload = () => {
        try {
          const res = JSON.parse(xhr.responseText || '{}');
          if (xhr.status >= 200 && xhr.status < 300 && res.secure_url) {
            if (onProgress) onProgress(100);
            resolve(res.secure_url);
          } else {
            reject(new Error((res.error && res.error.message) || 'Upload gagal: ' + xhr.status));
          }
        } catch {
          reject(new Error('Respon layanan penyimpanan tidak valid'));
        }
      };
      xhr.ontimeout = () => reject(new Error('Upload timeout, periksa koneksi internet'));
      xhr.onerror = () => reject(new Error('Koneksi ke layanan penyimpanan gagal'));
      xhr.send(fd);
    });
  }

  if (fileSize > 4 * 1024 * 1024) {
    throw new Error('Ukuran gambar ImgBB maksimal 4 MB');
  }

  const dataUrl = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error('Gagal membaca file'));
    reader.readAsDataURL(fileOrBlob);
  });

  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/.netlify/functions/upload-media');
    xhr.timeout = 45000;
    xhr.setRequestHeader('Content-Type', 'application/json');
    xhr.setRequestHeader('Authorization', 'Bearer ' + token);
    xhr.upload.onprogress = (e) => {
      if (onProgress && e.lengthComputable) {
        onProgress(Math.min(95, Math.round((e.loaded / e.total) * 95)));
      }
    };
    xhr.onload = () => {
      try {
        const res = JSON.parse(xhr.responseText || '{}');
        if (xhr.status >= 200 && xhr.status < 300 && res.url) {
          if (onProgress) onProgress(100);
          resolve(res.url);
        } else {
          reject(new Error(res.error || 'Upload gagal: ' + xhr.status));
        }
      } catch {
        reject(new Error('Respon server tidak valid'));
      }
    };
    xhr.ontimeout = () => reject(new Error('Upload timeout, coba lagi'));
    xhr.onerror = () => reject(new Error('Koneksi ke server gagal'));
    xhr.send(JSON.stringify({
      target,
      base64Data: dataUrl,
      fileName: fileName || 'file.bin',
      mimeType,
      fileId: fileId || undefined,
    }));
  });
}
const USERNAME_REGEX = /^[a-zA-Z0-9\^\_\*\#\$]+$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function normalizeUsername(u) {
  return (u || '').trim().toLowerCase();
}

function validateUsernameInput(raw) {
  const trimmed = (raw || '').trim();
  if (!trimmed) return 'Username tidak boleh kosong';
  if (trimmed.includes(' ')) return 'Username tidak boleh mengandung spasi';
  if (trimmed.length < 3) return 'Username minimal 3 karakter';
  if (trimmed.length > 24) return 'Username maksimal 24 karakter';
  if (!USERNAME_REGEX.test(trimmed)) return 'Username hanya boleh huruf, angka, dan simbol ^ _ * # $';
  return null;
}

function maskEmail(email) {
  if (!email || !email.includes('@')) return email || '';
  const [local, domain] = email.split('@');
  if (local.length <= 2) return local[0] + '***@' + domain;
  return local.slice(0, 2) + '***' + local.slice(-1) + '@' + domain;
}

function getPasswordStrength(pwd) {
  const p = pwd || '';
  if (!p) return { score: 0, label: '', color: 'transparent', pct: 0 };
  let score = 0;
  if (p.length >= 8) score++;
  if (/[a-z]/.test(p) && /[A-Z]/.test(p)) score++;
  if (/\d/.test(p)) score++;
  if (/[^a-zA-Z0-9]/.test(p)) score++;
  if (p.length < 6 || score <= 1) return { score: 1, label: 'Lemah', color: 'var(--danger)', pct: 33 };
  if (score <= 2) return { score: 2, label: 'Sedang', color: 'var(--warning)', pct: 66 };
  return { score: 3, label: 'Kuat', color: 'var(--success)', pct: 100 };
}
const TYPES = ['Model 3D', 'Animasi', 'World', 'Render', 'Tekstur'];
const TYPE_COLORS = {
  'Model 3D': '#F5F5F5',
  'Animasi': '#F5F5F5',
  'World': '#F5F5F5',
  'Render': '#F5F5F5',
  'Tekstur': '#F5F5F5',
};
const CATEGORIES = ['Furniture', 'Cosmetic', 'Vehicle', 'Chars', 'Weapon', 'Food'];
const CATEGORY_COLORS = {
  Furniture: '#F59E0B',
  Cosmetic: '#A78BFA',
  Vehicle: '#60A5FA',
  Chars: '#4ADE80',
  Weapon: '#F87171',
  Food: '#FDE68A',
};
const DEMO_GRADIENTS = [
  'linear-gradient(140deg,#1a3a2e,#2d6b4f)',
  'linear-gradient(140deg,#2b1a2e,#6b2d68)',
  'linear-gradient(140deg,#1a222e,#2d4a7c)',
  'linear-gradient(140deg,#2e1a1a,#7c2d2d)',
];
const DEMO_CONTENT = [
  {
    id: 'd3',
    name: 'Fantasy Village',
    description: 'Full fantasy village world environment.',
    url: '#',
    type: 'World',
    category: 'Village',
    uploadedAt: Date.now() - 7200000,
    gradient: DEMO_GRADIENTS[2],
  },
];

const SOCIAL_PLATFORMS = [
    { key: 'Minecraft', img: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAYAAADDPmHLAAAAAXNSR0IArs4c6QAAAARzQklUCAgICHwIZIgAAAUXSURBVHic7d3PUxNnHMfxz4ZoIEAiqQzSjjI9VPSU1dpLhT2CTG/rtLfeLD36B3iyU4+dTo8wnnrEssdWj120l/awzDADbZ0ylbYW6gQbmvBDyPZA0EhCkk2yzy75fl4niPvjcfbNs9ksqwCJpvm25W4MDE0MfpK42Hm171Lymm/7aWMZZ+NBdjH3w5Nv/55CDqt+7KNVAWiGpRdatC2qg206EQBus9tpLoAUEsZd/d9mB0GNs284SWSQbXT9RgOIGZa+1ehOqfVs0+kC4PmYeA5gZCa9E4lqJ7yuR/5z99wXcx/On/SyjpcAugxLz3scEwXANp04gM16lo3Us1AqnRzjwT8+DEvPpy4n6rryqjkDxE/H37wyff7P5odFqv144+ezm5nNP6otU3UGSF1OjPPgH1/v3R1eSaUT49WWqTYD8JzfJqq9JzgyAMPSm/6QgcLDNp2Kx7riKWBkJr3t73BItdF76Z1Kr1cKIBaJap6uJSn8tA7tBIBY2euHX+DU394OnwoOzwC9CsdCQUghUfrtazXwp1+G0lmgdAbw73cDKGy0si+MWb0AjRFIcTALvJoBePBFqutmELWvqF8bdm79iuxizq/NlxmdTUPT1E1iS189wdr3GWX7G72XhtbR+r/f/gzQg/6Wb5nCrRsDQDGAoWsDnwY7GlJt6IMzk0AxgMTF+NVgh0OqJYa73geKAfTpyar3jKn9HDyrwasA4RiAcAxAOAYgHAMQjgEIxwCEYwDCMQDhGIBwDEA4BiAcAxCOAQjHAIRjAMIxAOEYgHAMQDgGIBwDEI4BCMcAhPPt2UD9zjt+bbqiuevzcF11/77F8M1zuHDznLL9+YUzgHAMQDgGIBwDEI4BCMcAhGMAwjEA4RiAcAxAOAYgHAMQzrebQe1ub8vFbm7P83rR7g4fRtO40AWw9OXvWJtbD3oYNT2eWsHjqRXP6xnf6KGad0M0FAoCAxCOAQjHAIRjAMIxAOEYgHAMQDgGIBwDEI4BCMcAhGMAwjEA4RiAcAxAOAYgHAMQjgEIxwCEYwDCMQDhGIBwDEA4BiAcAxAudI+GNar77S6l+8stbyrdn1/aJoB3vxhWuj/bdJTuzy88BQjHAIRjAMIxAOEYgHAMQDgGIBwDEI4BCMcAhGMAwkUAYN3J3g96IKRWxtl4ABRvBj1fzD3su5SYCHZI+wbH3sCpdG/Qw6hpZCbd2IohmXM3lnKPAEADAPSg3/haXwt0RKSU/bFzBjms7vf4H/4JeDykWg6rQGgmJAoKAxDuVQAu1P3HuxQaWunXhqUXAhsJKWObTgTY/4EvPQVwBpDj5bF+7T2AbToJ9WMhlWzTSZZ+f/hN4IbCsVAwsqXflF0F2KbTqW4spJJtOmUPT1S6DNwu7Lo7CsZDChV23RcAtg6/rlVYFgBgWDrfFLYR23QqHusjPwiqNF3Q8WSbTvyoP6v2SeDWwmfLYz6MhxRa+Py3CQBHPsh45CngQPw0Bq9M63+1dFSkxE+Tv7yVf5aveuxq3gvIP8PThdvL460bFqmwcHt5vNbBB+qYAUp0GpbeHs9Et7niOb+uY+UlAADAyEx6OxLVTnoeFfmusOvuPPxoPuZlHc8BFMUMSy+7pqTgFD/A2/a6XqMBHOg1LD1bezHyS/H+TcMf4TcbwMvtGLP6HrSWbY+qceHa150OtOAOrn8HrAf9ZycGJ09d6Bzp05O8imjAupO9/3xp89HKd0+n+Xub5Iv/AUx4CjXeIJ/VAAAAAElFTkSuQmCC', url: u => `https://namemc.com/profile/${u}` },
    { key: 'YouTube', img: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAYAAADDPmHLAAAAAXNSR0IArs4c6QAAAARzQklUCAgICHwIZIgAAAMASURBVHic7d3rUdtQEIbh73hSgN0B6YBUEKgg6YBSKCWTClJCcAW0QAceKtj8iA4YW/cL0tl9nxlmBBj5jPfz6nJkJAEAAAAAAAAAAAAAAAAAsDyTfpj01yQr+Otk0uPar2WTtNSKTfoj6edS6w/oa5Je5l7ppACY9CzpdqaxYKQ0oY6D/9AkG/tkWN7QMPR+MIUvS98g7LoeYNIzxS9PtQP6q+txrSmh8D60dYPGX1B8X5pCULsJMA7fwqhNBe9+n+q6wNUPKL5vlyHoPAqAbx/SwLs/hvMuQAcIjgAE99YKaP+x5M0AHSA4AhAcAQiOAARHAIIjAEHlo75d9c3dqqPBapLEOYCokpTYBARHAILzFYD8WRz05isAmZn08LD2KIrgayew7t2fFvv0W/FSfnVcByAjCHVe4gQgIwgf+NwHaGMm7fdrj2IzdibdrD2IT3c6cbRQSW7avzS+qIE3C/E2AXXMpMfN/hOPRdEBLgXrBnSAS8HOJhKAJkGCQAC6mEk3N2uPYjHsAwzhcP+ADjCEw80CARjDURAIwBQOQkAApiq8GxCAuRQaBAIwpwKPEgjAHI7HIosvSV/WHkDxCi18RgDGKrzwGQEYyknhM/YBhnBWfIkO0I/DwmcEoI3jwmcEoE6AwmfsA1wKVHyJDvAuWOEzAhC08FncTcDhEL74SUoxO0Dwwp+LFQAKfyVGACh8o92U245u3usrxe/gtwNQ+F78BYDCD+LrMJDiD+YrABiMAARHAILinkGQVAXA9bkAtKIDBEcAgiMAwRGA4M4D8Hu1UeCzHfICt48PiNvH4w0BCO7qBBCbAd8uT/rRAYKrPQVMF/Cp7pR/4xwAIfClab6ndRKIEPjQNtnXOQtICMrWNdPbaxqYEJSpzzR/r6OAakWHzgdiK+77XuMx6kIQOsI2jbmwZ5YrgQjEOua4kmuWE0HVPWgbvyR9m+N5grnv8bpO5uZaQJPuJN1K2uv/8veZn+Io6alafkrvywAAAAAAAAAAAAAAAAAAbME//x3p1xikHFMAAAAASUVORK5CYII=', url: u => `https://youtube.com/@${u}` },
    { key: 'TikTok', img: 'data:image/png;base64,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', url: u => `https://tiktok.com/@${u}` },
    { key: 'Instagram', img: 'data:image/png;base64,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', url: u => `https://instagram.com/${u}` },
    { key: 'Cuseforge', img: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAYAAADDPmHLAAAAAXNSR0IArs4c6QAAAARzQklUCAgICHwIZIgAAAVaSURBVHic7d2/TytHEAfw2eNhLBcEHkQgIUWIIkJQgKHgIYWCCpACVehJQUMFTWidghRBoo+l53+AgicaC1oaCgoKGioaJIMMghiRi3HwpAiOHAf/gt2b3fP3UwGy7uZ25mZ34bCJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAVYqIiJlZOpCwUkop6Rhq8YjsDxLM8UpfKKVikoGADK/sa//w8PBQLBIQ8b/W7/u+H41GoxLBhJHt0+urwWFRqI/tBeC99kPbgwZ9Xi0AIhRBq6haAEQoglZQN8EfP37svL29/T2IYCB4bfVe4Pt+vqOjIzozM/NdEAFBcJRSsYZbfDabzfb29vaaDAiCpZqd47E9DI9S7msuAiGcym98FECLqez6KIAW8tqUjwJoAdlsNlttvfch6GAgWPUW+ugAIdXZ2dnbyC4PBRAy09PTn5RS6uHh4baR12MKCAmllEdETf+eBh3AYclk8jf1gt6QfCJ0AOccHBwczM/Pz+s6HgrAcoVCoRCJRKJEVDRxfEwBFuru7u4utfZIJBIhQ8knarIA1DsNDAx8vbS0tHhzc3Nj6oJc8/T09FQ5Tvf39/fScYnY3Nz8iVtEV1dXl/R4W29ycnJCOlG6SY9pJaee+bNxABtl6/OVTi0CS3Pk4+Pjo3Qsjdre3v7V1uQTOdYBKtneEWxOfIlTHaCSUkr19PR8JR3Ha1xIPpHjHaBMBzP/KR1EiSvJJ2rgsXBHPOdyudzc3NycdCAuJT90RPd3zByPx8ekx6BZoatWZrmFoYt3v9OLQJvs7u7uSsfwFs5VbD2ZTCbT39/fH/R5Xbz7iULYAVZWVn6UjsElTlZtPRLrAHQAS4yPj49LxwCCTk5OTiS2gNLXDS8kks/MPDIyMip97W/h5LxVi+Td6OI6IFRrgEQikZCOwTXOVWwt0nMxM7PneU7dVE4FW0sikfhZOgYXpwDnAq5G+u4v51IhhKID2JR8IqLFxcXvpWNoGclkMim19atFelwa5UyrqsJj5mfpIKpxYSqwPsBaXLjTbC8Cq4OrxYXkl9hcBNYGVotLyS+xtQisDKoWF5NfYmMRuLQN/OBy8onsLF4nCmBsbCzOzAXpOHSwrQisa0mVrq6urvr6+vqk49BN/fMxfb50HFZ3AGbmMCafiIiZ/0in02npOGztAO3M/CQdRFAkF4fWdYBMJpNppeQT/bsuiEic26oOYNsCKWjFYrHY1tYW6P9rWtEBzs7Ozlo9+UREnud5L+PQHtg5gzpRNczMo6OjVjxQubOzszMxMTHeyDuebW1t/WIqjpaaAs3/Yfa/1tbW1t4a6/Ly8g9BxZnL5XI6x7ka8TUAs7nWf3p6ehqPx+PvPY7JGGsJYncg+laxR0dHRzqPx6zvoczBwcHBi4uLCx3Hgip0tUudMR0fHx/riuu9rq+vr3Vem3XeMzhDQ0Pf6Izl/Pz8XFfidNJ5jVZZXV1dbXYwCoWC9j8IpdPptInE6aL7eq3RzCBcXl5e6j7/1NTUJ1NJ0ymVSn3Wfe3lxHYBzPWr2/d9PxaLxSTObROTuwHxXwRVo5RSupN/d3d351ryTRMpgGKxWPUDEBr9uLNmMbv7Fu0LCwsL0jFo9dpc9/z8bOT5/v39/f2g5muTTIwNkSWfGaSUaieiv3Qf1+TAhUXgU0A+n8+Xf//S7pH8OoaHh781cdzAdwGlxOTz+Xw0Go0aOEWEmfP1X+YeE2sjkUXg7OzsrInkb2xsbIQ1+aGwvr6+TobWHXt7e1/klmjBMDFuoZBKpT5LJycIpnZKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAOCsvwHEEd6X4wgUYwAAAABJRU5ErkJggg==', url: u => `https://www.curseforge.com/members/${u}/projects` },
    { key: 'Modrinth', img: 'data:image/png;base64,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', url: u => `https://modrinth.com/user/${u}` },
];

// ==================== INLINE SVG ICONS ====================
const SVG_PATHS = {
  home: '<path d="M3 9.5L12 3l9 6.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1V9.5z"/>',
  bell: '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>',
  heart: '<path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"/>',
  inbox: '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
  user: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
  plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
  x: '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
  search: '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
  folder: '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>',
  trophy: '<path d="M6 9H4.5a2.5 2.5 0 0 1 0-5H6"/><path d="M18 9h1.5a2.5 2.5 0 0 0 0-5H18"/><path d="M4 22h16"/><path d="M10 14.66V17c0 .55-.47.98-.97 1.21C7.85 18.75 7 20.24 7 22"/><path d="M14 14.66V17c0 .55.47.98.97 1.21C16.15 18.75 17 20.24 17 22"/><path d="M18 2H6v7a6 6 0 0 0 12 0V2Z"/>',
  refresh: '<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
  more: '<circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/><circle cx="5" cy="12" r="1"/>',
  share: '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/>',
  edit: '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>',
  trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
  star: '<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>',
  lock: '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  unlock: '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>',
  chevronDown: '<polyline points="6 9 12 15 18 9"/>',
  chevronUp: '<polyline points="18 15 12 9 6 15"/>',
  arrowLeft: '<line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/>',
  arrowUp: '<line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/>',
  check: '<polyline points="20 6 9 17 4 12"/>',
  checkDouble: '<path d="M18 6 7 17l-5-5"/><path d="m22 10-7.5 7.5L13 16"/>',
  listCheck: '<path d="M11 6h9"/><path d="M11 12h9"/><path d="M11 18h9"/><polyline points="3 6 4 7 6 5"/><polyline points="3 12 4 13 6 11"/><polyline points="3 18 4 19 6 17"/>',
  send: '<line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/>',
  flame: '<path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z"/>',
  pin: '<line x1="12" y1="17" x2="12" y2="22"/><path d="M5 17h14v-1.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V6h1a2 2 0 0 0 0-4H8a2 2 0 0 0 0 4h1v4.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24Z"/>',
  smile: '<circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/>',
  eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>',
  camera: '<path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/>',
  image: '<rect x="3" y="3" width="18" height="18" rx="2" ry="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
  coffee: '<path d="M18 8h1a4 4 0 0 1 0 8h-1"/><path d="M2 8h16v9a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V8z"/><line x1="6" y1="1" x2="6" y2="4"/><line x1="10" y1="1" x2="10" y2="4"/><line x1="14" y1="1" x2="14" y2="4"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
  upload: '<polyline points="16 16 12 12 8 16"/><line x1="12" y1="12" x2="12" y2="21"/><path d="M20.39 18.39A5 5 0 0 0 18 9h-1.26A8 8 0 1 0 3 16.3"/>',
  copy: '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>',
  cube: '<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/>',
  smartphone: '<rect x="5" y="2" width="14" height="20" rx="2" ry="2"/><line x1="12" y1="18" x2="12.01" y2="18"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
  alert: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
  grid: '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/>',
  list: '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>',
  thumbsUp: '<path d="M14 9V5a3 3 0 0 0-3-3l-4 9v11h11.28a2 2 0 0 0 2-1.7l1.38-9a2 2 0 0 0-2-2.3zM7 22H4a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2h3"/>',
  help: '<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
  chat: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
  loader: '<line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"/><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"/><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"/>',
  youtube: '<path d="M22.54 6.42a2.78 2.78 0 0 0-1.94-2C18.88 4 12 4 12 4s-6.88 0-8.6.46a2.78 2.78 0 0 0-1.94 2A29 29 0 0 0 1 11.75a29 29 0 0 0 .46 5.33A2.78 2.78 0 0 0 3.4 19c1.72.46 8.6.46 8.6.46s6.88 0 8.6-.46a2.78 2.78 0 0 0 1.94-2 29 29 0 0 0 .46-5.25 29 29 0 0 0-.46-5.33z"/><polygon points="9.75 15.02 15.5 11.75 9.75 8.48 9.75 15.02"/>',
  instagram: '<rect x="2" y="2" width="20" height="20" rx="5" ry="5"/><path d="M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37z"/><line x1="17.5" y1="6.5" x2="17.51" y2="6.5"/>',
  tiktok: '<path d="M9 12a4 4 0 1 0 4 4V4a5 5 0 0 0 5 5"/>',
};

const Icon = React.memo(function Icon({ name, size = 18, fill = 'none', color = 'currentColor', className = '', style = {} }) {
  return React.createElement('svg', {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill,
    stroke: color,
    strokeWidth: 2,
    strokeLinecap: 'round',
    strokeLinejoin: 'round',
    className: (name === 'loader' ? 'spinner ' : '') + className,
    style: { flexShrink: 0, ...style },
    'aria-hidden': 'true',
    dangerouslySetInnerHTML: { __html: SVG_PATHS[name] || '' },
  });
});

// ==================== STORAGE & HELPERS ====================
const Storage = {
  get(key, def = null) {
    try {
      const v = localStorage.getItem(key);
      return v ? JSON.parse(v) : def;
    } catch {
      return def;
    }
  },
  set(key, v) {
    try {
      localStorage.setItem(key, JSON.stringify(v));
    } catch {}
  },
  remove(key) {
    try {
      localStorage.removeItem(key);
    } catch {}
  },
};

function useDebounce(value, delay) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(t);
  }, [value, delay]);
  return debounced;
}

function safeUrl(u, fallback = '#') {
  if (!u || typeof u !== 'string') return fallback;
  const s = u.trim();
  if (!s) return fallback;
  if (s.startsWith('./') || s.startsWith('/') || s.startsWith('icon')) return s;
  if (/^https?:\/\//i.test(s) || /^data:image\//i.test(s)) return s;
  return fallback;
}

function useModalLock(isOpen, onClose) {
  useEffect(() => {
    if (!isOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKey = (e) => {
      if (e.key === 'Escape' && onClose) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKey);
    };
  }, [isOpen, onClose]);
}

function timeAgo(ts) {
  if (!ts) return '';
  const d = Date.now() - ts;
  const mnt = Math.floor(d / 60000);
  const jam = Math.floor(d / 3600000);
  const hari = Math.floor(d / 86400000);
  const bln = Math.floor(d / (86400000 * 30));
  const thn = Math.floor(d / (86400000 * 365));
  if (mnt < 1) return 'baru saja';
  if (jam < 1) return `${mnt}m lalu`;
  if (hari < 1) return `${jam}j lalu`;
  if (bln < 1) return `${hari}h lalu`;
  if (thn < 1) return `${bln}b lalu`;
  return `${thn}th lalu`;
}

function isNew(ts) {
  return Date.now() - (ts || 0) < 86400000;
}

function randGradient() {
  return DEMO_GRADIENTS[Math.floor(Math.random() * DEMO_GRADIENTS.length)];
}

function formatNum(n) {
  const v = n || 0;
  if (v >= 1e9) return (v / 1e9).toFixed(1).replace(/\.0$/, '') + 'b';
  if (v >= 1e6) return (v / 1e6).toFixed(1).replace(/\.0$/, '') + 'm';
  if (v >= 1e3) return (v / 1e3).toFixed(1).replace(/\.0$/, '') + 'k';
  return String(v);
}

function formatVoteCount(n) {
  const v = n || 0;
  if (v >= 1e9) return (v / 1e9).toFixed(1).replace(/\.0$/, '') + 'M';
  if (v >= 1e6) return (v / 1e6).toFixed(1).replace(/\.0$/, '') + 'jt';
  if (v >= 1e3) return (v / 1e3).toFixed(1).replace(/\.0$/, '') + 'rb';
  return String(v);
}

function getFireColor(votes) {
  const v = votes || 0;
  if (v >= 1000) return '#B366FF';
  if (v >= 500) return '#60A5FA';
  if (v >= 1) return '#FF6B35';
  return '#71717A';
}

function formatLinkDisplay(url) {
  if (!url) return '';
  return url.replace(/^https?:\/\//i, '').replace(/\/$/, '');
}

function getSocialUrl(social) {
  if (!social || !social.username) return null;
  const raw = social.username.trim();
  if (!raw) return null;
  if (/^https?:\/\//i.test(raw)) return raw;
  const username = raw.startsWith('@') ? raw.slice(1) : raw;
  const plat = SOCIAL_PLATFORMS.find((p) => p.key === social.platform);
  return plat ? plat.url(username) : null;
}

function fmtSize(bytes) {
  if (!bytes) return '';
  if (bytes < 1024) return bytes + 'B';
  if (bytes < 1048576) return (bytes / 1024).toFixed(1) + 'KB';
  return (bytes / 1048576).toFixed(1) + 'MB';
}

let _toastTimer = null;
function showGlobalToast(msg) {
  let el = document.getElementById('zf-global-toast');
  if (!el) {
    el = document.createElement('div');
    el.id = 'zf-global-toast';
    el.className = 'global-toast';
    document.body.appendChild(el);
  }
  el.textContent = msg;
  el.style.display = 'block';
  if (_toastTimer) clearTimeout(_toastTimer);
  _toastTimer = setTimeout(() => {
    el.style.display = 'none';
  }, 2400);
}

// Safely defined so RequestScreen never throws ReferenceError
function notifyAdmin(title, body) {
  // No external push service configured; local log only
  if (typeof console !== 'undefined' && console.info) {
    console.info('[NotifyAdmin]', title, body);
  }
}

function shareContent(item) {
  const url = item.url && item.url !== '#' ? item.url : window.location.href;
  function copyFallback() {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(url)
        .then(() => showGlobalToast('Link disalin ke clipboard'))
        .catch(() => legacyCopy(url));
    } else {
      legacyCopy(url);
    }
  }
  function legacyCopy(text) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      showGlobalToast('Link disalin ke clipboard');
    } catch {
      showGlobalToast('Gagal menyalin link');
    }
  }
  if (navigator.share) {
    navigator.share({ title: item.name, url }).catch((err) => {
      if (err && err.name === 'AbortError') return;
      copyFallback();
    });
  } else {
    copyFallback();
  }
}

function compressImage(file, maxPx = 720, quality = 0.8) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      let w = img.width;
      let h = img.height;
      if (w > maxPx || h > maxPx) {
        if (w > h) {
          h = Math.round((h * maxPx) / w);
          w = maxPx;
        } else {
          w = Math.round((w * maxPx) / h);
          h = maxPx;
        }
      }
      const canvas = document.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      canvas.getContext('2d').drawImage(img, 0, 0, w, h);
      canvas.toBlob(
        (blob) => (blob ? resolve(blob) : reject(new Error('compress failed'))),
        'image/jpeg',
        quality
      );
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('load failed'));
    };
    img.src = url;
  });
}

const VaultStorage = {
  async upload(fileId, blob, fileName, onProgress) {
    return uploadViaBackend({
      target: 'cloudinary',
      fileOrBlob: blob,
      fileName: fileName || fileId,
      fileId,
      onProgress,
    });
  },
  async delete() {},
  async deleteMany() {},
};

// ==================== APP CONTEXT ====================
const AppCtx = createContext();
const useApp = () => useContext(AppCtx);

function AppProvider({ children }) {
  const [currentUser, setCurrentUser] = useState(() => {
    try {
      if (sessionStorage.getItem('zf_visitor_session') === '1') {
        return { role: 'visitor', username: 'pengunjung' };
      }
    } catch {}
    return null;
  });
  const [authReady, setAuthReady] = useState(false);
  const [userProfile, setUserProfile] = useState(null);
  const [content, setContent] = useState([]);
  const [contentLoading, setContentLoading] = useState(true);
  const [users, setUsers] = useState([]);
  const [authPrompt, setAuthPrompt] = useState({ open: false });
  const [loginInitialMode, setLoginInitialMode] = useState('user');
  const [justRegistered, setJustRegistered] = useState(false);
  const [verificationDismissedSession, setVerificationDismissedSession] = useState(false);
  const [visitorBannerDismissed, setVisitorBannerDismissed] = useState(false);
  const failedAttemptsRef = useRef({ count: 0, cooldownUntil: 0 });

  const DEFAULT_PROFILE = {
    name: 'ZFirr',
    bio: 'Kunjungi media sosial saya lainnya',
    bioLink: '',
    photo: 'https://ibb.co.com/QjCD2sTj',
    tiktok: 'https://tiktok.com/@zfrmnx',
    youtube: 'https://youtube.com/@zfrmnx',
    instagram: 'https://instagram.com/zfirmandani_mc',
    saweria: 'https://saweria.co/frmnzx',
  };

  const [adminProfile, setAdminP] = useState(() => Storage.get('zf_admin_profile', DEFAULT_PROFILE));
  const [adminSlots, setAdminSlots] = useState(() => Storage.get('zf_admin_slots', []));
  const [readIds, setReadIds] = useState(() => new Set(Storage.get('zf_read', [])));
  const [activeTab, setActiveTab] = useState('home');
  const [showVault, setShowVault] = useState(false);
  const [viewMode, setViewMode] = useState(() => Storage.get('zf_view_mode', 'grid'));

  const [ratings, setRatings] = useState({});
  const [myRatings, setMyRatings] = useState(() => Storage.get('zf_my_ratings', {}));
  const [dlCounts, setDlCounts] = useState({});
  const [popup, setPopup] = useState(null);
  const [editingItem, setEditingItem] = useState(null);

  // PWA Install & Update state
  const [installPrompt, setInstallPrompt] = useState(null);
  const [swUpdateReg, setSwUpdateReg] = useState(null);

  useEffect(() => {
    const onBeforeInstall = (e) => {
      e.preventDefault();
      setInstallPrompt(e);
    };
    const onAppInstalled = () => {
      setInstallPrompt(null);
      showGlobalToast('ZF Collection berhasil diinstal!');
    };
    const onSwUpdate = (e) => {
      if (e.detail) setSwUpdateReg(e.detail);
    };
    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    window.addEventListener('appinstalled', onAppInstalled);
    window.addEventListener('zf-sw-update', onSwUpdate);
    return () => {
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onAppInstalled);
      window.removeEventListener('zf-sw-update', onSwUpdate);
    };
  }, []);

  async function triggerInstallPwa() {
    if (!installPrompt) return false;
    installPrompt.prompt();
    const res = await installPrompt.userChoice;
    if (res && res.outcome === 'accepted') setInstallPrompt(null);
    return true;
  }

  function applySwUpdate() {
    if (swUpdateReg && swUpdateReg.waiting) {
      swUpdateReg.waiting.postMessage({ type: 'SKIP_WAITING' });
    } else {
      window.location.reload();
    }
  }

  useEffect(() => { Storage.set('zf_view_mode', viewMode); }, [viewMode]);
  useEffect(() => { Storage.set('zf_my_ratings', myRatings); }, [myRatings]);
  useEffect(() => { Storage.set('zf_admin_profile', adminProfile); }, [adminProfile]);
  useEffect(() => { Storage.set('zf_read', [...readIds]); }, [readIds]);

  const isAdmin = currentUser?.role === 'admin';
  const isOwner = isAdmin && currentUser?.isOwner === true;
  const isVisitor = currentUser?.role === 'visitor';

  // Firebase Auth Session Sync (Single Source of Truth)
  useEffect(() => {
    const auth = window.__auth;
    const db = window.__db;
    if (!auth) {
      setAuthReady(true);
      return;
    }
    const unsub = auth.onAuthStateChanged(async (fbUser) => {
      if (!fbUser) {
        setUserProfile(null);
        setCurrentUser((prev) => {
          try {
            if (sessionStorage.getItem('zf_visitor_session') === '1') {
              return { role: 'visitor', username: 'pengunjung' };
            }
          } catch {}
          return prev && prev.role === 'visitor' ? prev : null;
        });
        setAuthReady(true);
        return;
      }
      if (fbUser.isAnonymous) {
        await auth.signOut().catch(() => {});
        setCurrentUser(null);
        setAuthReady(true);
        return;
      }
      try { sessionStorage.removeItem('zf_visitor_session'); } catch {}
      let isAdminClaim = false;
      let isOwnerClaim = false;
      try {
        const tokenRes = await fbUser.getIdTokenResult();
        if (tokenRes && tokenRes.claims && tokenRes.claims.admin === true) {
          isAdminClaim = true;
          isOwnerClaim = tokenRes.claims.owner === true;
        }
      } catch {}
      if (!isAdminClaim && db) {
        try {
          const adminDoc = await db.collection('admins').doc(fbUser.uid).get();
          if (adminDoc.exists && adminDoc.data().role === 'admin') {
            isAdminClaim = true;
            isOwnerClaim = adminDoc.data().isOwner === true;
          }
        } catch {}
      }
      if (isAdminClaim) {
        setCurrentUser({
          role: 'admin',
          uid: fbUser.uid,
          username: 'admin',
          email: fbUser.email || '',
          isOwner: isOwnerClaim,
          emailVerified: fbUser.emailVerified === true,
        });
        setAuthReady(true);
        return;
      }
      let prof = null;
      if (db) {
        try {
          const uSnap = await db.collection('users').doc(fbUser.uid).get();
          if (uSnap.exists) prof = { id: uSnap.id, ...uSnap.data() };
        } catch {}
      }
      setUserProfile(prof);
      setCurrentUser({
        role: 'user',
        uid: fbUser.uid,
        username: (prof && prof.username) || (fbUser.email ? fbUser.email.split('@')[0] : 'user'),
        email: fbUser.email || '',
        emailVerified: fbUser.emailVerified === true,
      });
      setAuthReady(true);
    });
    return () => unsub();
  }, []);

  // Listen to current user's own profile (UID-based)
  useEffect(() => {
    const db = window.__db;
    if (!db || !currentUser || currentUser.role !== 'user' || !currentUser.uid) return;
    const unsub = db.collection('users').doc(currentUser.uid).onSnapshot(
      (snap) => {
        if (snap.exists) {
          const data = { id: snap.id, ...snap.data() };
          setUserProfile(data);
          setCurrentUser((prev) => prev && prev.uid === snap.id ? { ...prev, username: data.username || prev.username } : prev);
        }
      },
      (err) => console.error('[Firebase] profile error:', err.message)
    );
    return () => unsub();
  }, [currentUser?.uid, currentUser?.role]);

  // Admin-only user list listener
  useEffect(() => {
    const db = window.__db;
    if (!db || !isAdmin) {
      setUsers([]);
      return;
    }
    const unsub = db.collection('users').onSnapshot(
      (snap) => setUsers(snap.docs.map((d) => ({ id: d.id, ...d.data() }))),
      (err) => console.error('[Firebase] users error:', err.message)
    );
    return () => unsub();
  }, [isAdmin]);

  // Firebase Listeners
  useEffect(() => {
    const db = window.__db;
    if (!db) {
      setContent(DEMO_CONTENT);
      setContentLoading(false);
      return;
    }

    const unsubContent = db.collection('content').orderBy('uploadedAt', 'desc').onSnapshot(
      (snapshot) => {
        if (snapshot.empty) {
          setContent(DEMO_CONTENT);
        } else {
          setContent(snapshot.docs.map((doc) => ({ id: doc.id, ...doc.data() })));
        }
        setContentLoading(false);
      },
      (err) => {
        console.error('[Firebase] content error:', err.message);
        setContent(DEMO_CONTENT);
        setContentLoading(false);
      }
    );

    const unsubProfile = db.collection('profile').doc('admin').onSnapshot(
      async (docSnap) => {
        if (docSnap.exists) {
          const data = docSnap.data();
          setAdminP(data);
          Storage.set('zf_admin_profile', data);
        } else {
          try { await db.collection('profile').doc('admin').set(DEFAULT_PROFILE); } catch {}
        }
      },
      () => {}
    );

    const unsubSlots = db.collection('profile').doc('adminSlots').onSnapshot(
      (snap) => {
        const slots = snap.exists ? snap.data().slots || [] : [];
        setAdminSlots(slots);
        Storage.set('zf_admin_slots', slots);
      },
      () => {}
    );

    db.collection('ratings').get().then((snap) => {
      const obj = {};
      snap.docs.forEach((d) => { obj[d.id] = d.data(); });
      setRatings(obj);
    }).catch(() => {});

    db.collection('dlcounts').get().then((snap) => {
      const obj = {};
      snap.docs.forEach((d) => { obj[d.id] = d.data().count || 0; });
      setDlCounts(obj);
    }).catch(() => {});

    return () => {
      unsubContent();
      unsubProfile();
      unsubSlots();
    };
  }, []);

  async function submitRating(itemId, star) {
    if (!requireVerifiedAccount()) return;
    if (isAdmin) return;
    const prev = myRatings[itemId];
    if (star === 0 && !prev) return;
    const prevRatings = ratings[itemId] || { total: 0, count: 0 };

    if (star === 0) {
      setMyRatings((p) => { const n = { ...p }; delete n[itemId]; return n; });
      setRatings((p) => {
        const r = p[itemId] || { total: 0, count: 0 };
        return { ...p, [itemId]: { total: Math.max(0, r.total - prev), count: Math.max(0, r.count - 1) } };
      });
    } else {
      setMyRatings((p) => ({ ...p, [itemId]: star }));
      setRatings((p) => {
        const r = p[itemId] || { total: 0, count: 0 };
        return { ...p, [itemId]: { total: r.total - (prev || 0) + star, count: prev ? r.count : r.count + 1 } };
      });
    }

    try {
      const token = await getAuthToken();
      if (!token) throw new Error('Token tidak tersedia');
      const res = await fetch('/.netlify/functions/submit-rating', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
        body: JSON.stringify({ itemId, star }),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(json.error || 'Gagal menyimpan rating');
      if (typeof json.total === 'number' && typeof json.count === 'number') {
        setRatings((p) => ({ ...p, [itemId]: { total: json.total, count: json.count } }));
      }
    } catch (err) {
      setMyRatings((p) => {
        const n = { ...p };
        if (prev) n[itemId] = prev; else delete n[itemId];
        return n;
      });
      setRatings((p) => ({ ...p, [itemId]: prevRatings }));
      showGlobalToast((err && err.message) || 'Gagal menyimpan rating', 'error');
    }
  }

  async function incrementDl(itemId) {
    setDlCounts((p) => ({ ...p, [itemId]: (p[itemId] || 0) + 1 }));
    try {
      const token = await getAuthToken();
      const headers = { 'Content-Type': 'application/json' };
      if (token) headers['Authorization'] = 'Bearer ' + token;
      await fetch('/.netlify/functions/track-download', {
        method: 'POST',
        headers,
        body: JSON.stringify({ itemId }),
      });
    } catch {}
  }

  function getAvgRating(itemId) {
    const r = ratings[itemId];
    if (!r || !r.count) return 0;
    return Math.round((r.total / r.count) * 10) / 10;
  }

  function getRatingCount(itemId) {
    const r = ratings[itemId];
    return r ? r.count || 0 : 0;
  }

  function checkRateLimit() {
    const now = Date.now();
    if (failedAttemptsRef.current.cooldownUntil > now) {
      const secs = Math.ceil((failedAttemptsRef.current.cooldownUntil - now) / 1000);
      return `Terlalu banyak percobaan gagal. Coba lagi dalam ${secs} detik.`;
    }
    return null;
  }

  function recordFailedAttempt() {
    failedAttemptsRef.current.count += 1;
    if (failedAttemptsRef.current.count >= 5) {
      failedAttemptsRef.current.cooldownUntil = Date.now() + 30000;
      failedAttemptsRef.current.count = 0;
    }
  }

  function resetFailedAttempts() {
    failedAttemptsRef.current = { count: 0, cooldownUntil: 0 };
  }

  function mapAuthError(err, fallbackMsg) {
    const code = err && err.code ? err.code : '';
    if (code === 'auth/wrong-password' || code === 'auth/invalid-credential' || code === 'auth/user-not-found') {
      return 'Email/username atau password salah';
    }
    if (code === 'auth/invalid-email') return 'Format email tidak valid';
    if (code === 'auth/email-already-in-use') return 'Email sudah terdaftar';
    if (code === 'auth/weak-password') return 'Password terlalu lemah (minimal 6 karakter)';
    if (code === 'auth/too-many-requests') return 'Terlalu banyak percobaan login. Coba lagi nanti.';
    if (code === 'auth/network-request-failed') return 'Koneksi internet bermasalah';
    if (code === 'auth/operation-not-allowed') return 'Metode Email/Password belum diaktifkan di Firebase Console';
    if (code === 'auth/requires-recent-login') return 'Sesi berakhir, silakan login kembali untuk tindakan ini';
    return fallbackMsg || (err && err.message) || 'Terjadi kesalahan autentikasi';
  }

  async function login(role, identifier, password) {
    const rateErr = checkRateLimit();
    if (rateErr) return rateErr;
    const auth = window.__auth;
    const db = window.__db;
    if (!auth) return 'Layanan Firebase Auth belum siap';

    if (role === 'admin') {
      const email = (identifier || '').trim().toLowerCase();
      const pwd = password || '';
      if (!email || !EMAIL_REGEX.test(email)) return 'Masukkan email admin yang valid';
      if (!pwd) return 'Password admin wajib diisi';
      try {
        const cred = await auth.signInWithEmailAndPassword(email, pwd);
        const fbUser = cred.user;
        let hasAdmin = false;
        let isOwnerFlag = false;
        try {
          const tokenRes = await fbUser.getIdTokenResult(true);
          if (tokenRes && tokenRes.claims && tokenRes.claims.admin === true) {
            hasAdmin = true;
            isOwnerFlag = tokenRes.claims.owner === true;
          }
        } catch {}
        if (!hasAdmin && db) {
          try {
            const adminDoc = await db.collection('admins').doc(fbUser.uid).get();
            if (adminDoc.exists && adminDoc.data().role === 'admin') {
              hasAdmin = true;
              isOwnerFlag = adminDoc.data().isOwner === true;
            }
          } catch {}
        }
        if (!hasAdmin) {
          await auth.signOut().catch(() => {});
          recordFailedAttempt();
          return 'Akun ini tidak memiliki hak akses admin';
        }
        resetFailedAttempts();
        try { sessionStorage.removeItem('zf_visitor_session'); } catch {}
        setCurrentUser({
          role: 'admin',
          uid: fbUser.uid,
          username: 'admin',
          email: fbUser.email || email,
          isOwner: isOwnerFlag,
          emailVerified: fbUser.emailVerified === true,
        });
        return null;
      } catch (err) {
        recordFailedAttempt();
        return mapAuthError(err, 'Email atau password salah');
      }
    }

    const rawId = (identifier || '').trim();
    const pwd = password || '';
    if (!rawId) return 'Masukkan username atau email';
    if (!pwd) return 'Password tidak boleh kosong';

    try {
      let cred;
      if (!rawId.includes('@')) {
        const norm = normalizeUsername(rawId);
        const res = await fetch('/.netlify/functions/login-username', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: norm, password: pwd }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.customToken) {
          recordFailedAttempt();
          return data.error || 'Email/username atau password salah';
        }
        cred = await auth.signInWithCustomToken(data.customToken);
      } else {
        cred = await auth.signInWithEmailAndPassword(rawId, pwd);
      }

      const fbUser = cred.user;
      resetFailedAttempts();
      try { sessionStorage.removeItem('zf_visitor_session'); } catch {}
      let prof = null;
      if (db) {
        try {
          const uSnap = await db.collection('users').doc(fbUser.uid).get();
          if (uSnap.exists) prof = { id: uSnap.id, ...uSnap.data() };
        } catch {}
      }
      setUserProfile(prof);
      setCurrentUser({
        role: 'user',
        uid: fbUser.uid,
        username: (prof && prof.username) || (fbUser.email ? fbUser.email.split('@')[0] : 'user'),
        email: fbUser.email || (rawId.includes('@') ? rawId : ''),
        emailVerified: fbUser.emailVerified === true,
      });
      return null;
    } catch (err) {
      recordFailedAttempt();
      return mapAuthError(err, 'Email/username atau password salah');
    }
  }

  async function registerUser({ username, email, password, confirmPassword, agreed }) {
    const rateErr = checkRateLimit();
    if (rateErr) return rateErr;
    const unameErr = validateUsernameInput(username);
    if (unameErr) return unameErr;
    const cleanEmail = (email || '').trim().toLowerCase();
    if (!EMAIL_REGEX.test(cleanEmail)) return 'Format email tidak valid';
    if (!password || password.length < 8) return 'Password minimal 8 karakter';
    if (password !== confirmPassword) return 'Konfirmasi password tidak cocok';
    if (!agreed) return 'Anda harus menyetujui Ketentuan Penggunaan';

    const auth = window.__auth;
    const db = window.__db;
    if (!auth || !db) return 'Layanan Firebase belum siap';

    const cleanUsername = username.trim();
    const norm = normalizeUsername(cleanUsername);

    try {
      const chkRes = await fetch('/.netlify/functions/check-username', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: norm }),
      });
      if (chkRes.ok) {
        const chkData = await chkRes.json().catch(() => ({}));
        if (chkData.available === false) {
          return 'Username sudah digunakan';
        }
      }
    } catch {}

    try {
      const regRes = await fetch('/.netlify/functions/register-user', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: cleanUsername, email: cleanEmail, password }),
      });
      const regData = await regRes.json().catch(() => ({}));
      if (!regRes.ok || !regData.customToken) {
        recordFailedAttempt();
        return regData.error || 'Gagal mendaftarkan akun';
      }

      const cred = await auth.signInWithCustomToken(regData.customToken);
      const fbUser = cred.user;
      await fbUser.sendEmailVerification().catch(() => {});
      try { sessionStorage.removeItem('zf_visitor_session'); } catch {}
      setJustRegistered(true);
      setVerificationDismissedSession(false);
      setCurrentUser({
        role: 'user',
        uid: fbUser.uid,
        username: cleanUsername,
        email: cleanEmail,
        emailVerified: false,
      });
      showGlobalToast('Pendaftaran berhasil! Silakan verifikasi email Anda.');
      return null;
    } catch (err) {
      recordFailedAttempt();
      return mapAuthError(err, 'Gagal mendaftarkan akun');
    }
  }

  async function resetPassword(email) {
    const cleanEmail = (email || '').trim().toLowerCase();
    if (!EMAIL_REGEX.test(cleanEmail)) return { ok: false, msg: 'Masukkan alamat email yang valid' };
    const auth = window.__auth;
    if (!auth) return { ok: false, msg: 'Layanan Firebase Auth belum siap' };
    try {
      await auth.sendPasswordResetEmail(cleanEmail);
      return { ok: true, msg: 'Jika email terdaftar, tautan reset password telah dikirim ke inbox Anda.' };
    } catch (err) {
      return { ok: false, msg: mapAuthError(err, 'Gagal mengirim email reset password') };
    }
  }

  function enterVisitorMode() {
    try { sessionStorage.setItem('zf_visitor_session', '1'); } catch {}
    setVisitorBannerDismissed(false);
    setCurrentUser({ role: 'visitor', username: 'pengunjung' });
    setActiveTab('home');
  }

  function logout() {
    try { sessionStorage.removeItem('zf_visitor_session'); } catch {}
    if (window.__auth) {
      window.__auth.signOut().catch(() => {});
    }
    setCurrentUser(null);
    setUserProfile(null);
    setJustRegistered(false);
    setVerificationDismissedSession(false);
    setActiveTab('home');
    setPopup(null);
    setShowVault(false);
  }

  async function sendVerificationEmail() {
    const auth = window.__auth;
    if (!auth || !auth.currentUser) return 'Sesi login tidak ditemukan';
    try {
      await auth.currentUser.sendEmailVerification();
      showGlobalToast('Email verifikasi terkirim! Periksa inbox atau folder spam.');
      return null;
    } catch (err) {
      return mapAuthError(err, 'Gagal mengirim email verifikasi');
    }
  }

  async function refreshVerificationStatus() {
    const auth = window.__auth;
    if (!auth || !auth.currentUser) return { verified: false, msg: 'Sesi login tidak ditemukan' };
    try {
      await auth.currentUser.reload();
      const verified = auth.currentUser.emailVerified === true;
      setCurrentUser((prev) => prev ? { ...prev, emailVerified: verified } : prev);
      if (verified) {
        showGlobalToast('Email Anda berhasil diverifikasi!');
        return { verified: true, msg: 'Email terverifikasi' };
      }
      return { verified: false, msg: 'Email belum terverifikasi. Silakan klik tautan di email Anda lalu periksa lagi.' };
    } catch (err) {
      return { verified: false, msg: mapAuthError(err, 'Gagal memeriksa status verifikasi') };
    }
  }

  async function dismissVerificationReminder(checked) {
    setVerificationDismissedSession(true);
    if (!checked || !currentUser || !currentUser.uid) return;
    const db = window.__db;
    if (!db) return;
    try {
      await db.collection('users').doc(currentUser.uid).update({
        verificationReminderDismissed: true,
        updatedAt: Date.now(),
      });
    } catch {
      showGlobalToast('Gagal menyimpan preferensi pengingat', 'error');
    }
  }

  async function changeUserEmail(currentPassword, newEmail) {
    const cleanNew = (newEmail || '').trim().toLowerCase();
    if (!EMAIL_REGEX.test(cleanNew)) return 'Format email baru tidak valid';
    const auth = window.__auth;
    const db = window.__db;
    if (!auth || !auth.currentUser) return 'Sesi tidak valid';
    try {
      const cred = firebase.auth.EmailAuthProvider.credential(auth.currentUser.email, currentPassword);
      await auth.currentUser.reauthenticateWithCredential(cred);
      await auth.currentUser.verifyBeforeUpdateEmail(cleanNew);
      if (db && userProfile) {
        await db.collection('users').doc(auth.currentUser.uid).update({ email: cleanNew, updatedAt: Date.now() }).catch(() => {});
      }
      showGlobalToast('Tautan konfirmasi perubahan email telah dikirim ke ' + cleanNew);
      return null;
    } catch (err) {
      return mapAuthError(err, 'Gagal mengubah email');
    }
  }

  async function changeUserPassword(currentPassword, newPassword) {
    if (!newPassword || newPassword.length < 8) return 'Password baru minimal 8 karakter';
    const auth = window.__auth;
    if (!auth || !auth.currentUser) return 'Sesi tidak valid';
    try {
      const cred = firebase.auth.EmailAuthProvider.credential(auth.currentUser.email, currentPassword);
      await auth.currentUser.reauthenticateWithCredential(cred);
      await auth.currentUser.updatePassword(newPassword);
      showGlobalToast('Password berhasil diperbarui');
      return null;
    } catch (err) {
      return mapAuthError(err, 'Gagal mengubah password');
    }
  }

  async function deleteOwnAccount(currentPassword) {
    const auth = window.__auth;
    const db = window.__db;
    if (!auth || !auth.currentUser) return 'Sesi tidak valid';
    const fbUser = auth.currentUser;
    try {
      const cred = firebase.auth.EmailAuthProvider.credential(fbUser.email, currentPassword);
      await fbUser.reauthenticateWithCredential(cred);
      const token = await fbUser.getIdToken(true);
      const delRes = await fetch('/.netlify/functions/delete-account', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
      });
      if (!delRes.ok) {
        const errData = await delRes.json().catch(() => ({}));
        throw new Error(errData.error || 'Gagal menghapus akun');
      }
      logout();
      showGlobalToast('Akun Anda telah dihapus secara permanen');
      return null;
    } catch (err) {
      return mapAuthError(err, 'Gagal menghapus akun');
    }
  }

  function requireAccount() {
    if (!currentUser || currentUser.role === 'visitor') {
      setAuthPrompt({ open: true });
      return false;
    }
    return true;
  }

  function requireVerifiedAccount() {
    if (!requireAccount()) return false;
    if (currentUser.role === 'user' && !currentUser.emailVerified) {
      showGlobalToast('Verifikasi email Anda terlebih dahulu untuk menggunakan fitur ini');
      return false;
    }
    return true;
  }

  const isWishlisted = useCallback(
    (id) => {
      if (!currentUser || isAdmin || isVisitor) return false;
      return ((userProfile && userProfile.wishlist) || []).includes(id);
    },
    [currentUser, isAdmin, isVisitor, userProfile]
  );

  async function toggleWishlist(id) {
    if (!requireAccount()) return;
    if (isAdmin) return;
    const uid = currentUser.uid;
    const wl = (userProfile && userProfile.wishlist) || [];
    const newWl = wl.includes(id) ? wl.filter((i) => i !== id) : [...wl, id];

    setUserProfile((prev) => ({ ...(prev || { uid, username: currentUser.username }), wishlist: newWl }));
    const db = window.__db;
    if (!db || !uid) return;
    try {
      await db.collection('users').doc(uid).update({ wishlist: newWl, updatedAt: Date.now() });
    } catch {
      showGlobalToast('Gagal menyinkronkan wishlist ke server', 'error');
    }
  }

  function getWishlistContent() {
    if (!currentUser || isAdmin || isVisitor) return [];
    return ((userProfile && userProfile.wishlist) || [])
      .map((id) => content.find((c) => c.id === id))
      .filter(Boolean);
  }

  async function addContent(item) {
    const id = Date.now().toString();
    const newItem = { ...item, id, uploadedAt: Date.now(), gradient: randGradient() };
    const db = window.__db;
    if (!db) {
      setContent((prev) => [newItem, ...prev]);
      return;
    }
    try {
      await db.collection('content').doc(id).set(newItem);
    } catch {
      setContent((prev) => [newItem, ...prev]);
    }
  }

  async function deleteContent(id) {
    const db = window.__db;
    if (db) {
      const affected = users.filter((u) => (u.wishlist || []).includes(id));
      if (affected.length > 0) {
        await Promise.all(
          affected.map((u) =>
            db.collection('users').doc(u.uid || u.id || u.username).update({ wishlist: (u.wishlist || []).filter((wid) => wid !== id) }).catch(() => {})
          )
        );
      }
    }
    setUsers((prev) => prev.map((u) => ({ ...u, wishlist: (u.wishlist || []).filter((wid) => wid !== id) })));
    if (!db) {
      setContent((prev) => prev.filter((c) => c.id !== id));
      return;
    }
    try {
      await db.collection('content').doc(id).delete();
    } catch {
      setContent((prev) => prev.filter((c) => c.id !== id));
    }
  }

  async function updateContent(id, updates) {
    const db = window.__db;
    if (!db) {
      setContent((prev) => prev.map((c) => (c.id === id ? { ...c, ...updates } : c)));
      return;
    }
    try {
      await db.collection('content').doc(id).update(updates);
    } catch {
      setContent((prev) => prev.map((c) => (c.id === id ? { ...c, ...updates } : c)));
    }
  }

  async function updateAdminProfile(updates) {
    const newProfile = { ...adminProfile, ...updates };
    const db = window.__db;
    if (!db) {
      setAdminP(newProfile);
      return;
    }
    try {
      await db.collection('profile').doc('admin').set(newProfile);
    } catch {
      setAdminP(newProfile);
    }
  }

  async function saveAdminSlots(slots) {
    setAdminSlots(slots);
    Storage.set('zf_admin_slots', slots);
    const db = window.__db;
    if (!db) return;
    try {
      await db.collection('profile').doc('adminSlots').set({ slots });
    } catch {
      showGlobalToast('Gagal menyimpan slot admin', 'error');
    }
  }

  const notifications = useMemo(() => [...content].sort((a, b) => b.uploadedAt - a.uploadedAt).slice(0, 15), [content]);
  const unreadCount = useMemo(() => notifications.filter((n) => !readIds.has(n.id)).length, [notifications, readIds]);
  function markAllRead() {
    setReadIds(new Set(notifications.map((n) => n.id)));
  }

  return React.createElement(
    AppCtx.Provider,
    {
      value: {
        currentUser, authReady, userProfile, isAdmin, isOwner, isVisitor, users,
        activeTab, setActiveTab,
        showVault, setShowVault,
        viewMode, setViewMode,
        ratings, setRatings, myRatings, submitRating,
        dlCounts, setDlCounts, incrementDl, getAvgRating, getRatingCount,
        popup, setPopup,
        editingItem, setEditingItem,
        content, contentLoading, addContent, deleteContent, updateContent,
        adminProfile, updateAdminProfile,
        adminSlots, saveAdminSlots,
        login, registerUser, resetPassword, enterVisitorMode, logout,
        sendVerificationEmail, refreshVerificationStatus, dismissVerificationReminder,
        changeUserEmail, changeUserPassword, deleteOwnAccount,
        authPrompt, setAuthPrompt, loginInitialMode, setLoginInitialMode,
        justRegistered, verificationDismissedSession,
        visitorBannerDismissed, setVisitorBannerDismissed,
        requireAccount, requireVerifiedAccount,
        isWishlisted, toggleWishlist, getWishlistContent,
        notifications, unreadCount, markAllRead,
        installPrompt, triggerInstallPwa,
        swUpdateReg, applySwUpdate,
      },
    },
    children
  );
}

// ==================== SPLASH SCREEN ====================
function SplashScreen({ onDone }) {
  const [out, setOut] = useState(false);
  useEffect(() => {
    const t1 = setTimeout(() => setOut(true), 750);
    const t2 = setTimeout(() => onDone(), 950);
    return () => { clearTimeout(t1); clearTimeout(t2); };
  }, []);
  return React.createElement('div', { className: 'splash-screen' + (out ? ' out' : '') },
    React.createElement('img', { className: 'splash-icon', src: './icon-192.png', alt: 'ZF Collection', onError: (e) => { e.currentTarget.onerror = null; e.currentTarget.src = './icon.png'; } }),
    React.createElement('div', { className: 'splash-title' }, 'ZF COLLECTION'),
    React.createElement('div', { className: 'splash-sub' }, 'Minecraft Assets & Templates'),
    React.createElement('div', { className: 'splash-loader' },
      React.createElement('div', { className: 'splash-loader-bar', style: { width: out ? '100%' : '65%' } })
    )
  );
}

// ==================== STAR RATING ====================
function StarRating({ value, onChange, readonly }) {
  const [hover, setHover] = useState(0);
  const [localVal, setLocalVal] = useState(value);
  useEffect(() => { setLocalVal(value); }, [value]);
  const display = localVal === 0 ? hover : hover || localVal;

  return React.createElement('div', { style: { display: 'inline-flex', gap: 4, alignItems: 'center' } },
    [1, 2, 3, 4, 5].map((i) =>
      React.createElement('button', {
        key: i,
        type: 'button',
        style: { padding: 2, cursor: readonly ? 'default' : 'pointer', color: display >= i ? '#F59E0B' : 'var(--text-muted)' },
        onClick: () => {
          if (readonly) return;
          const nv = localVal === i ? 0 : i;
          setLocalVal(nv);
          if (nv === 0) setHover(0);
          onChange && onChange(nv);
        },
        onMouseEnter: () => !readonly && setHover(i),
        onMouseLeave: () => !readonly && setHover(0),
      }, React.createElement(Icon, { name: 'star', size: 17, fill: display >= i ? '#F59E0B' : 'none' }))
    )
  );
}

// ==================== DROPDOWN HELPERS ====================
function TypeCategoryDropdown({ label, value, options, colors, isOpen, onToggle, onSelect, placeholder }) {
  const [customMode, setCustomMode] = useState(false);
  const [customVal, setCustomVal] = useState('');
  const customInputRef = useRef();
  const triggerRef = useRef();
  const [menuPos, setMenuPos] = useState(null);

  useEffect(() => { if (customMode && customInputRef.current) customInputRef.current.focus(); }, [customMode]);
  useEffect(() => { if (!isOpen) { setCustomMode(false); setCustomVal(''); } }, [isOpen]);

  useEffect(() => {
    if (!isOpen || !triggerRef.current) { setMenuPos(null); return; }
    function updatePos() {
      if (!triggerRef.current) return;
      const r = triggerRef.current.getBoundingClientRect();
      setMenuPos({ left: r.left, width: r.width, bottom: window.innerHeight - r.top + 6 });
    }
    updatePos();
    window.addEventListener('resize', updatePos);
    window.addEventListener('scroll', updatePos, true);
    return () => {
      window.removeEventListener('resize', updatePos);
      window.removeEventListener('scroll', updatePos, true);
    };
  }, [isOpen]);

  function confirmCustom() {
    const v = customVal.trim();
    if (!v) return;
    onSelect(v);
    setCustomMode(false);
    setCustomVal('');
  }

  const menu = React.createElement('div', {
    className: 'dropdown-menu type-dropdown-portal',
    style: { left: (menuPos ? menuPos.left : 0) + 'px', bottom: (menuPos ? menuPos.bottom : 0) + 'px', width: (menuPos ? menuPos.width : 160) + 'px' },
  },
    !customMode && options.map((o) =>
      React.createElement('button', {
        key: o,
        type: 'button',
        className: 'dropdown-item' + (value === o ? ' sel' : ''),
        style: { color: (colors && colors[o]) || 'var(--text)' },
        onClick: () => onSelect(o),
      }, o)
    ),
    !customMode && React.createElement('button', {
      type: 'button',
      className: 'dropdown-item',
      style: { borderTop: '1px solid var(--border)', color: 'var(--text-2)' },
      onClick: () => setCustomMode(true),
    }, React.createElement(Icon, { name: 'plus', size: 14 }), ' Custom...'),
    customMode && React.createElement('div', { style: { display: 'flex', gap: 6, padding: 8 } },
      React.createElement('input', {
        ref: customInputRef,
        className: 'field-input',
        style: { height: 34, fontSize: 12 },
        placeholder: 'Ketik ' + label.toLowerCase(),
        value: customVal,
        onChange: (e) => setCustomVal(e.target.value),
        onKeyDown: (e) => { if (e.key === 'Enter') confirmCustom(); },
      }),
      React.createElement('button', {
        type: 'button',
        className: 'btn btn-primary',
        style: { height: 34, padding: '0 10px' },
        onClick: confirmCustom,
      }, React.createElement(Icon, { name: 'check', size: 14 }))
    )
  );

  return React.createElement(React.Fragment, null,
    React.createElement('div', { className: 'type-selector', style: { flex: 1 } },
      React.createElement('span', { className: 'field-label' }, label),
      React.createElement('button', {
        type: 'button',
        ref: triggerRef,
        className: 'field-input',
        style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', cursor: 'pointer', fontWeight: 600 },
        onClick: onToggle,
      },
        React.createElement('span', { style: { color: (colors && colors[value]) || 'var(--text)' } }, value || placeholder),
        React.createElement(Icon, { name: isOpen ? 'chevronUp' : 'chevronDown', size: 14 })
      )
    ),
    isOpen && menuPos && ReactDOM.createPortal(menu, document.body)
  );
}

function SocialPlatformDropdown({ platform, customIconData, isOpen, onToggle, onSelectPlatform, onOpenCustomIcon }) {
  const triggerRef = useRef();
  const [menuPos, setMenuPos] = useState(null);

  useEffect(() => {
    if (!isOpen || !triggerRef.current) { setMenuPos(null); return; }
    function updatePos() {
      if (!triggerRef.current) return;
      const r = triggerRef.current.getBoundingClientRect();
      setMenuPos({ left: r.left, bottom: window.innerHeight - r.top + 6 });
    }
    updatePos();
    window.addEventListener('resize', updatePos);
    window.addEventListener('scroll', updatePos, true);
    return () => {
      window.removeEventListener('resize', updatePos);
      window.removeEventListener('scroll', updatePos, true);
    };
  }, [isOpen]);

  const plat = SOCIAL_PLATFORMS.find((p) => p.key === platform) || SOCIAL_PLATFORMS[0];
  const menu = React.createElement('div', {
    className: 'dropdown-menu social-platform-dropdown-portal',
    style: { left: (menuPos ? menuPos.left : 0) + 'px', bottom: (menuPos ? menuPos.bottom : 0) + 'px', minWidth: 165 },
  },
    SOCIAL_PLATFORMS.map((p) =>
      React.createElement('button', {
        key: p.key,
        type: 'button',
        className: 'dropdown-item' + (platform === p.key && !customIconData ? ' sel' : ''),
        onClick: () => onSelectPlatform(p.key),
      },
        React.createElement('img', { src: p.img, alt: p.key, style: { width: 18, height: 18, objectFit: 'contain' } }),
        React.createElement('span', null, p.key)
      )
    ),
    React.createElement('button', {
      type: 'button',
      className: 'dropdown-item' + (customIconData ? ' sel' : ''),
      style: { borderTop: '1px solid var(--border)' },
      onClick: onOpenCustomIcon,
    }, React.createElement(Icon, { name: 'image', size: 15, color: 'var(--accent)' }), React.createElement('span', null, 'Custom Ikon'))
  );

  return React.createElement(React.Fragment, null,
    React.createElement('div', { className: 'social-platform-wrap' },
      React.createElement('button', {
        type: 'button',
        ref: triggerRef,
        className: 'field-input',
        style: { display: 'inline-flex', alignItems: 'center', gap: 7, width: 'auto', cursor: 'pointer', fontWeight: 600 },
        onClick: onToggle,
      },
        React.createElement('img', { src: customIconData || plat.img, alt: plat.key, style: { width: 18, height: 18, objectFit: 'contain', borderRadius: 4 } }),
        React.createElement('span', null, plat.key),
        React.createElement(Icon, { name: isOpen ? 'chevronUp' : 'chevronDown', size: 13 })
      )
    ),
    isOpen && menuPos && ReactDOM.createPortal(menu, document.body)
  );
}

// ==================== CUSTOM ICON PICKER ====================
function CustomIconPicker({ onSelect, onClose }) {
  const [tab, setTab] = useState('url');
  const [urlInput, setUrlInput] = useState('');
  const [previewSrc, setPreviewSrc] = useState('');
  const [previewErr, setPreviewErr] = useState(false);
  const fileRef = useRef();

  function handleFileSelect(e) {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (ev) => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        const MAX = 64;
        let w = img.width, h = img.height;
        if (w > h) { h = Math.round((h * MAX) / w); w = MAX; }
        else { w = Math.round((w * MAX) / h); h = MAX; }
        canvas.width = w; canvas.height = h;
        canvas.getContext('2d').drawImage(img, 0, 0, w, h);
        setPreviewSrc(canvas.toDataURL('image/png', 0.9));
        setPreviewErr(false);
      };
      img.src = ev.target.result;
    };
    reader.readAsDataURL(file);
  }

  return React.createElement('div', { className: 'modal-overlay', style: { zIndex: 300, alignItems: 'center', padding: 16 }, onClick: onClose },
    React.createElement('div', { className: 'surface-card', style: { width: '100%', maxWidth: 380, margin: 0 }, onClick: (e) => e.stopPropagation() },
      React.createElement('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' } },
        React.createElement('strong', { style: { fontSize: 15 } }, 'Custom Ikon Platform'),
        React.createElement('button', { type: 'button', className: 'icon-btn', onClick: onClose }, React.createElement(Icon, { name: 'x', size: 16 }))
      ),
      React.createElement('div', { style: { display: 'flex', gap: 8 } },
        React.createElement('button', { type: 'button', className: 'chip' + (tab === 'url' ? ' active' : ''), style: { flex: 1, justifyContent: 'center' }, onClick: () => { setTab('url'); setPreviewSrc(''); setPreviewErr(false); } }, 'URL'),
        React.createElement('button', { type: 'button', className: 'chip' + (tab === 'gallery' ? ' active' : ''), style: { flex: 1, justifyContent: 'center' }, onClick: () => { setTab('gallery'); setPreviewSrc(''); setPreviewErr(false); } }, 'Galeri')
      ),
      tab === 'url'
        ? React.createElement('div', { style: { display: 'flex', gap: 8 } },
            React.createElement('input', {
              className: 'field-input',
              placeholder: 'https://... URL ikon',
              value: urlInput,
              onChange: (e) => { setUrlInput(e.target.value); setPreviewErr(false); },
              onKeyDown: (e) => e.key === 'Enter' && setPreviewSrc(urlInput.trim()),
            }),
            React.createElement('button', { type: 'button', className: 'btn btn-secondary', onClick: () => setPreviewSrc(urlInput.trim()) }, React.createElement(Icon, { name: 'eye', size: 16 }))
          )
        : React.createElement(React.Fragment, null,
            React.createElement('input', { ref: fileRef, type: 'file', accept: 'image/*', style: { display: 'none' }, onChange: handleFileSelect }),
            React.createElement('button', { type: 'button', className: 'btn btn-secondary', onClick: () => fileRef.current && fileRef.current.click() },
              React.createElement(Icon, { name: 'folder', size: 16 }), ' Pilih dari Galeri'
            )
          ),
      previewSrc && React.createElement('div', { style: { display: 'flex', alignItems: 'center', gap: 10, padding: 10, background: 'var(--bg-2)', borderRadius: 'var(--r-sm)' } },
        React.createElement('img', { src: previewSrc, alt: 'preview', style: { width: 32, height: 32, objectFit: 'contain', borderRadius: 6 }, onError: () => setPreviewErr(true) }),
        React.createElement('span', { style: { fontSize: 12, color: previewErr ? 'var(--danger)' : 'var(--success)' } }, previewErr ? 'Gagal memuat gambar' : 'Preview siap digunakan')
      ),
      React.createElement('div', { style: { display: 'flex', gap: 8 } },
        React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1 }, onClick: onClose }, 'Batal'),
        React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { flex: 1 }, disabled: !previewSrc || previewErr, onClick: () => onSelect(previewSrc) }, 'Gunakan')
      )
    )
  );
}

// ==================== LOGIN REQUIRED MODAL & EMAIL VERIFICATION CARD ====================
function LoginRequiredModal() {
  const { authPrompt, setAuthPrompt, logout, setLoginInitialMode } = useApp();
  useModalLock(Boolean(authPrompt && authPrompt.open), () => setAuthPrompt({ open: false }));
  if (!authPrompt || !authPrompt.open) return null;

  return React.createElement('div', { className: 'modal-overlay', onClick: () => setAuthPrompt({ open: false }) },
    React.createElement('div', { className: 'modal-sheet', role: 'dialog', 'aria-modal': 'true', style: { maxWidth: 380 }, onClick: (e) => e.stopPropagation() },
      React.createElement('div', { className: 'modal-body', style: { padding: '22px 20px', gap: 14 } },
        React.createElement('div', { style: { display: 'flex', alignItems: 'center', gap: 10 } },
          React.createElement('div', { className: 'verify-card-icon' }, React.createElement(Icon, { name: 'lock', size: 18 })),
          React.createElement('h3', { style: { fontSize: 17, fontWeight: 800 } }, 'Login diperlukan')
        ),
        React.createElement('p', { style: { fontSize: 13, color: 'var(--text-2)', lineHeight: 1.55 } },
          'Fitur ini hanya tersedia untuk pengguna yang memiliki akun ZF Collection. Silakan login atau daftar terlebih dahulu untuk melanjutkan.'
        ),
        React.createElement('div', { style: { display: 'flex', flexDirection: 'column', gap: 8, marginTop: 4 } },
          React.createElement('button', {
            type: 'button',
            className: 'btn btn-primary',
            onClick: () => { setAuthPrompt({ open: false }); setLoginInitialMode('user'); logout(); },
          }, 'Login'),
          React.createElement('button', {
            type: 'button',
            className: 'btn btn-secondary',
            onClick: () => { setAuthPrompt({ open: false }); setLoginInitialMode('register'); logout(); },
          }, 'Daftar'),
          React.createElement('button', {
            type: 'button',
            className: 'btn',
            style: { color: 'var(--text-2)', background: 'transparent' },
            onClick: () => setAuthPrompt({ open: false }),
          }, 'Nanti saja')
        )
      )
    )
  );
}

function EmailVerificationCard() {
  const {
    currentUser, userProfile, isAdmin, isVisitor,
    sendVerificationEmail, refreshVerificationStatus, dismissVerificationReminder,
    verificationDismissedSession,
  } = useApp();
  const [sending, setSending] = useState(false);
  const [checking, setChecking] = useState(false);
  const [dontRemind, setDontRemind] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');

  if (!currentUser || isAdmin || isVisitor) return null;
  if (currentUser.emailVerified) return null;
  if (userProfile && userProfile.verificationReminderDismissed) return null;
  if (verificationDismissedSession) return null;

  async function handleSend() {
    if (sending) return;
    setSending(true);
    setStatusMsg('');
    try {
      const err = await sendVerificationEmail();
      if (err) setStatusMsg(err);
      else setStatusMsg('Email verifikasi terkirim. Periksa inbox atau folder spam Anda.');
    } finally {
      setSending(false);
    }
  }

  async function handleCheck() {
    if (checking) return;
    setChecking(true);
    setStatusMsg('');
    try {
      const res = await refreshVerificationStatus();
      if (!res.verified) setStatusMsg(res.msg);
    } finally {
      setChecking(false);
    }
  }

  return React.createElement('div', { className: 'verify-card' },
    React.createElement('div', { className: 'verify-card-head' },
      React.createElement('div', { className: 'verify-card-icon' }, React.createElement(Icon, { name: 'mail', size: 18 })),
      React.createElement('div', { style: { flex: 1 } },
        React.createElement('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 } },
          React.createElement('strong', { style: { fontSize: 14.5 } }, 'Verifikasi Akun Anda'),
          React.createElement('span', { className: 'badge-pill badge-pending' }, 'Belum Terverifikasi')
        ),
        React.createElement('p', { style: { fontSize: 12.5, color: 'var(--text-2)', marginTop: 4, lineHeight: 1.5 } },
          'Verifikasi alamat email untuk memastikan akun ZF Collection benar-benar milik Anda dan membantu menjaga keamanan akun.'
        ),
        React.createElement('p', { style: { fontSize: 12, color: 'var(--text)', marginTop: 6, fontWeight: 600 } },
          'Tujuan: ', maskEmail(currentUser.email)
        )
      )
    ),
    statusMsg && React.createElement('p', { style: { fontSize: 12, color: 'var(--accent)' } }, statusMsg),
    React.createElement('div', { className: 'verify-card-actions' },
      React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { flex: 1, minWidth: 150, height: 38, fontSize: 12.5 }, onClick: handleSend, disabled: sending },
        sending ? React.createElement(Icon, { name: 'loader', size: 15 }) : 'Kirim Email Verifikasi'
      ),
      React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1, minWidth: 120, height: 38, fontSize: 12.5 }, onClick: handleCheck, disabled: checking },
        checking ? React.createElement(Icon, { name: 'loader', size: 15 }) : 'Periksa Status'
      )
    ),
    React.createElement('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, paddingTop: 2 } },
      React.createElement('label', { className: 'verify-check-label' },
        React.createElement('input', {
          type: 'checkbox',
          checked: dontRemind,
          onChange: (e) => setDontRemind(e.target.checked),
        }),
        'Jangan ingatkan lagi'
      ),
      React.createElement('button', {
        type: 'button',
        className: 'login-link-btn',
        style: { color: 'var(--text-2)' },
        onClick: () => dismissVerificationReminder(dontRemind),
      }, 'Tutup')
    )
  );
}

// ==================== LOGIN SCREEN ====================
function LoginScreen() {
  const { login, registerUser, resetPassword, enterVisitorMode, loginInitialMode, installPrompt, triggerInstallPwa } = useApp();
  const [mode, setMode] = useState(loginInitialMode || 'user');
  const [userInput, setUserInput] = useState('');
  const [passInput, setPassInput] = useState('');
  const [showPass, setShowPass] = useState(false);

  const [regUsername, setRegUsername] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regPass, setRegPass] = useState('');
  const [regConfirm, setRegConfirm] = useState('');
  const [showRegPass, setShowRegPass] = useState(false);
  const [showRegConfirm, setShowRegConfirm] = useState(false);
  const [regAgreed, setRegAgreed] = useState(false);

  const [forgotEmail, setForgotEmail] = useState('');
  const [adminInput, setAdminInput] = useState('');
  const [adminPassInput, setAdminPassInput] = useState('');
  const [showAdminPass, setShowAdminPass] = useState(false);

  const [err, setErr] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [loading, setLoading] = useState(false);

  const strength = getPasswordStrength(regPass);

  function switchMode(next) {
    setMode(next);
    setErr('');
    setSuccessMsg('');
  }

  async function handleSubmit(e) {
    if (e) e.preventDefault();
    if (loading) return;
    setErr('');
    setSuccessMsg('');
    setLoading(true);
    try {
      if (mode === 'user') {
        const resErr = await login('user', userInput, passInput);
        if (resErr) setErr(resErr);
      } else if (mode === 'register') {
        const resErr = await registerUser({
          username: regUsername,
          email: regEmail,
          password: regPass,
          confirmPassword: regConfirm,
          agreed: regAgreed,
        });
        if (resErr) setErr(resErr);
      } else if (mode === 'forgot') {
        const res = await resetPassword(forgotEmail);
        if (res.ok) setSuccessMsg(res.msg);
        else setErr(res.msg);
      } else if (mode === 'admin') {
        const resErr = await login('admin', adminInput, adminPassInput);
        if (resErr) setErr(resErr);
      }
    } finally {
      setLoading(false);
    }
  }

  return React.createElement('div', { className: 'login-wrap' },
    React.createElement('form', { className: 'login-card', onSubmit: handleSubmit },
      React.createElement('div', { style: { display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 8, textAlign: 'center' } },
        React.createElement('img', { src: './icon-192.png', alt: 'ZF Collection', style: { width: 64, height: 64, borderRadius: 16, border: '1px solid var(--border-strong)' }, onError: (e) => { e.currentTarget.onerror = null; e.currentTarget.src = './icon.png'; } }),
        React.createElement('h1', { style: { fontSize: 20, fontWeight: 800 } }, 'ZF Collection'),
        React.createElement('p', { style: { fontSize: 12.5, color: 'var(--text-2)' } },
          mode === 'register'
            ? 'Buat akun baru untuk komentar, rating, dan wishlist'
            : mode === 'forgot'
              ? 'Reset password akun melalui email terdaftar'
              : 'Masuk untuk mengakses katalog aset Minecraft'
        )
      ),
      React.createElement('div', { className: 'tab-bar', style: { borderRadius: 'var(--r-sm)', overflow: 'hidden', border: '1px solid var(--border)' } },
        React.createElement('button', { type: 'button', className: 'tab-btn' + (mode === 'user' || mode === 'forgot' ? ' active' : ''), onClick: () => switchMode('user') }, 'User'),
        React.createElement('button', { type: 'button', className: 'tab-btn' + (mode === 'register' ? ' active' : ''), onClick: () => switchMode('register') }, 'Daftar'),
        React.createElement('button', { type: 'button', className: 'tab-btn' + (mode === 'admin' ? ' active' : ''), onClick: () => switchMode('admin') }, 'Admin')
      ),
      mode === 'user' && React.createElement(React.Fragment, null,
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Username atau Email'),
          React.createElement('input', {
            className: 'field-input',
            type: 'text',
            placeholder: 'Masukkan username atau email',
            value: userInput,
            autoComplete: 'username',
            autoCapitalize: 'none',
            onChange: (e) => { setUserInput(e.target.value); setErr(''); },
          })
        ),
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Password'),
          React.createElement('div', { style: { position: 'relative' } },
            React.createElement('input', {
              className: 'field-input',
              style: { paddingRight: 42 },
              type: showPass ? 'text' : 'password',
              placeholder: 'Masukkan password',
              value: passInput,
              autoComplete: 'current-password',
              onChange: (e) => { setPassInput(e.target.value); setErr(''); },
            }),
            React.createElement('button', {
              type: 'button',
              'aria-label': showPass ? 'Sembunyikan password' : 'Tampilkan password',
              onClick: () => setShowPass((p) => !p),
              style: { position: 'absolute', right: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-2)', padding: 4 },
            }, React.createElement(Icon, { name: showPass ? 'eyeOff' : 'eye', size: 17 }))
          )
        ),
        React.createElement('div', { className: 'login-links' },
          React.createElement('button', { type: 'button', className: 'login-link-btn', onClick: () => switchMode('forgot') }, 'Lupa password?'),
          React.createElement('button', { type: 'button', className: 'login-link-btn', onClick: () => switchMode('register') }, 'Belum punya akun? Daftar')
        )
      ),
      mode === 'register' && React.createElement(React.Fragment, null,
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Username'),
          React.createElement('input', {
            className: 'field-input',
            type: 'text',
            placeholder: 'Masukkan username unik (3-24 karakter)',
            value: regUsername,
            autoComplete: 'username',
            autoCapitalize: 'none',
            onChange: (e) => { setRegUsername(e.target.value); setErr(''); },
          })
        ),
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Email'),
          React.createElement('input', {
            className: 'field-input',
            type: 'email',
            placeholder: 'nama@email.com',
            value: regEmail,
            autoComplete: 'email',
            autoCapitalize: 'none',
            onChange: (e) => { setRegEmail(e.target.value); setErr(''); },
          })
        ),
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Password'),
          React.createElement('div', { style: { position: 'relative' } },
            React.createElement('input', {
              className: 'field-input',
              style: { paddingRight: 42 },
              type: showRegPass ? 'text' : 'password',
              placeholder: 'Minimal 8 karakter',
              value: regPass,
              autoComplete: 'new-password',
              onChange: (e) => { setRegPass(e.target.value); setErr(''); },
            }),
            React.createElement('button', {
              type: 'button',
              'aria-label': showRegPass ? 'Sembunyikan password' : 'Tampilkan password',
              onClick: () => setShowRegPass((p) => !p),
              style: { position: 'absolute', right: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-2)', padding: 4 },
            }, React.createElement(Icon, { name: showRegPass ? 'eyeOff' : 'eye', size: 17 }))
          ),
          regPass && React.createElement('div', { className: 'pw-strength' },
            React.createElement('div', { className: 'pw-strength-track' },
              React.createElement('div', { className: 'pw-strength-fill', style: { width: strength.pct + '%', backgroundColor: strength.color } })
            ),
            React.createElement('span', { style: { fontSize: 11, color: strength.color, fontWeight: 600 } }, 'Kekuatan password: ' + strength.label)
          )
        ),
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Konfirmasi Password'),
          React.createElement('div', { style: { position: 'relative' } },
            React.createElement('input', {
              className: 'field-input',
              style: { paddingRight: 42 },
              type: showRegConfirm ? 'text' : 'password',
              placeholder: 'Ulangi password',
              value: regConfirm,
              autoComplete: 'new-password',
              onChange: (e) => { setRegConfirm(e.target.value); setErr(''); },
            }),
            React.createElement('button', {
              type: 'button',
              'aria-label': showRegConfirm ? 'Sembunyikan konfirmasi password' : 'Tampilkan konfirmasi password',
              onClick: () => setShowRegConfirm((p) => !p),
              style: { position: 'absolute', right: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-2)', padding: 4 },
            }, React.createElement(Icon, { name: showRegConfirm ? 'eyeOff' : 'eye', size: 17 }))
          )
        ),
        React.createElement('label', { className: 'verify-check-label' },
          React.createElement('input', {
            type: 'checkbox',
            checked: regAgreed,
            onChange: (e) => { setRegAgreed(e.target.checked); setErr(''); },
          }),
          'Saya menyetujui Ketentuan Penggunaan ZF Collection'
        )
      ),
      mode === 'forgot' && React.createElement(React.Fragment, null,
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Email Akun'),
          React.createElement('input', {
            className: 'field-input',
            type: 'email',
            placeholder: 'Masukkan email terdaftar',
            value: forgotEmail,
            autoComplete: 'email',
            autoCapitalize: 'none',
            onChange: (e) => { setForgotEmail(e.target.value); setErr(''); setSuccessMsg(''); },
          })
        ),
        React.createElement('div', { className: 'login-links' },
          React.createElement('button', { type: 'button', className: 'login-link-btn', onClick: () => switchMode('user') }, 'Kembali ke Login')
        )
      ),
      mode === 'admin' && React.createElement(React.Fragment, null,
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Email Admin'),
          React.createElement('input', {
            className: 'field-input',
            type: 'email',
            placeholder: 'Masukkan email admin',
            value: adminInput,
            autoComplete: 'off',
            autoCapitalize: 'none',
            onChange: (e) => { setAdminInput(e.target.value); setErr(''); },
          })
        ),
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Password Admin'),
          React.createElement('div', { style: { position: 'relative' } },
            React.createElement('input', {
              className: 'field-input',
              style: { paddingRight: 42 },
              type: showAdminPass ? 'text' : 'password',
              placeholder: 'Masukkan password',
              value: adminPassInput,
              autoComplete: 'current-password',
              onChange: (e) => { setAdminPassInput(e.target.value); setErr(''); },
            }),
            React.createElement('button', {
              type: 'button',
              'aria-label': showAdminPass ? 'Sembunyikan password' : 'Tampilkan password',
              onClick: () => setShowAdminPass((p) => !p),
              style: { position: 'absolute', right: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-2)', padding: 4 },
            }, React.createElement(Icon, { name: showAdminPass ? 'eyeOff' : 'eye', size: 17 }))
          )
        )
      ),
      err && React.createElement('p', { className: 'field-err' }, err),
      successMsg && React.createElement('p', { style: { fontSize: 12.5, color: 'var(--success)', fontWeight: 600 } }, successMsg),
      React.createElement('button', { type: 'submit', className: 'btn btn-primary', style: { width: '100%' }, disabled: loading },
        loading
          ? React.createElement(Icon, { name: 'loader', size: 17 })
          : mode === 'register'
            ? 'Daftar Akun'
            : mode === 'forgot'
              ? 'Kirim Link Reset Password'
              : mode === 'admin'
                ? 'Masuk sebagai Admin'
                : 'Masuk'
      ),
      React.createElement('div', { className: 'login-divider' }, 'atau'),
      React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { width: '100%' }, onClick: enterVisitorMode, disabled: loading },
        React.createElement(Icon, { name: 'eye', size: 16 }), ' Masuk sebagai Pengunjung'
      ),
      installPrompt && React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { width: '100%' }, onClick: triggerInstallPwa },
        React.createElement(Icon, { name: 'smartphone', size: 16 }), ' Instal Aplikasi PWA'
      )
    )
  );
}

// ==================== BOTTOM NAV & DESKTOP SIDEBAR ====================
function BottomNav() {
  const { activeTab, setActiveTab, isAdmin, unreadCount, showVault, setShowVault, installPrompt, triggerInstallPwa } = useApp();
  const [prevTab, setPrevTab] = useState('home');
  const isUpload = activeTab === 'upload';

  const tabs = [
    { id: 'home', icon: 'home', label: 'Beranda' },
    { id: 'notif', icon: 'bell', label: 'Baru', badge: unreadCount },
    { id: 'wishlist', icon: 'heart', label: 'Wishlist' },
    { id: 'request', icon: 'inbox', label: 'Request' },
    { id: 'profile', icon: 'user', label: 'Info' },
  ];

  function handleNavClick(id) {
    setShowVault(false);
    setActiveTab(id);
  }

  function handleUploadToggle() {
    setShowVault(false);
    if (isUpload) {
      setActiveTab(prevTab);
    } else {
      setPrevTab(activeTab === 'upload' ? 'home' : activeTab);
      setActiveTab('upload');
    }
  }

  return React.createElement(React.Fragment, null,
    isAdmin && activeTab !== 'profile' && !showVault && React.createElement('button', {
      type: 'button',
      className: 'mobile-fab' + (isUpload ? ' is-cancel' : ''),
      onClick: handleUploadToggle,
      title: isUpload ? 'Batal Upload' : 'Upload Konten',
    }, React.createElement(Icon, { name: isUpload ? 'x' : 'plus', size: 22 })),

    React.createElement('nav', { className: 'bottom-nav', 'aria-label': 'Navigasi Utama' },
      React.createElement('div', { className: 'sidebar-brand' },
        React.createElement('img', { src: './icon-192.png', alt: 'ZF Collection', onError: (e) => { e.currentTarget.onerror = null; e.currentTarget.src = './icon.png'; } }),
        React.createElement('span', { className: 'sidebar-brand-title' }, 'ZF Collection')
      ),
      isAdmin && React.createElement('button', {
        type: 'button',
        className: 'sidebar-upload-btn' + (isUpload ? ' is-cancel' : ''),
        onClick: handleUploadToggle,
      },
        React.createElement(Icon, { name: isUpload ? 'x' : 'plus', size: 17 }),
        React.createElement('span', null, isUpload ? 'Batal Upload' : 'Upload Konten')
      ),
      React.createElement('div', { className: 'nav-items' },
        tabs.map((t) =>
          React.createElement('button', {
            key: t.id,
            type: 'button',
            className: 'nav-btn' + (activeTab === t.id && !showVault ? ' active' : ''),
            onClick: () => handleNavClick(t.id),
          },
            React.createElement('span', { className: 'nav-icon-pill' },
              React.createElement(Icon, { name: t.icon, size: 19 })
            ),
            React.createElement('span', { className: 'nav-label' }, t.label),
            t.badge > 0 && React.createElement('span', { className: 'nav-badge' }, t.badge > 9 ? '9+' : t.badge)
          )
        )
      ),
      React.createElement('div', { className: 'sidebar-footer' },
        installPrompt && React.createElement('button', {
          type: 'button',
          className: 'btn btn-secondary',
          style: { width: '100%', height: 38, fontSize: 12.5 },
          onClick: triggerInstallPwa,
        }, React.createElement(Icon, { name: 'smartphone', size: 15 }), ' Instal Aplikasi'),
        React.createElement('span', { style: { fontSize: 11, color: 'var(--text-muted)', textAlign: 'center' } }, 'ZF Collection v' + APP_VERSION)
      )
    )
  );
}

// ==================== CONTENT CARD ====================
const ContentCard = React.memo(function ContentCard({
  item, onOpen, onDelete, onEdit, isAdmin, isMenuOpen, setOpenMenuId, onToggleWishlist, loved, canLove, onDownload,
}) {
  const [menuUp, setMenuUp] = useState(false);
  return React.createElement('article', { className: 'asset-card' + (isMenuOpen ? ' menu-open' : '') },
    React.createElement('div', {
      className: 'asset-thumb',
      style: { background: item.gradient || 'var(--bg-2)' },
      onClick: () => onOpen(item.id),
    },
      item.thumbnail
        ? React.createElement('img', { src: item.thumbnail, alt: item.name, loading: 'lazy', decoding: 'async' })
        : React.createElement('div', { className: 'asset-thumb-empty' }, React.createElement(Icon, { name: 'image', size: 28 })),
      React.createElement('span', { className: 'asset-type-pill' }, item.type || 'Aset'),
      canLove && React.createElement('button', {
        type: 'button',
        className: 'asset-love-btn' + (loved ? ' loved' : ''),
        title: loved ? 'Hapus dari Wishlist' : 'Tambah ke Wishlist',
        onClick: (e) => { e.stopPropagation(); onToggleWishlist(item.id); },
      }, React.createElement(Icon, { name: 'heart', size: 14, fill: loved ? '#FF3D6E' : 'none' }))
    ),
    React.createElement('div', { className: 'asset-body' },
      React.createElement('h3', { className: 'asset-title', onClick: () => onOpen(item.id) }, item.name),
      React.createElement('div', { className: 'asset-meta-row' },
        React.createElement('span', { className: 'asset-cat', style: { color: CATEGORY_COLORS[item.category] || 'var(--text-2)' } },
          React.createElement(Icon, { name: 'cube', size: 11 }),
          item.category || 'Umum'
        ),
        item.uploaderUsername && React.createElement('span', null, '@' + item.uploaderUsername)
      ),
      React.createElement('div', { className: 'asset-actions' },
        React.createElement('a', {
          href: safeUrl(item.url),
          target: '_blank',
          rel: 'noopener noreferrer',
          className: 'btn-dl-sm',
          onClick: (e) => {
            e.stopPropagation();
            if (!item.url || item.url === '#') {
              e.preventDefault();
              showGlobalToast('Link demo tidak tersedia');
            } else {
              onDownload && onDownload(item.id);
            }
          },
        }, React.createElement(Icon, { name: 'download', size: 13 }), ' Unduh'),
        React.createElement('button', {
          type: 'button',
          className: 'btn-more-sm',
          title: 'Opsi lainnya',
          'aria-label': 'Opsi lainnya untuk ' + (item.name || 'aset'),
          'aria-haspopup': 'menu',
          'aria-expanded': isMenuOpen,
          onClick: (e) => {
            e.stopPropagation();
            if (!isMenuOpen) {
              const rect = e.currentTarget.getBoundingClientRect();
              setMenuUp(rect.bottom + 170 > window.innerHeight);
            }
            setOpenMenuId(isMenuOpen ? null : item.id);
          },
        }, React.createElement(Icon, { name: 'more', size: 15 }))
      )
    ),
    isMenuOpen && React.createElement('div', {
      className: 'card-menu' + (menuUp ? ' up' : ''),
      role: 'menu',
      onClick: (e) => e.stopPropagation(),
    },
      React.createElement('button', { type: 'button', onClick: () => { shareContent(item); setOpenMenuId(null); } },
        React.createElement(Icon, { name: 'share', size: 14 }), ' Bagikan'
      ),
      React.createElement('button', { type: 'button', onClick: () => { onOpen(item.id); setOpenMenuId(null); } },
        React.createElement(Icon, { name: 'info', size: 14 }), ' Detail'
      ),
      isAdmin && React.createElement('button', { type: 'button', onClick: () => { onEdit(item); setOpenMenuId(null); } },
        React.createElement(Icon, { name: 'edit', size: 14 }), ' Edit'
      ),
      isAdmin && React.createElement('button', { type: 'button', className: 'danger', onClick: () => { onDelete(item.id); setOpenMenuId(null); } },
        React.createElement(Icon, { name: 'trash', size: 14 }), ' Hapus'
      )
    )
  );
});

// ==================== LEADERBOARD ====================
function RatingLeaderboard({ ratings, content, isAdmin, dlCounts, onDeleteRatings, onDeleteDownloads }) {
  const [tab, setTab] = useState(0);
  const [selectMode, setSelectMode] = useState(false);
  const [selected, setSelected] = useState([]);
  const [pinned, setPinned] = useState(() => Storage.get('zf_rl_pinned', []));

  const ratingItems = useMemo(() => {
    return Object.entries(ratings)
      .map(([id, r]) => {
        const item = content.find((c) => c.id === id);
        const avg = r.count ? Math.round((r.total / r.count) * 10) / 10 : 0;
        return { id, name: item ? item.name : id, avg, count: r.count || 0, total: r.total || 0 };
      })
      .filter((x) => x.count > 0)
      .sort((a, b) => {
        const pa = pinned.includes(a.id) ? 1 : 0;
        const pb = pinned.includes(b.id) ? 1 : 0;
        return pb - pa || b.total - a.total || b.count - a.count;
      })
      .slice(0, 5);
  }, [ratings, content, pinned]);

  const dlItems = useMemo(() => {
    return Object.entries(dlCounts || {})
      .map(([id, count]) => {
        const item = content.find((c) => c.id === id);
        return { id, name: item ? item.name : id, count };
      })
      .filter((x) => x.count >= 10)
      .sort((a, b) => b.count - a.count)
      .slice(0, 20);
  }, [dlCounts, content]);

  const activeList = tab === 0 ? ratingItems : dlItems;

  function togglePin(id) {
    const np = pinned.includes(id) ? pinned.filter((x) => x !== id) : [...pinned, id];
    setPinned(np);
    Storage.set('zf_rl_pinned', np);
  }

  function toggleSelect(id) {
    setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  }

  function toggleSelectAll() {
    const allIds = activeList.map((x) => x.id);
    const allSel = allIds.length > 0 && allIds.every((id) => selected.includes(id));
    setSelected(allSel ? [] : allIds);
  }

  function handleDeleteSelected() {
    if (tab === 0 && onDeleteRatings) onDeleteRatings(selected);
    if (tab === 1 && onDeleteDownloads) onDeleteDownloads(selected);
    setSelected([]);
    setSelectMode(false);
  }

  return React.createElement('div', { className: 'leaderboard-card' },
    React.createElement('div', { className: 'tab-bar' },
      React.createElement('button', { type: 'button', className: 'tab-btn' + (tab === 0 ? ' active' : ''), onClick: () => { setTab(0); setSelectMode(false); setSelected([]); } },
        React.createElement(Icon, { name: 'star', size: 14 }), ' Top Rating'
      ),
      React.createElement('button', { type: 'button', className: 'tab-btn' + (tab === 1 ? ' active' : ''), onClick: () => { setTab(1); setSelectMode(false); setSelected([]); } },
        React.createElement(Icon, { name: 'download', size: 14 }), ' Top Downloads'
      )
    ),
    isAdmin && React.createElement('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 14px', borderBottom: '1px solid var(--border)', fontSize: 12, fontWeight: 700 } },
      React.createElement('span', { style: { color: 'var(--text-2)' } }, tab === 0 ? 'Top 5 Rating' : 'Top Downloads (10+)'),
      React.createElement('div', { style: { display: 'flex', gap: 6 } },
        selectMode && React.createElement('button', { type: 'button', className: 'icon-btn', style: { width: 30, height: 30 }, onClick: toggleSelectAll }, React.createElement(Icon, { name: 'checkDouble', size: 14 })),
        selectMode && selected.length > 0 && React.createElement('button', { type: 'button', className: 'icon-btn danger', style: { width: 30, height: 30 }, onClick: handleDeleteSelected }, React.createElement(Icon, { name: 'trash', size: 14 })),
        React.createElement('button', { type: 'button', className: 'icon-btn' + (selectMode ? ' active' : ''), style: { width: 30, height: 30 }, onClick: () => { setSelectMode((s) => !s); setSelected([]); } }, React.createElement(Icon, { name: 'listCheck', size: 14 }))
      )
    ),
    activeList.length === 0
      ? React.createElement('div', { style: { padding: 16, textAlign: 'center', fontSize: 12.5, color: 'var(--text-2)' } }, tab === 0 ? 'Belum ada rating' : 'Belum ada konten dengan 10+ download')
      : activeList.map((item, idx) =>
          React.createElement('div', { key: item.id, className: 'list-row' + (selected.includes(item.id) ? ' selected' : ''), style: { padding: '9px 14px' } },
            isAdmin && selectMode && React.createElement('div', { className: 'checkbox-box' + (selected.includes(item.id) ? ' checked' : ''), onClick: () => toggleSelect(item.id) },
              selected.includes(item.id) && React.createElement(Icon, { name: 'check', size: 12 })
            ),
            React.createElement('span', { style: { width: 18, fontSize: 12, fontWeight: 800, color: idx === 0 ? 'var(--warning)' : 'var(--text-2)' } }, idx + 1),
            React.createElement('span', { className: 'list-title', style: { flex: 1, fontSize: 13 } }, item.name),
            tab === 0
              ? React.createElement('span', { style: { fontSize: 12, fontWeight: 700, color: 'var(--warning)' } }, `${item.avg}/5 (${item.count})`)
              : React.createElement('span', { style: { fontSize: 12, fontWeight: 700, color: 'var(--info)' } }, formatNum(item.count) + ' dl'),
            isAdmin && tab === 0 && React.createElement('button', {
              type: 'button',
              style: { color: pinned.includes(item.id) ? 'var(--warning)' : 'var(--text-muted)', padding: 4 },
              onClick: () => togglePin(item.id),
            }, React.createElement(Icon, { name: 'pin', size: 13 }))
          )
        )
  );
}

// ==================== HOME SCREEN ====================
function HomeScreen() {
  const {
    content, contentLoading, isAdmin, isVisitor, deleteContent, setPopup, setEditingItem,
    toggleWishlist, isWishlisted, currentUser, ratings, setRatings, dlCounts, setDlCounts, incrementDl,
    showVault, setShowVault, viewMode, setViewMode, installPrompt, triggerInstallPwa,
    visitorBannerDismissed, setVisitorBannerDismissed,
  } = useApp();

  const [search, setSearch] = useState('');
  const debouncedSearch = useDebounce(search, 250);
  const [filter, setFilter] = useState('ALL');
  const [openMenuId, setOpenMenuId] = useState(null);
  const [showLeaderboard, setShowLeaderboard] = useState(false);

  useEffect(() => {
    if (!openMenuId) return;
    const h = () => setOpenMenuId(null);
    const k = (e) => { if (e.key === 'Escape') setOpenMenuId(null); };
    document.addEventListener('click', h);
    window.addEventListener('keydown', k);
    return () => {
      document.removeEventListener('click', h);
      window.removeEventListener('keydown', k);
    };
  }, [openMenuId]);

  const filterTabs = useMemo(() => {
    const extra = [];
    content.forEach((c) => {
      if (c.type && !TYPES.includes(c.type) && !extra.includes(c.type)) extra.push(c.type);
    });
    return ['ALL', ...TYPES, ...extra];
  }, [content]);

  const filtered = useMemo(() => {
    const q = debouncedSearch.trim().toLowerCase();
    return content.filter((c) => {
      const matchType = filter === 'ALL' || c.type === filter;
      const matchSearch = !q || (c.name || '').toLowerCase().includes(q) || (c.category || '').toLowerCase().includes(q);
      return matchType && matchSearch;
    });
  }, [content, debouncedSearch, filter]);

  const handleOpen = useCallback((id) => setPopup(id), [setPopup]);
  const handleDelete = useCallback((id) => deleteContent(id), [deleteContent]);
  const handleEdit = useCallback((item) => setEditingItem(item), [setEditingItem]);

  if (showVault && isAdmin) {
    return React.createElement(FileVaultScreen, { onClose: () => setShowVault(false), searchQuery: search });
  }

  return React.createElement('div', { className: 'screen' },
    React.createElement('header', { className: 'top-header' },
      React.createElement('div', { className: 'brand-wrap' },
        React.createElement('img', { className: 'brand-logo', src: './icon-192.png', alt: 'ZF', onError: (e) => { e.currentTarget.onerror = null; e.currentTarget.src = './icon.png'; } }),
        React.createElement('div', { className: 'brand-text' },
          React.createElement('span', { className: 'brand-name' }, 'ZF Collection'),
          React.createElement('span', { className: 'brand-sub' }, `${content.length} aset Minecraft`)
        )
      ),
      React.createElement('div', { className: 'header-actions' },
        React.createElement('span', { className: 'session-pill ' + (isAdmin ? 'admin' : isVisitor ? 'visitor' : 'user') },
          isAdmin ? 'Admin' : isVisitor ? 'Pengunjung' : 'User'
        ),
        installPrompt && React.createElement('button', { type: 'button', className: 'install-pill-btn', onClick: triggerInstallPwa },
          React.createElement(Icon, { name: 'smartphone', size: 14 }), ' Instal'
        ),
        React.createElement('button', {
          type: 'button',
          className: 'icon-btn',
          title: viewMode === 'grid' ? 'Tampilan List' : 'Tampilan Grid',
          onClick: () => setViewMode((m) => (m === 'grid' ? 'list' : 'grid')),
        }, React.createElement(Icon, { name: viewMode === 'grid' ? 'list' : 'grid', size: 16 })),
        React.createElement('button', {
          type: 'button',
          className: 'icon-btn',
          title: 'Muat Ulang',
          onClick: () => window.location.reload(),
        }, React.createElement(Icon, { name: 'refresh', size: 16 }))
      )
    ),

    React.createElement('div', { className: 'search-section' },
      React.createElement('div', { className: 'search-row' },
        React.createElement('div', { className: 'search-box' },
          React.createElement(Icon, { name: 'search', size: 16 }),
          React.createElement('input', {
            type: 'text',
            placeholder: 'Cari model 3D, animasi, world...',
            value: search,
            onChange: (e) => setSearch(e.target.value),
          }),
          search && React.createElement('button', { type: 'button', onClick: () => setSearch(''), style: { color: 'var(--text-2)', padding: 4 } },
            React.createElement(Icon, { name: 'x', size: 14 })
          )
        ),
        isAdmin && React.createElement('button', {
          type: 'button',
          className: 'icon-btn' + (showVault ? ' active' : ''),
          title: 'FileVault',
          onClick: () => setShowVault(true),
        }, React.createElement(Icon, { name: 'folder', size: 17 })),
        React.createElement('button', {
          type: 'button',
          className: 'icon-btn' + (showLeaderboard ? ' active' : ''),
          title: 'Leaderboard',
          onClick: () => setShowLeaderboard((s) => !s),
        }, React.createElement(Icon, { name: showLeaderboard ? 'x' : 'trophy', size: 17 }))
      ),
      React.createElement('div', { className: 'filter-strip' },
        filterTabs.map((t) =>
          React.createElement('button', {
            key: t,
            type: 'button',
            className: 'chip' + (filter === t ? ' active' : ''),
            onClick: () => setFilter(t),
          }, t)
        )
      )
    ),

    isVisitor && !visitorBannerDismissed && React.createElement('div', { className: 'visitor-banner' },
      React.createElement('span', null, 'Anda sedang menjelajahi ZF Collection sebagai pengunjung. Beberapa fitur memerlukan akun.'),
      React.createElement('button', {
        type: 'button',
        'aria-label': 'Tutup info pengunjung',
        onClick: () => setVisitorBannerDismissed(true),
        style: { color: '#FDE68A', padding: 4, flexShrink: 0 },
      }, React.createElement(Icon, { name: 'x', size: 14 }))
    ),

    React.createElement(EmailVerificationCard, null),

    showLeaderboard && React.createElement(RatingLeaderboard, {
      ratings,
      content,
      isAdmin,
      dlCounts,
      onDeleteRatings: (ids) => {
        const db = window.__db;
        if (!db) return;
        Promise.all(ids.map((id) => db.collection('ratings').doc(id).delete())).then(() => {
          setRatings((prev) => {
            const next = { ...prev };
            ids.forEach((id) => delete next[id]);
            return next;
          });
        }).catch(() => {});
      },
      onDeleteDownloads: (ids) => {
        const db = window.__db;
        if (!db) return;
        Promise.all(ids.map((id) => db.collection('dlcounts').doc(id).delete())).then(() => {
          setDlCounts((prev) => {
            const next = { ...prev };
            ids.forEach((id) => delete next[id]);
            return next;
          });
        }).catch(() => {});
      },
    }),

    contentLoading
      ? React.createElement('div', { className: 'catalog-grid' },
          [1, 2, 3, 4].map((n) =>
            React.createElement('div', { key: n, className: 'skel-card' },
              React.createElement('div', { className: 'skel-thumb' }),
              React.createElement('div', { className: 'skel-lines' },
                React.createElement('div', { className: 'skel-line' }),
                React.createElement('div', { className: 'skel-line short' })
              )
            )
          )
        )
      : filtered.length === 0
        ? React.createElement('div', { className: 'empty-box' },
            React.createElement(Icon, { name: 'folder', size: 38 }),
            React.createElement('p', null, 'Tidak ada konten ditemukan')
          )
        : React.createElement('div', { className: 'catalog-grid' + (viewMode === 'list' ? ' list-view' : '') },
            filtered.map((item) =>
              React.createElement(ContentCard, {
                key: item.id,
                item,
                isAdmin,
                onOpen: handleOpen,
                onDelete: handleDelete,
                onEdit: handleEdit,
                isMenuOpen: openMenuId === item.id,
                setOpenMenuId,
                onToggleWishlist: toggleWishlist,
                loved: isWishlisted(item.id),
                canLove: !!currentUser && currentUser.role !== 'admin',
                onDownload: incrementDl,
              })
            )
          )
  );
}

// ==================== COMMENTS ====================
function CommentSection({ itemId, currentUser }) {
  const { requireVerifiedAccount } = useApp();
  const [comments, setComments] = useState([]);
  const [text, setText] = useState('');
  const [sending, setSending] = useState(false);
  const [visible, setVisible] = useState(false);
  const [likes, setLikes] = useState({});
  const [likeCounts, setLikeCounts] = useState({});
  const [commentLocked, setCommentLocked] = useState(() => Storage.get('zf_cmt_locked', false));
  const [reactions, setReactions] = useState({});
  const [reactionPicker, setReactionPicker] = useState(null);
  const isAdmin = currentUser?.role === 'admin';
  const isVisitor = currentUser?.role === 'visitor';
  const REACTION_EMOJIS = ['✅', '❎', '🆗', '🆒', '🆙', '🆓'];

  useEffect(() => {
    if (!itemId) return;
    const db = window.__db;
    if (!db) return;
    let unsub, unsubLock, unsubReact;
    try {
      unsubLock = db.collection('settings').doc('comments').onSnapshot((snap) => {
        const locked = snap.exists ? snap.data().locked || false : false;
        setCommentLocked(locked);
        Storage.set('zf_cmt_locked', locked);
      }, () => {});
    } catch {}
    try {
      unsubReact = db.collection('comment_reactions').where('itemId', '==', itemId).onSnapshot((snap) => {
        const obj = {};
        snap.docs.forEach((d) => {
          const data = d.data() || {};
          const cid = data.commentId;
          const em = data.emoji;
          if (!cid || !em) return;
          if (!obj[cid]) obj[cid] = { counts: {}, myEmoji: null, adminEmoji: null };
          obj[cid].counts[em] = (obj[cid].counts[em] || 0) + 1;
          if (currentUser && currentUser.uid && data.uid === currentUser.uid) {
            obj[cid].myEmoji = em;
          }
          if (data.isAdmin || !data.uid) {
            obj[cid].adminEmoji = em;
          }
        });
        setReactions(obj);
      }, () => {});
    } catch {}
    try {
      unsub = db.collection('comments').where('itemId', '==', itemId).orderBy('createdAt', 'asc').onSnapshot(
        (snap) => setComments(snap.docs.map((d) => ({ id: d.id, ...d.data() }))),
        () => {
          db.collection('comments').where('itemId', '==', itemId).onSnapshot((snap2) => {
            setComments(snap2.docs.map((d) => ({ id: d.id, ...d.data() })).sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0)));
          }, () => {});
        }
      );
    } catch {}
    return () => { if (unsub) unsub(); if (unsubLock) unsubLock(); if (unsubReact) unsubReact(); };
  }, [itemId]);

  async function handleSend() {
    if (!requireVerifiedAccount()) return;
    if (!text.trim() || sending || (commentLocked && !isAdmin)) return;
    setSending(true);
    const db = window.__db;
    if (db) {
      try {
        await db.collection('comments').add({
          itemId,
          uid: currentUser.uid,
          username: currentUser.username || currentUser.email || 'user',
          text: text.trim(),
          createdAt: Date.now(),
          likes: 0,
        });
        setText('');
      } catch {
        showGlobalToast('Gagal mengirim komentar', 'error');
      }
    }
    setSending(false);
  }

  useEffect(() => {
    if (!visible || comments.length === 0) return;
    const db = window.__db;
    if (!db) return;
    let active = true;
    Promise.all(
      comments.map((c) =>
        db.collection('comments').doc(c.id).collection('likes').get()
          .then((snap) => ({ id: c.id, count: snap.size, liked: !!(currentUser && currentUser.uid && snap.docs.some((d) => d.id === currentUser.uid)) }))
          .catch(() => null)
      )
    ).then((results) => {
      if (!active) return;
      const counts = {};
      const likedMap = {};
      results.forEach((r) => {
        if (!r) return;
        counts[r.id] = r.count;
        if (r.liked) likedMap[r.id] = true;
      });
      setLikeCounts(counts);
      setLikes(likedMap);
    });
    return () => { active = false; };
  }, [visible, comments, currentUser?.uid]);

  async function handleLike(commentId) {
    if (!requireVerifiedAccount()) return;
    if (!currentUser || !currentUser.uid) return;
    const already = !!likes[commentId];
    setLikes((p) => ({ ...p, [commentId]: !already }));
    setLikeCounts((p) => {
      const base = typeof p[commentId] === 'number' ? p[commentId] : (comments.find((c) => c.id === commentId)?.likes || 0);
      return { ...p, [commentId]: already ? Math.max(0, base - 1) : base + 1 };
    });
    const db = window.__db;
    if (!db) return;
    const likeRef = db.collection('comments').doc(commentId).collection('likes').doc(currentUser.uid);
    try {
      if (already) {
        await likeRef.delete();
      } else {
        await likeRef.set({ uid: currentUser.uid, createdAt: Date.now() });
      }
    } catch {
      setLikes((p) => ({ ...p, [commentId]: already }));
      showGlobalToast('Gagal memperbarui like komentar', 'error');
    }
  }

  async function handleDelete(commentId) {
    const db = window.__db;
    if (!db) return;
    try {
      await db.collection('comments').doc(commentId).delete();
      if (currentUser && currentUser.uid) {
        await db.collection('comment_reactions').doc(commentId + '_' + currentUser.uid).delete().catch(() => {});
      }
    } catch {
      showGlobalToast('Gagal menghapus komentar', 'error');
    }
  }

  async function handleReact(commentId, emoji) {
    if (!requireVerifiedAccount()) return;
    if (!currentUser || !currentUser.uid) return;
    const db = window.__db;
    if (!db) return;
    const docId = commentId + '_' + currentUser.uid;
    const curMyEmoji = reactions[commentId] && reactions[commentId].myEmoji;
    try {
      if (curMyEmoji === emoji) {
        await db.collection('comment_reactions').doc(docId).delete();
      } else {
        await db.collection('comment_reactions').doc(docId).set({
          itemId,
          commentId,
          uid: currentUser.uid,
          isAdmin: !!isAdmin,
          emoji,
          reactedAt: Date.now(),
        });
      }
    } catch {
      showGlobalToast('Gagal menyimpan reaksi', 'error');
    }
    setReactionPicker(null);
  }

  async function toggleCommentLock() {
    const db = window.__db;
    if (!db) return;
    const next = !commentLocked;
    await db.collection('settings').doc('comments').set({ locked: next });
    setCommentLocked(next);
    Storage.set('zf_cmt_locked', next);
  }

  return React.createElement('div', { className: 'comment-box' },
    React.createElement('button', { type: 'button', className: 'comment-toggle', onClick: () => setVisible((v) => !v) },
      React.createElement('span', { style: { display: 'inline-flex', alignItems: 'center', gap: 7 } },
        React.createElement(Icon, { name: 'chat', size: 15 }),
        `Komentar (${comments.length})`,
        commentLocked && React.createElement(Icon, { name: 'lock', size: 12, color: 'var(--danger)' })
      ),
      React.createElement('span', { style: { display: 'inline-flex', alignItems: 'center', gap: 8 } },
        isAdmin && React.createElement('span', {
          onClick: (e) => { e.stopPropagation(); toggleCommentLock(); },
          style: { color: commentLocked ? 'var(--danger)' : 'var(--text-2)', padding: 4 },
        }, React.createElement(Icon, { name: commentLocked ? 'lock' : 'unlock', size: 14 })),
        React.createElement(Icon, { name: visible ? 'chevronUp' : 'chevronDown', size: 15 })
      )
    ),
    visible && React.createElement('div', null,
      commentLocked && React.createElement('div', { className: 'banner-box banner-danger', style: { margin: '8px 0' } },
        React.createElement(Icon, { name: 'lock', size: 14 }),
        React.createElement('span', null, 'Komentar dikunci oleh admin')
      ),
      React.createElement('div', { className: 'comment-list' },
        comments.length === 0
          ? React.createElement('p', { style: { fontSize: 12.5, color: 'var(--text-muted)', textAlign: 'center', padding: '12px 0' } }, 'Belum ada komentar.')
          : comments.map((c) => {
              const lk = !!likes[c.id];
              const lkCount = typeof likeCounts[c.id] === 'number' ? likeCounts[c.id] : (c.likes || 0);
              const myUname = currentUser ? currentUser.username || currentUser.email || '' : '';
              const canDel = currentUser && !isVisitor && (isAdmin || (currentUser.uid && c.uid && currentUser.uid === c.uid) || (myUname && myUname === c.username));
              const reactInfo = reactions[c.id] || { counts: {}, myEmoji: null, adminEmoji: null };
              const reactEntries = Object.entries(reactInfo.counts || {});
              return React.createElement('div', { key: c.id, className: 'comment-item' },
                React.createElement('div', { className: 'comment-head' },
                  React.createElement('span', { className: 'comment-author' }, '@' + (c.username || 'user')),
                  React.createElement('span', { className: 'comment-time' }, timeAgo(c.createdAt))
                ),
                React.createElement('div', { className: 'comment-text' }, c.text),
                React.createElement('div', { className: 'comment-foot' },
                  React.createElement('button', { type: 'button', className: 'comment-action-btn' + (lk ? ' active' : ''), onClick: () => handleLike(c.id) },
                    React.createElement(Icon, { name: 'thumbsUp', size: 13 }), formatNum(lkCount)
                  ),
                  React.createElement('button', {
                    type: 'button',
                    className: 'comment-action-btn' + (reactInfo.myEmoji ? ' active' : ''),
                    onClick: () => {
                      if (!requireVerifiedAccount()) return;
                      setReactionPicker(reactionPicker === c.id ? null : c.id);
                    },
                  }, reactInfo.myEmoji ? React.createElement('span', null, reactInfo.myEmoji) : React.createElement(Icon, { name: 'smile', size: 13 })),
                  reactionPicker === c.id && React.createElement('div', { className: 'reaction-picker' },
                    REACTION_EMOJIS.map((em) =>
                      React.createElement('button', { key: em, type: 'button', className: reactInfo.myEmoji === em ? 'sel' : '', onClick: () => handleReact(c.id, em) }, em)
                    )
                  ),
                  reactEntries.map(([em, cnt]) =>
                    React.createElement('button', {
                      key: em,
                      type: 'button',
                      className: 'badge-pill',
                      onClick: () => handleReact(c.id, em),
                      style: {
                        background: reactInfo.myEmoji === em ? 'var(--accent-soft)' : 'var(--surface)',
                        color: reactInfo.myEmoji === em ? 'var(--accent)' : 'var(--text-2)',
                        border: reactInfo.myEmoji === em ? '1px solid var(--accent)' : '1px solid var(--border)',
                        cursor: 'pointer',
                      },
                    }, em + ' ' + cnt)
                  ),
                  canDel && React.createElement('button', { type: 'button', className: 'comment-action-btn danger', onClick: () => handleDelete(c.id) },
                    React.createElement(Icon, { name: 'trash', size: 13 })
                  )
                )
              );
            })
      ),
      (!commentLocked || isAdmin) && React.createElement('div', { className: 'comment-input-row' },
        React.createElement('input', {
          className: 'field-input',
          placeholder: isVisitor ? 'Login untuk menulis komentar...' : isAdmin ? 'Balas sebagai Admin...' : 'Tulis komentar...',
          value: text,
          onChange: (e) => setText(e.target.value),
          onKeyDown: (e) => e.key === 'Enter' && !e.shiftKey && handleSend(),
          maxLength: 300,
        }),
        React.createElement('button', {
          type: 'button',
          className: 'btn btn-primary',
          style: { width: 40, height: 40, padding: 0 },
          onClick: handleSend,
          disabled: sending || !text.trim(),
        }, React.createElement(Icon, { name: sending ? 'loader' : 'send', size: 16 }))
      )
    )
  );
}

// ==================== CONTENT DETAIL POPUP ====================
function ContentPopup() {
  const { popup, setPopup, content, isWishlisted, toggleWishlist, currentUser, isAdmin, submitRating, myRatings, getAvgRating, getRatingCount, dlCounts, incrementDl } = useApp();
  useModalLock(Boolean(popup), () => setPopup(null));
  if (!popup) return null;
  const item = content.find((c) => c.id === popup);
  if (!item) return null;

  const loved = isWishlisted(popup);
  const avgRating = getAvgRating(item.id);
  const myRating = myRatings[item.id] || 0;
  const dlCount = dlCounts[item.id] || 0;
  const socialHref = getSocialUrl(item.uploaderSocial);
  const socialPlat = item.uploaderSocial?.platform ? SOCIAL_PLATFORMS.find((p) => p.key === item.uploaderSocial.platform) : null;

  return React.createElement('div', { className: 'modal-overlay', onClick: () => setPopup(null) },
    React.createElement('div', { className: 'modal-sheet', role: 'dialog', 'aria-modal': 'true', onClick: (e) => e.stopPropagation() },
      React.createElement('div', { className: 'modal-thumb', style: { background: item.gradient || 'var(--bg-2)' } },
        item.thumbnail
          ? React.createElement('img', { src: item.thumbnail, alt: item.name })
          : React.createElement('div', { className: 'asset-thumb-empty' }, React.createElement(Icon, { name: 'image', size: 42 })),
        React.createElement('button', { type: 'button', className: 'modal-close', onClick: () => setPopup(null) },
          React.createElement(Icon, { name: 'x', size: 17 })
        )
      ),
      React.createElement('div', { className: 'modal-body' },
        React.createElement('div', { style: { display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 10 } },
          React.createElement('div', null,
            React.createElement('h2', { style: { fontSize: 19, fontWeight: 800, lineHeight: 1.25 } }, item.name),
            React.createElement('div', { style: { display: 'flex', gap: 6, marginTop: 6, flexWrap: 'wrap' } },
              React.createElement('span', { className: 'badge-pill', style: { background: 'var(--bg-2)', color: 'var(--text)' } }, item.type),
              item.category && React.createElement('span', { className: 'badge-pill', style: { background: 'var(--bg-2)', color: CATEGORY_COLORS[item.category] || 'var(--text-2)' } }, item.category)
            )
          ),
          !isAdmin && React.createElement('button', {
            type: 'button',
            className: 'icon-btn' + (loved ? ' danger' : ''),
            onClick: () => toggleWishlist(item.id),
            title: 'Wishlist',
          }, React.createElement(Icon, { name: 'heart', size: 17, fill: loved ? 'var(--danger)' : 'none' }))
        ),
        item.description && React.createElement('p', { style: { fontSize: 13.5, color: 'var(--text-2)', lineHeight: 1.6 } }, item.description),
        React.createElement('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 0', borderTop: '1px solid var(--border)', borderBottom: '1px solid var(--border)' } },
          React.createElement('span', { style: { display: 'inline-flex', alignItems: 'center', gap: 7, fontSize: 13, fontWeight: 600, color: 'var(--text-2)' } },
            React.createElement(Icon, { name: 'user', size: 16 }), '@' + (item.uploaderUsername || 'admin')
          ),
          socialHref && socialPlat && React.createElement('a', { href: socialHref, target: '_blank', rel: 'noopener noreferrer', className: 'icon-btn', title: socialPlat.key },
            React.createElement('img', { src: socialPlat.img, alt: socialPlat.key, style: { width: 18, height: 18, objectFit: 'contain' } })
          )
        ),
        React.createElement('div', { style: { display: 'flex', gap: 10 } },
          React.createElement('a', {
            href: safeUrl(item.url),
            target: '_blank',
            rel: 'noopener noreferrer',
            className: 'btn btn-white',
            style: { flex: 1 },
            onClick: (e) => {
              if (!item.url || item.url === '#') {
                e.preventDefault();
                showGlobalToast('Link demo tidak tersedia');
              } else {
                incrementDl(item.id);
              }
            },
          }, React.createElement(Icon, { name: 'download', size: 17 }), ' Download'),
          React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { width: 46, padding: 0 }, onClick: () => shareContent(item) },
            React.createElement(Icon, { name: 'share', size: 17 })
          )
        ),
        React.createElement('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-2)', borderRadius: 'var(--r-sm)', fontSize: 12.5 } },
          React.createElement('span', { style: { color: 'var(--text-2)', display: 'inline-flex', alignItems: 'center', gap: 6 } },
            React.createElement(Icon, { name: 'download', size: 14 }), `${dlCount} kali didownload`
          ),
          React.createElement('span', { style: { color: 'var(--warning)', fontWeight: 700 } },
            avgRating > 0 ? `★ ${avgRating}/5 (${getRatingCount(item.id)})` : 'Belum ada rating'
          )
        ),
        !isAdmin && React.createElement('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between' } },
          React.createElement('span', { style: { fontSize: 12.5, color: 'var(--text-2)', fontWeight: 600 } }, myRating ? `Rating kamu: ${myRating}★` : 'Beri rating:'),
          React.createElement(StarRating, { value: myRating, onChange: (s) => submitRating(item.id, s) })
        )
      ),
      React.createElement(CommentSection, { itemId: item.id, currentUser })
    )
  );
}

// ==================== EDIT MODAL ====================
function EditModal({ item, onClose, onSave }) {
  useModalLock(Boolean(item), onClose);
  const [form, setForm] = useState({
    name: item.name,
    description: item.description || '',
    url: item.url,
    type: item.type,
    category: item.category || '',
    uploaderUsername: item.uploaderUsername || '',
    uploaderSocial: item.uploaderSocial || { platform: 'Minecraft', username: '' },
  });
  const [activeDD, setActiveDD] = useState(null);
  const [showCustomIconPicker, setShowCustomIconPicker] = useState(false);
  const [customIconData, setCustomIconData] = useState(null);
  const [errors, setErrors] = useState({});

  useEffect(() => {
    if (!activeDD) return;
    const h = (e) => {
      if (!e.target.closest('.type-selector') && !e.target.closest('.social-platform-wrap') && !e.target.closest('.type-dropdown-portal') && !e.target.closest('.social-platform-dropdown-portal')) {
        setActiveDD(null);
      }
    };
    document.addEventListener('mousedown', h);
    return () => document.removeEventListener('mousedown', h);
  }, [activeDD]);

  function handleSave() {
    const errs = {};
    if (!form.name.trim()) errs.name = 'Nama wajib diisi';
    if (!form.url.trim()) errs.url = 'URL wajib diisi';
    setErrors(errs);
    if (Object.keys(errs).length) return;
    onSave(item.id, form);
    onClose();
  }

  return React.createElement('div', { className: 'modal-overlay', onClick: onClose },
    React.createElement('div', { className: 'modal-sheet', role: 'dialog', 'aria-modal': 'true', onClick: (e) => e.stopPropagation() },
      React.createElement('div', { className: 'modal-body' },
        React.createElement('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' } },
          React.createElement('h2', { style: { fontSize: 17, fontWeight: 800 } }, 'Edit Konten'),
          React.createElement('button', { type: 'button', className: 'icon-btn', onClick: onClose }, React.createElement(Icon, { name: 'x', size: 16 }))
        ),
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Nama Konten *'),
          React.createElement('input', { className: 'field-input' + (errors.name ? ' error' : ''), value: form.name, onChange: (e) => setForm((f) => ({ ...f, name: e.target.value })) }),
          errors.name && React.createElement('p', { className: 'field-err' }, errors.name)
        ),
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Deskripsi'),
          React.createElement('input', { className: 'field-input', value: form.description, onChange: (e) => setForm((f) => ({ ...f, description: e.target.value })) })
        ),
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'URL Download *'),
          React.createElement('input', { className: 'field-input' + (errors.url ? ' error' : ''), value: form.url, onChange: (e) => setForm((f) => ({ ...f, url: e.target.value })) }),
          errors.url && React.createElement('p', { className: 'field-err' }, errors.url)
        ),
        React.createElement('div', { style: { display: 'flex', gap: 8 } },
          React.createElement(TypeCategoryDropdown, {
            label: 'Kategori', value: form.type, options: TYPES, colors: TYPE_COLORS,
            isOpen: activeDD === 'type', onToggle: () => setActiveDD((d) => (d === 'type' ? null : 'type')),
            onSelect: (t) => { setForm((f) => ({ ...f, type: t })); setActiveDD(null); },
          }),
          React.createElement(TypeCategoryDropdown, {
            label: 'Label', value: form.category, options: CATEGORIES, colors: CATEGORY_COLORS, placeholder: 'Pilih label',
            isOpen: activeDD === 'cat', onToggle: () => setActiveDD((d) => (d === 'cat' ? null : 'cat')),
            onSelect: (c) => { setForm((f) => ({ ...f, category: c })); setActiveDD(null); },
          })
        ),
        React.createElement('div', null,
          React.createElement('label', { className: 'field-label' }, 'Username Uploader'),
          React.createElement('input', { className: 'field-input', value: form.uploaderUsername, onChange: (e) => setForm((f) => ({ ...f, uploaderUsername: e.target.value })) })
        ),
        React.createElement('div', { style: { display: 'flex', gap: 8 } },
          React.createElement(SocialPlatformDropdown, {
            platform: form.uploaderSocial.platform, customIconData,
            isOpen: activeDD === 'soc', onToggle: () => setActiveDD((d) => (d === 'soc' ? null : 'soc')),
            onSelectPlatform: (key) => { setForm((f) => ({ ...f, uploaderSocial: { ...f.uploaderSocial, platform: key } })); setCustomIconData(null); setActiveDD(null); },
            onOpenCustomIcon: () => { setActiveDD(null); setShowCustomIconPicker(true); },
          }),
          React.createElement('input', {
            className: 'field-input',
            placeholder: 'Username / handle',
            value: form.uploaderSocial.username,
            onChange: (e) => setForm((f) => ({ ...f, uploaderSocial: { ...f.uploaderSocial, username: e.target.value } })),
          })
        ),
        React.createElement('div', { style: { display: 'flex', gap: 8, marginTop: 6 } },
          React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1 }, onClick: onClose }, 'Batal'),
          React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { flex: 1 }, onClick: handleSave }, 'Simpan')
        ),
        showCustomIconPicker && React.createElement(CustomIconPicker, {
          onSelect: (src) => { setCustomIconData(src); setShowCustomIconPicker(false); },
          onClose: () => setShowCustomIconPicker(false),
        })
      )
    )
  );
}

// ==================== NOTIFICATIONS SCREEN ====================
function NotificationsScreen() {
  const { notifications, markAllRead, setPopup } = useApp();
  useEffect(() => { markAllRead(); }, []);

  return React.createElement('div', { className: 'screen' },
    React.createElement('div', { className: 'section-head' },
      React.createElement('h1', { className: 'section-title' }, 'Apa yang Baru')
    ),
    notifications.length === 0
      ? React.createElement('div', { className: 'empty-box' },
          React.createElement(Icon, { name: 'bell', size: 36 }),
          React.createElement('p', null, 'Belum ada pembaruan konten')
        )
      : React.createElement('div', { className: 'list-stack' },
          notifications.map((item) =>
            React.createElement('div', { key: item.id, className: 'list-row', style: { cursor: 'pointer' }, onClick: () => setPopup(item.id) },
              React.createElement('div', { className: 'list-thumb', style: { background: item.gradient } },
                item.thumbnail && React.createElement('img', { src: item.thumbnail, alt: '', loading: 'lazy', decoding: 'async' })
              ),
              React.createElement('div', { className: 'list-info' },
                React.createElement('div', { style: { display: 'flex', alignItems: 'center', gap: 6 } },
                  isNew(item.uploadedAt) && React.createElement('span', { className: 'badge-pill badge-new' }, 'NEW'),
                  React.createElement('span', { className: 'list-title' }, item.name)
                ),
                React.createElement('span', { className: 'list-sub' }, `${item.type} · ${timeAgo(item.uploadedAt)}`)
              )
            )
          )
        )
  );
}

// ==================== WISHLIST SCREEN ====================
function WishlistScreen() {
  const { getWishlistContent, toggleWishlist, setPopup, currentUser, isAdmin, isVisitor, incrementDl, setAuthPrompt } = useApp();
  const [sort, setSort] = useState('newest');
  const [selectMode, setSelectMode] = useState(false);
  const [selected, setSelected] = useState(new Set());

  if (!currentUser || isAdmin || isVisitor) {
    return React.createElement('div', { className: 'screen' },
      React.createElement('div', { className: 'section-head' }, React.createElement('h1', { className: 'section-title' }, 'Wishlist')),
      React.createElement('div', { className: 'empty-box' },
        React.createElement(Icon, { name: isAdmin ? 'shield' : 'lock', size: 38 }),
        React.createElement('p', null, isAdmin ? 'Admin tidak memiliki wishlist' : 'Wishlist hanya tersedia untuk pengguna yang sudah login'),
        isVisitor && React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { marginTop: 8 }, onClick: () => setAuthPrompt({ open: true }) }, 'Login atau Daftar')
      )
    );
  }

  const wishlist = getWishlistContent();
  const sorted = useMemo(() => {
    const arr = [...wishlist];
    if (sort === 'newest') arr.sort((a, b) => b.uploadedAt - a.uploadedAt);
    else if (sort === 'oldest') arr.sort((a, b) => a.uploadedAt - b.uploadedAt);
    else arr.sort((a, b) => a.name.localeCompare(b.name));
    return arr;
  }, [wishlist, sort]);

  const sortLabel = sort === 'newest' ? 'Terbaru' : sort === 'oldest' ? 'Terlama' : 'A–Z';
  const toggleSel = (id) => setSelected((prev) => { const n = new Set(prev); n.has(id) ? n.delete(id) : n.add(id); return n; });
  const selectAll = () => setSelected(selected.size === sorted.length ? new Set() : new Set(sorted.map((i) => i.id)));
  const deleteSelected = () => { selected.forEach((id) => toggleWishlist(id)); setSelected(new Set()); setSelectMode(false); };

  return React.createElement('div', { className: 'screen' },
    React.createElement('div', { className: 'section-head' },
      React.createElement('h1', { className: 'section-title' }, 'Wishlist'),
      React.createElement('div', { className: 'section-actions' },
        React.createElement('button', { type: 'button', className: 'chip', onClick: () => setSort((s) => (s === 'newest' ? 'oldest' : s === 'oldest' ? 'alpha' : 'newest')) }, sortLabel),
        selectMode && React.createElement('button', { type: 'button', className: 'icon-btn', onClick: selectAll, title: 'Pilih Semua' }, React.createElement(Icon, { name: 'checkDouble', size: 15 })),
        selectMode && selected.size > 0 && React.createElement('button', { type: 'button', className: 'icon-btn danger', onClick: deleteSelected, title: 'Hapus Terpilih' }, React.createElement(Icon, { name: 'trash', size: 15 })),
        React.createElement('button', { type: 'button', className: 'icon-btn' + (selectMode ? ' active' : ''), onClick: () => { setSelectMode((p) => !p); setSelected(new Set()); } }, React.createElement(Icon, { name: 'listCheck', size: 16 }))
      )
    ),
    sorted.length === 0
      ? React.createElement('div', { className: 'empty-box' },
          React.createElement(Icon, { name: 'heart', size: 36 }),
          React.createElement('p', null, 'Wishlist masih kosong')
        )
      : React.createElement('div', { className: 'list-stack' },
          sorted.map((item) =>
            React.createElement('div', {
              key: item.id,
              className: 'list-row' + (selectMode && selected.has(item.id) ? ' selected' : ''),
              style: { cursor: 'pointer' },
              onClick: () => (selectMode ? toggleSel(item.id) : setPopup(item.id)),
            },
              selectMode && React.createElement('div', { className: 'checkbox-box' + (selected.has(item.id) ? ' checked' : '') },
                selected.has(item.id) && React.createElement(Icon, { name: 'check', size: 12 })
              ),
              React.createElement('div', { className: 'list-thumb', style: { background: item.gradient } },
                item.thumbnail && React.createElement('img', { src: item.thumbnail, alt: '', loading: 'lazy', decoding: 'async' })
              ),
              React.createElement('div', { className: 'list-info' },
                React.createElement('div', { className: 'list-title' }, item.name),
                React.createElement('div', { className: 'list-sub' }, item.type)
              ),
              !selectMode && React.createElement('a', {
                href: safeUrl(item.url),
                target: '_blank',
                rel: 'noopener noreferrer',
                className: 'icon-btn',
                onClick: (e) => {
                  e.stopPropagation();
                  if (!item.url || item.url === '#') { e.preventDefault(); showGlobalToast('URL demo tidak tersedia'); }
                  else incrementDl(item.id);
                },
              }, React.createElement(Icon, { name: 'download', size: 15 })),
              !selectMode && React.createElement('button', {
                type: 'button',
                className: 'icon-btn danger',
                onClick: (e) => { e.stopPropagation(); toggleWishlist(item.id); },
              }, React.createElement(Icon, { name: 'trash', size: 15 }))
            )
          )
        )
  );
}

// ==================== REQUEST SCREEN ====================
function RequestScreen() {
  const { currentUser, requireAccount } = useApp();
  const [requests, setRequests] = useState(() => Storage.get('zf_requests_cache', []));
  const [form, setForm] = useState({ name: '', desc: '' });
  const [voted, setVoted] = useState(() => Storage.get('zf_voted', []));
  const [selectMode, setSelectMode] = useState(false);
  const [selected, setSelected] = useState([]);
  const [sortBy, setSortBy] = useState('votes');
  const [isLocked, setIsLocked] = useState(() => Storage.get('zf_req_locked', false));
  const [myVotesMap, setMyVotesMap] = useState({});

  const votingRef = useRef(new Set());
  const MAX_VOTES_PER_USER = 1000;
  const SPAM_WINDOW_MS = 5000;
  const SPAM_CLICK_THRESHOLD = 50;
  const clickTimestampsRef = useRef([]);
  const [cooldownUntil, setCooldownUntil] = useState(() => Storage.get('zf_vote_cooldown_until', 0));
  const [warningCount, setWarningCount] = useState(() => Storage.get('zf_vote_warning_count', 0));

  useEffect(() => {
    const db = window.__db;
    if (!db || !currentUser || !currentUser.uid || requests.length === 0) return;
    let active = true;
    Promise.all(
      requests.slice(0, 50).map((r) =>
        db.collection('requests').doc(r.id).collection('voters').doc(currentUser.uid).get()
          .then((s) => (s.exists ? [r.id, Number(s.data().count || 0)] : null))
          .catch(() => null)
      )
    ).then((rows) => {
      if (!active) return;
      const next = {};
      rows.forEach((row) => { if (row) next[row[0]] = row[1]; });
      setMyVotesMap((prev) => ({ ...prev, ...next }));
    });
    return () => { active = false; };
  }, [currentUser?.uid, requests.length]);

  useEffect(() => {
    const db = window.__db;
    if (!db) return;
    db.collection('settings').doc('request').get().then((snap) => {
      const locked = snap.exists ? snap.data().locked || false : false;
      setIsLocked(locked);
      Storage.set('zf_req_locked', locked);
    }).catch(() => {});
    const unsub = db.collection('requests').orderBy('createdAt', 'desc').onSnapshot((snap) => {
      const data = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
      setRequests(data);
      Storage.set('zf_requests_cache', data);
    }, () => {});
    return () => unsub();
  }, []);

  const sorted = useMemo(() => {
    return [...requests]
      .sort((a, b) => (sortBy === 'votes' ? (b.votes || 0) - (a.votes || 0) : (b.createdAt || 0) - (a.createdAt || 0)))
      .sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0));
  }, [requests, sortBy]);

  const getUserVoteCount = useCallback((req) => {
    if (typeof myVotesMap[req.id] === 'number') return myVotesMap[req.id];
    const uname = currentUser?.username;
    if (uname && req.voterCounts && typeof req.voterCounts[uname] === 'number') return req.voterCounts[uname];
    if (uname && Array.isArray(req.voters) && req.voters.includes(uname)) return 1;
    return 0;
  }, [currentUser, myVotesMap]);

  const canUserVote = useCallback((req) => getUserVoteCount(req) < MAX_VOTES_PER_USER, [getUserVoteCount]);

  function getCooldownMs(warnings) {
    if (warnings <= 1) return 60000;
    if (warnings <= 5) return 120000;
    if (warnings <= 10) return 300000;
    return 86400000;
  }

  function formatCooldownDuration(ms) {
    const totalMin = Math.ceil(ms / 60000);
    if (totalMin >= 60) return `${Math.round(totalMin / 60)} jam`;
    return `${totalMin} menit`;
  }

  async function toggleLock() {
    const db = window.__db;
    if (!db) return;
    const next = !isLocked;
    await db.collection('settings').doc('request').set({ locked: next });
    setIsLocked(next);
    Storage.set('zf_req_locked', next);
    showGlobalToast(next ? 'Request dikunci' : 'Request dibuka');
  }

  async function handleSubmit() {
    if (!requireVerifiedAccount()) return;
    if (!form.name.trim()) return;
    const db = window.__db;
    if (!db) return;
    await db.collection('requests').add({
      uid: currentUser.uid,
      name: form.name.trim(),
      desc: form.desc.trim(),
      username: currentUser?.username || 'user',
      status: 'pending',
      votes: 0,
      pinned: false,
      createdAt: Date.now(),
    });
    setForm({ name: '', desc: '' });
    showGlobalToast('Request terkirim!');
    notifyAdmin('Request Konten Baru', '@' + (currentUser?.username || 'anonymous') + ' minta: ' + form.name.trim().substring(0, 60));
  }

  async function handleVote(req) {
    if (!requireVerifiedAccount()) return;
    const now = Date.now();
    if (cooldownUntil && now < cooldownUntil) {
      showGlobalToast(`Mohon tunggu ${formatCooldownDuration(cooldownUntil - now)} lagi.`);
      return;
    }
    const recent = clickTimestampsRef.current.filter((t) => now - t < SPAM_WINDOW_MS);
    recent.push(now);
    clickTimestampsRef.current = recent;
    if (recent.length >= SPAM_CLICK_THRESHOLD) {
      const nw = warningCount + 1;
      setWarningCount(nw);
      Storage.set('zf_vote_warning_count', nw);
      const dur = getCooldownMs(nw);
      const until = now + dur;
      setCooldownUntil(until);
      Storage.set('zf_vote_cooldown_until', until);
      clickTimestampsRef.current = [];
      showGlobalToast(`Klik terlalu cepat. Tunggu ${formatCooldownDuration(dur)}.`);
      return;
    }
    if (votingRef.current.has(req.id)) return;
    if (!canUserVote(req)) {
      showGlobalToast('Batas maksimal 1000 vote tercapai');
      return;
    }
    votingRef.current.add(req.id);
    try {
      const token = await getAuthToken();
      if (!token) throw new Error('Login diperlukan');
      const res = await fetch('/.netlify/functions/vote-request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
        body: JSON.stringify({ reqId: req.id }),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(json.error || 'Gagal memproses vote');
      if (typeof json.myVotes === 'number') {
        setMyVotesMap((prev) => ({ ...prev, [req.id]: json.myVotes }));
      }
    } catch (err) {
      showGlobalToast((err && err.message) || 'Gagal memproses vote', 'error');
    } finally {
      votingRef.current.delete(req.id);
    }
  }

  async function handleDone(req) {
    const db = window.__db;
    if (db) await db.collection('requests').doc(req.id).update({ status: req.status === 'done' ? 'pending' : 'done' });
  }

  async function handlePin(req) {
    const db = window.__db;
    if (db) await db.collection('requests').doc(req.id).update({ pinned: !req.pinned });
  }

  async function handleDelete(ids) {
    const db = window.__db;
    if (!db) return;
    await Promise.all(ids.map((id) => db.collection('requests').doc(id).delete()));
    setSelected([]);
    setSelectMode(false);
    showGlobalToast('Request dihapus');
  }

  const isAdmin = currentUser?.role === 'admin';

  return React.createElement('div', { className: 'screen' },
    React.createElement('div', { className: 'section-head' },
      React.createElement('h1', { className: 'section-title' }, 'Request'),
      React.createElement('div', { className: 'section-actions' },
        React.createElement('button', { type: 'button', className: 'chip' + (sortBy === 'votes' ? ' active' : ''), onClick: () => setSortBy('votes') }, 'Populer'),
        React.createElement('button', { type: 'button', className: 'chip' + (sortBy === 'newest' ? ' active' : ''), onClick: () => setSortBy('newest') }, 'Terbaru'),
        isAdmin && selectMode && React.createElement('button', { type: 'button', className: 'icon-btn', onClick: () => setSelected(sorted.map((r) => r.id)) }, React.createElement(Icon, { name: 'checkDouble', size: 15 })),
        isAdmin && selectMode && selected.length > 0 && React.createElement('button', { type: 'button', className: 'icon-btn danger', onClick: () => handleDelete(selected) }, React.createElement(Icon, { name: 'trash', size: 15 })),
        isAdmin && React.createElement('button', { type: 'button', className: 'icon-btn' + (selectMode ? ' active' : ''), onClick: () => { setSelectMode((s) => !s); setSelected([]); } }, React.createElement(Icon, { name: 'listCheck', size: 15 })),
        isAdmin && React.createElement('button', { type: 'button', className: 'icon-btn' + (isLocked ? ' danger' : ''), onClick: toggleLock }, React.createElement(Icon, { name: isLocked ? 'lock' : 'unlock', size: 15 }))
      )
    ),
    isLocked && React.createElement('div', { className: 'banner-box banner-danger' },
      React.createElement(Icon, { name: 'lock', size: 16 }),
      React.createElement('span', null, 'Request sedang dikunci oleh admin sementara waktu.')
    ),
    currentUser && !isAdmin && !isLocked && React.createElement('div', { className: 'surface-card' },
      React.createElement('strong', { style: { fontSize: 13.5 } }, 'Minta Konten Baru'),
      React.createElement('input', { className: 'field-input', placeholder: 'Nama konten yang diminta *', value: form.name, onChange: (e) => setForm((f) => ({ ...f, name: e.target.value })) }),
      React.createElement('input', { className: 'field-input', placeholder: 'Deskripsi singkat (opsional)', value: form.desc, onChange: (e) => setForm((f) => ({ ...f, desc: e.target.value })) }),
      React.createElement('button', { type: 'button', className: 'btn btn-primary', disabled: !form.name.trim(), onClick: handleSubmit },
        React.createElement(Icon, { name: 'send', size: 15 }), ' Kirim Request'
      )
    ),
    sorted.length === 0
      ? React.createElement('div', { className: 'empty-box' },
          React.createElement(Icon, { name: 'inbox', size: 36 }),
          React.createElement('p', null, 'Belum ada request')
        )
      : React.createElement('div', { className: 'list-stack' },
          sorted.map((req) =>
            React.createElement('div', {
              key: req.id,
              className: 'list-row' + (selected.includes(req.id) ? ' selected' : ''),
              style: { flexDirection: 'column', alignItems: 'stretch', gap: 8, borderLeft: req.pinned ? '3px solid var(--accent)' : '3px solid transparent' },
            },
              React.createElement('div', { style: { display: 'flex', alignItems: 'center', gap: 8 } },
                selectMode && React.createElement('div', {
                  className: 'checkbox-box' + (selected.includes(req.id) ? ' checked' : ''),
                  onClick: () => setSelected((s) => (s.includes(req.id) ? s.filter((x) => x !== req.id) : [...s, req.id])),
                }, selected.includes(req.id) && React.createElement(Icon, { name: 'check', size: 12 })),
                React.createElement('span', { style: { fontWeight: 700, fontSize: 14, flex: 1 } }, req.name),
                React.createElement('span', { className: 'badge-pill ' + (req.status === 'done' ? 'badge-done' : 'badge-pending') }, req.status === 'done' ? 'Selesai' : 'Pending')
              ),
              req.desc && React.createElement('p', { style: { fontSize: 12.5, color: 'var(--text-2)' } }, req.desc),
              React.createElement('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 } },
                React.createElement('span', { style: { fontSize: 11.5, color: 'var(--text-muted)' } }, '@' + req.username),
                React.createElement('div', { style: { display: 'flex', gap: 6, alignItems: 'center' } },
                  isAdmin && React.createElement('button', { type: 'button', className: 'icon-btn' + (req.pinned ? ' active' : ''), style: { width: 30, height: 30 }, onClick: () => handlePin(req) }, React.createElement(Icon, { name: 'pin', size: 13 })),
                  isAdmin && React.createElement('button', { type: 'button', className: 'icon-btn', style: { width: 30, height: 30, color: req.status === 'done' ? 'var(--success)' : 'var(--text-2)' }, onClick: () => handleDone(req) }, React.createElement(Icon, { name: 'check', size: 14 })),
                  isAdmin && React.createElement('button', { type: 'button', className: 'icon-btn danger', style: { width: 30, height: 30 }, onClick: () => handleDelete([req.id]) }, React.createElement(Icon, { name: 'trash', size: 13 })),
                  React.createElement('button', {
                    type: 'button',
                    className: 'chip' + (!canUserVote(req) ? ' active' : ''),
                    style: { height: 30, padding: '0 10px', fontSize: 12 },
                    disabled: !canUserVote(req),
                    onClick: () => handleVote(req),
                  }, React.createElement(Icon, { name: 'flame', size: 13, color: getFireColor(req.votes) }), ' ' + formatVoteCount(req.votes))
                )
              )
            )
          )
        )
  );
}

// ==================== UPLOAD & BULK UPLOAD ====================
function makeEmptySlot() {
  return {
    name: '', description: '', category: 'Furniture', url: '', type: 'Model 3D',
    uploaderUsername: '', uploaderSocial: { platform: 'Minecraft', username: '' },
    customIconData: null, thumb: null, thumbData: null, errors: {},
  };
}

function BulkSlot({ slot, idx, total, onChange, onRemove }) {
  const fileRef = useRef();
  const [activeDD, setActiveDD] = useState(null);
  const [showCustomIconPicker, setShowCustomIconPicker] = useState(false);

  useEffect(() => {
    if (!activeDD) return;
    const h = (e) => {
      if (!e.target.closest('.type-selector') && !e.target.closest('.social-platform-wrap') && !e.target.closest('.type-dropdown-portal') && !e.target.closest('.social-platform-dropdown-portal')) {
        setActiveDD(null);
      }
    };
    document.addEventListener('mousedown', h);
    return () => document.removeEventListener('mousedown', h);
  }, [activeDD]);

  function handleThumb(e) {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (ev) => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        const MAX = 720;
        let w = img.width, h = img.height;
        if (w > h) { h = Math.round((h * MAX) / w); w = MAX; }
        else { w = Math.round((w * MAX) / h); h = MAX; }
        canvas.width = w; canvas.height = h;
        canvas.getContext('2d').drawImage(img, 0, 0, w, h);
        const compressed = canvas.toDataURL('image/jpeg', 0.7);
        onChange({ thumb: compressed, thumbData: compressed });
      };
      img.src = ev.target.result;
    };
    reader.readAsDataURL(file);
  }

  return React.createElement('div', { className: 'surface-card' },
    React.createElement('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' } },
      React.createElement('strong', { style: { fontSize: 13, color: 'var(--text-2)' } }, `Konten #${idx + 1}`),
      total > 1 && React.createElement('button', { type: 'button', className: 'icon-btn danger', style: { width: 28, height: 28 }, onClick: onRemove }, React.createElement(Icon, { name: 'x', size: 14 }))
    ),
    React.createElement('div', { className: 'upload-drop', onClick: () => fileRef.current && fileRef.current.click() },
      slot.thumb
        ? React.createElement('img', { src: slot.thumb, alt: 'Preview' })
        : React.createElement(React.Fragment, null,
            React.createElement(Icon, { name: 'image', size: 24 }),
            React.createElement('span', { style: { fontSize: 12 } }, 'Ketuk untuk pilih thumbnail')
          )
    ),
    React.createElement('input', { ref: fileRef, type: 'file', accept: 'image/*', style: { display: 'none' }, onChange: handleThumb }),
    React.createElement('input', { className: 'field-input' + (slot.errors.name ? ' error' : ''), placeholder: 'Nama konten *', value: slot.name, onChange: (e) => onChange({ name: e.target.value, errors: { ...slot.errors, name: '' } }) }),
    slot.errors.name && React.createElement('p', { className: 'field-err' }, slot.errors.name),
    React.createElement('input', { className: 'field-input', placeholder: 'Deskripsi', value: slot.description, onChange: (e) => onChange({ description: e.target.value }) }),
    React.createElement('input', { className: 'field-input' + (slot.errors.url ? ' error' : ''), placeholder: 'URL Download *', value: slot.url, onChange: (e) => onChange({ url: e.target.value, errors: { ...slot.errors, url: '' } }) }),
    slot.errors.url && React.createElement('p', { className: 'field-err' }, slot.errors.url),
    React.createElement('div', { style: { display: 'flex', gap: 8 } },
      React.createElement(TypeCategoryDropdown, {
        label: 'Kategori', value: slot.type, options: TYPES, colors: TYPE_COLORS,
        isOpen: activeDD === 'type', onToggle: () => setActiveDD((d) => (d === 'type' ? null : 'type')),
        onSelect: (t) => { onChange({ type: t }); setActiveDD(null); },
      }),
      React.createElement(TypeCategoryDropdown, {
        label: 'Label', value: slot.category, options: CATEGORIES, colors: CATEGORY_COLORS, placeholder: 'Furniture',
        isOpen: activeDD === 'cat', onToggle: () => setActiveDD((d) => (d === 'cat' ? null : 'cat')),
        onSelect: (c) => { onChange({ category: c }); setActiveDD(null); },
      })
    ),
    React.createElement('input', { className: 'field-input', placeholder: 'Username uploader', value: slot.uploaderUsername, onChange: (e) => onChange({ uploaderUsername: e.target.value }) }),
    React.createElement('div', { style: { display: 'flex', gap: 8 } },
      React.createElement(SocialPlatformDropdown, {
        platform: slot.uploaderSocial.platform, customIconData: slot.customIconData,
        isOpen: activeDD === 'soc', onToggle: () => setActiveDD((d) => (d === 'soc' ? null : 'soc')),
        onSelectPlatform: (key) => { onChange({ uploaderSocial: { ...slot.uploaderSocial, platform: key }, customIconData: null }); setActiveDD(null); },
        onOpenCustomIcon: () => { setActiveDD(null); setShowCustomIconPicker(true); },
      }),
      React.createElement('input', {
        className: 'field-input',
        placeholder: 'Username / handle',
        value: slot.uploaderSocial.username,
        onChange: (e) => onChange({ uploaderSocial: { ...slot.uploaderSocial, username: e.target.value } }),
      })
    ),
    showCustomIconPicker && React.createElement(CustomIconPicker, {
      onSelect: (src) => { onChange({ customIconData: src }); setShowCustomIconPicker(false); },
      onClose: () => setShowCustomIconPicker(false),
    })
  );
}

function UploadScreen() {
  const { isAdmin, addContent, setActiveTab } = useApp();
  const MAX_SLOTS = 5;
  const [slots, setSlots] = useState([makeEmptySlot()]);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const mountedRef = useRef(true);

  useEffect(() => () => { mountedRef.current = false; }, []);

  if (!isAdmin) {
    return React.createElement('div', { className: 'screen' },
      React.createElement('div', { className: 'empty-box' },
        React.createElement(Icon, { name: 'lock', size: 38 }),
        React.createElement('p', null, 'Hanya Admin yang bisa upload konten')
      )
    );
  }

  async function handleUploadAll() {
    let valid = true;
    const checked = slots.map((s) => {
      const errs = {};
      if (!s.name.trim()) { errs.name = 'Nama wajib diisi'; valid = false; }
      if (!s.url.trim()) { errs.url = 'URL wajib diisi'; valid = false; }
      return { ...s, errors: errs };
    });
    setSlots(checked);
    if (!valid) return;

    setUploading(true);
    setProgress(0);
    for (let i = 0; i < slots.length; i++) {
      const s = slots[i];
      await addContent({
        name: s.name, description: s.description, category: s.category,
        url: s.url, type: s.type, uploaderUsername: s.uploaderUsername,
        uploaderSocial: s.uploaderSocial, thumbnail: s.thumbData,
      });
      if (!mountedRef.current) return;
      setProgress(Math.round(((i + 1) / slots.length) * 100));
    }
    if (!mountedRef.current) return;
    setUploading(false);
    showGlobalToast(`${slots.length} konten berhasil diupload!`);
    setSlots([makeEmptySlot()]);
    setActiveTab('home');
  }

  return React.createElement('div', { className: 'screen' },
    React.createElement('div', { className: 'section-head' },
      React.createElement('h1', { className: 'section-title' }, 'Upload Konten'),
      React.createElement('span', { className: 'chip' }, `${slots.length}/${MAX_SLOTS}`)
    ),
    uploading && React.createElement('div', { style: { padding: '0 16px 12px' } },
      React.createElement('div', { className: 'progress-track' },
        React.createElement('div', { className: 'progress-fill', style: { width: progress + '%' } })
      )
    ),
    slots.map((slot, idx) =>
      React.createElement(BulkSlot, {
        key: idx, slot, idx, total: slots.length,
        onChange: (chg) => setSlots((p) => p.map((x, i) => (i === idx ? { ...x, ...chg } : x))),
        onRemove: () => setSlots((p) => p.filter((_, i) => i !== idx)),
      })
    ),
    React.createElement('div', { style: { padding: '4px 16px 24px', display: 'flex', flexDirection: 'column', gap: 10 } },
      slots.length < MAX_SLOTS && React.createElement('button', { type: 'button', className: 'btn btn-secondary', onClick: () => setSlots((p) => [...p, makeEmptySlot()]) },
        React.createElement(Icon, { name: 'plus', size: 16 }), ` Tambah Slot (${slots.length}/${MAX_SLOTS})`
      ),
      React.createElement('button', { type: 'button', className: 'btn btn-primary', disabled: uploading, onClick: handleUploadAll },
        React.createElement(Icon, { name: uploading ? 'loader' : 'upload', size: 16 }),
        uploading ? ` Mengupload ${progress}%` : ` Upload ${slots.length > 1 ? `Semua (${slots.length})` : 'Konten'}`
      )
    )
  );
}

// ==================== PROFILE, SETTINGS, FAQ, IMG->URL, SLOTS ====================
const FAQ_DATA = [
  { q: 'Apa itu ZF Collection Templates?', a: 'Platform koleksi template & aset Minecraft gratis: Model 3D, Animasi, World, Render, Tekstur, dan lainnya.' },
  { q: 'Bagaimana cara mendownload konten?', a: 'Ketuk konten yang kamu inginkan, lalu tekan tombol Download di kartu atau halaman detail.' },
  { q: 'Apa itu fitur Wishlist?', a: 'Wishlist menyimpan konten favorit kamu agar mudah ditemukan dan diunduh ulang kapan saja.' },
  { q: 'Bagaimana cara memberi rating & komentar?', a: 'Buka detail konten, ketuk bintang (1–5) untuk rating atau buka panel Komentar di bagian bawah.' },
  { q: 'Apa itu Request & FileVault?', a: 'Di tab Request kamu bisa meminta aset baru & melakukan voting. FileVault menyimpan folder resource langsung dari Admin.' },
  { q: 'Bagaimana cara install sebagai aplikasi Android?', a: 'Buka menu browser Chrome lalu pilih "Tambahkan ke layar utama" atau tekan tombol Instal di header aplikasi.' },
];

function FAQSection() {
  const [open, setOpen] = useState(false);
  const [openIdx, setOpenIdx] = useState(null);
  return React.createElement('div', { className: 'accordion' },
    React.createElement('button', { type: 'button', className: 'accordion-trigger', onClick: () => setOpen((o) => !o) },
      React.createElement('span', { className: 'accordion-trigger-left' },
        React.createElement(Icon, { name: 'help', size: 17, color: 'var(--accent)' }),
        `FAQ (${FAQ_DATA.length})`
      ),
      React.createElement(Icon, { name: open ? 'chevronUp' : 'chevronDown', size: 16 })
    ),
    open && FAQ_DATA.map((item, i) =>
      React.createElement('div', { key: i, style: { borderTop: '1px solid var(--border)' } },
        React.createElement('button', {
          type: 'button',
          style: { width: '100%', padding: '11px 16px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 13, fontWeight: 600, textAlign: 'left', gap: 10 },
          onClick: () => setOpenIdx(openIdx === i ? null : i),
        },
          React.createElement('span', null, item.q),
          React.createElement(Icon, { name: openIdx === i ? 'chevronUp' : 'chevronDown', size: 14 })
        ),
        openIdx === i && React.createElement('p', { style: { padding: '0 16px 12px', fontSize: 12.5, color: 'var(--text-2)', lineHeight: 1.55 } }, item.a)
      )
    )
  );
}

function AppSettingsSection() {
  const { viewMode, setViewMode, installPrompt, triggerInstallPwa, swUpdateReg, applySwUpdate } = useApp();
  const [open, setOpen] = useState(false);
  const [checking, setChecking] = useState(false);

  async function handleCheckUpdate() {
    setChecking(true);
    try {
      if ('serviceWorker' in navigator) {
        const reg = await navigator.serviceWorker.getRegistration();
        if (reg) {
          await reg.update();
          if (reg.waiting) {
            showGlobalToast('Pembaruan siap diterapkan!');
            setChecking(false);
            return;
          }
        }
      }
      showGlobalToast('Aplikasi sudah versi terbaru (v' + APP_VERSION + ')');
    } catch {
      showGlobalToast('Gagal memeriksa pembaruan');
    }
    setChecking(false);
  }

  async function handleClearSafeCache() {
    try {
      if ('caches' in window) {
        const keys = await caches.keys();
        await Promise.all(keys.filter((k) => k.startsWith('zf-runtime')).map((k) => caches.delete(k)));
      }
      Storage.remove('zf_requests_cache');
      showGlobalToast('Cache gambar & data sementara dibersihkan');
    } catch {
      showGlobalToast('Gagal membersihkan cache');
    }
  }

  return React.createElement('div', { className: 'accordion' },
    React.createElement('button', { type: 'button', className: 'accordion-trigger', onClick: () => setOpen((o) => !o) },
      React.createElement('span', { className: 'accordion-trigger-left' },
        React.createElement(Icon, { name: 'settings', size: 17, color: 'var(--accent)' }),
        'Pengaturan Aplikasi'
      ),
      React.createElement(Icon, { name: open ? 'chevronUp' : 'chevronDown', size: 16 })
    ),
    open && React.createElement('div', { style: { borderTop: '1px solid var(--border)', padding: '12px 16px', display: 'flex', flexDirection: 'column', gap: 10 } },
      React.createElement('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' } },
        React.createElement('span', { style: { fontSize: 13 } }, 'Tampilan Katalog'),
        React.createElement('div', { style: { display: 'flex', gap: 6 } },
          React.createElement('button', { type: 'button', className: 'chip' + (viewMode === 'grid' ? ' active' : ''), onClick: () => setViewMode('grid') }, 'Grid'),
          React.createElement('button', { type: 'button', className: 'chip' + (viewMode === 'list' ? ' active' : ''), onClick: () => setViewMode('list') }, 'List')
        )
      ),
      installPrompt && React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { height: 38, fontSize: 13 }, onClick: triggerInstallPwa },
        React.createElement(Icon, { name: 'smartphone', size: 15 }), ' Instal sebagai Aplikasi Android'
      ),
      swUpdateReg
        ? React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { height: 38, fontSize: 13 }, onClick: applySwUpdate },
            React.createElement(Icon, { name: 'refresh', size: 15 }), ' Terapkan Pembaruan Baru'
          )
        : React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { height: 38, fontSize: 13 }, disabled: checking, onClick: handleCheckUpdate },
            React.createElement(Icon, { name: checking ? 'loader' : 'refresh', size: 15 }), ' Cek Pembaruan (v' + APP_VERSION + ')'
          ),
      React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { height: 38, fontSize: 13 }, onClick: handleClearSafeCache },
        React.createElement(Icon, { name: 'trash', size: 15 }), ' Bersihkan Cache Sementara'
      )
    )
  );
}

function SlotEditSheet({ slot, onClose, onSave }) {
  useModalLock(Boolean(slot), onClose);
  const EMPTY = { name: '', role: '', bio: '', bioLink: '', photo: '', tiktok: '', youtube: '', instagram: '', saweria: '', outlineColor: '#FF6B35' };
  const [form, setForm] = useState({ ...EMPTY, ...(slot || {}) });
  const [saving, setSaving] = useState(false);
  const PRESET_COLORS = ['#FF6B35', '#FF3D6E', '#22C55E', '#3B82F6', '#F59E0B', '#A78BFA', '#F5F5F5'];

  async function handleSave() {
    if (!form.name.trim()) return;
    setSaving(true);
    await onSave(form);
    setSaving(false);
  }

  return React.createElement('div', { className: 'screen' },
    React.createElement('header', { className: 'top-header' },
      React.createElement('button', { type: 'button', className: 'icon-btn', onClick: onClose }, React.createElement(Icon, { name: 'arrowLeft', size: 16 })),
      React.createElement('span', { className: 'brand-name', style: { flex: 1 } }, slot ? 'Edit Slot Admin' : 'Tambah Slot Admin')
    ),
    React.createElement('div', { className: 'surface-card', style: { marginTop: 12 } },
      React.createElement('label', { className: 'field-label' }, 'Warna Outline'),
      React.createElement('div', { style: { display: 'flex', gap: 8, flexWrap: 'wrap' } },
        PRESET_COLORS.map((c) =>
          React.createElement('button', {
            key: c,
            type: 'button',
            onClick: () => setForm((f) => ({ ...f, outlineColor: c })),
            style: { width: 28, height: 28, borderRadius: '50%', background: c, border: form.outlineColor === c ? '2px solid #fff' : 'none' },
          })
        )
      ),
      React.createElement('input', { className: 'field-input', placeholder: 'Nama *', value: form.name, onChange: (e) => setForm((f) => ({ ...f, name: e.target.value })) }),
      React.createElement('input', { className: 'field-input', placeholder: 'Role / Jabatan', value: form.role, onChange: (e) => setForm((f) => ({ ...f, role: e.target.value })) }),
      React.createElement('input', { className: 'field-input', placeholder: 'URL Foto Profil', value: form.photo, onChange: (e) => setForm((f) => ({ ...f, photo: e.target.value })) }),
      React.createElement('input', { className: 'field-input', placeholder: 'Bio (opsional)', value: form.bio, onChange: (e) => setForm((f) => ({ ...f, bio: e.target.value })) }),
      React.createElement('input', { className: 'field-input', placeholder: 'Link Bio (opsional)', value: form.bioLink, onChange: (e) => setForm((f) => ({ ...f, bioLink: e.target.value })) }),
      React.createElement('input', { className: 'field-input', placeholder: 'TikTok URL', value: form.tiktok, onChange: (e) => setForm((f) => ({ ...f, tiktok: e.target.value })) }),
      React.createElement('input', { className: 'field-input', placeholder: 'YouTube URL', value: form.youtube, onChange: (e) => setForm((f) => ({ ...f, youtube: e.target.value })) }),
      React.createElement('input', { className: 'field-input', placeholder: 'Instagram URL', value: form.instagram, onChange: (e) => setForm((f) => ({ ...f, instagram: e.target.value })) }),
      React.createElement('input', { className: 'field-input', placeholder: 'Saweria URL', value: form.saweria, onChange: (e) => setForm((f) => ({ ...f, saweria: e.target.value })) }),
      React.createElement('button', { type: 'button', className: 'btn btn-primary', disabled: saving || !form.name.trim(), onClick: handleSave }, saving ? 'Menyimpan...' : 'Simpan Slot')
    )
  );
}

function ImgUrlScreen({ onClose }) {
  const [file, setFile] = useState(null);
  const [previewSrc, setPreview] = useState(null);
  const [loading, setLoading] = useState(false);
  const [resultUrl, setResult] = useState('');
  const [error, setError] = useState('');
  const fileRef = useRef();

  function pickFile(f) {
    if (!f || !f.type.startsWith('image/')) return;
    setFile(f); setError(''); setResult('');
    const r = new FileReader();
    r.onload = (e) => setPreview(e.target.result);
    r.readAsDataURL(f);
  }

  async function doUpload() {
    if (!file) return;
    setError(''); setLoading(true);
    try {
      const url = await uploadViaBackend({
        target: 'imgbb',
        fileOrBlob: file,
        fileName: file.name || 'image.png',
      });
      setResult(url);
    } catch (err) {
      setError((err && err.message) || 'Gagal mengupload gambar.');
    }
    setLoading(false);
  }

  return React.createElement('div', { className: 'screen' },
    React.createElement('header', { className: 'top-header' },
      React.createElement('button', { type: 'button', className: 'icon-btn', onClick: onClose }, React.createElement(Icon, { name: 'arrowLeft', size: 16 })),
      React.createElement('span', { className: 'brand-name', style: { flex: 1 } }, 'IMG ke URL (ImgBB)')
    ),
    React.createElement('div', { className: 'surface-card', style: { marginTop: 12 } },
      React.createElement('div', { className: 'upload-drop', onClick: () => fileRef.current && fileRef.current.click() },
        previewSrc
          ? React.createElement('img', { src: previewSrc, alt: 'preview' })
          : React.createElement(React.Fragment, null, React.createElement(Icon, { name: 'image', size: 28 }), React.createElement('span', { style: { fontSize: 12.5 } }, 'Pilih gambar untuk diubah ke URL'))
      ),
      React.createElement('input', { ref: fileRef, type: 'file', accept: 'image/*', style: { display: 'none' }, onChange: (e) => e.target.files[0] && pickFile(e.target.files[0]) }),
      error && React.createElement('p', { className: 'field-err' }, error),
      React.createElement('button', { type: 'button', className: 'btn btn-primary', disabled: !file || loading, onClick: doUpload },
        loading ? 'Mengupload...' : 'Upload & Dapatkan URL'
      ),
      resultUrl && React.createElement('div', { style: { display: 'flex', gap: 8, alignItems: 'center' } },
        React.createElement('input', { className: 'field-input', readOnly: true, value: resultUrl }),
        React.createElement('button', {
          type: 'button',
          className: 'btn btn-secondary',
          onClick: () => { navigator.clipboard?.writeText(resultUrl); showGlobalToast('URL disalin!'); },
        }, React.createElement(Icon, { name: 'copy', size: 15 }))
      )
    )
  );
}

function AccountSecuritySection() {
  const {
    currentUser, userProfile, isAdmin, isVisitor, logout,
    resetPassword, changeUserEmail, changeUserPassword, deleteOwnAccount,
    setLoginInitialMode,
  } = useApp();
  const [activeAction, setActiveAction] = useState(null);
  const [curPwd, setCurPwd] = useState('');
  const [newVal, setNewVal] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');

  if (!currentUser) return null;

  if (isVisitor) {
    return React.createElement('div', { className: 'surface-card', style: { margin: '0 16px 12px', padding: 16, display: 'flex', flexDirection: 'column', gap: 10 } },
      React.createElement('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between' } },
        React.createElement('strong', { style: { fontSize: 14.5 } }, 'Sesi Pengunjung'),
        React.createElement('span', { className: 'session-pill visitor' }, 'Pengunjung')
      ),
      React.createElement('p', { style: { fontSize: 12.5, color: 'var(--text-2)', lineHeight: 1.55 } },
        'Anda sedang menjelajahi ZF Collection sebagai pengunjung. Aktivitas bersifat sementara untuk sesi ini dan tidak disimpan ke server.'
      ),
      React.createElement('div', { style: { display: 'flex', gap: 8, flexWrap: 'wrap' } },
        React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { flex: 1 }, onClick: () => { setLoginInitialMode('user'); logout(); } }, 'Login'),
        React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1 }, onClick: () => { setLoginInitialMode('register'); logout(); } }, 'Daftar'),
        React.createElement('button', { type: 'button', className: 'btn btn-danger', style: { width: '100%' }, onClick: logout }, 'Akhiri Sesi Pengunjung')
      )
    );
  }

  if (isAdmin) {
    return React.createElement('div', { className: 'surface-card', style: { margin: '0 16px 12px', padding: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between' } },
      React.createElement('span', { style: { fontSize: 13 } }, 'Akun: ', React.createElement('strong', null, currentUser.email || 'Admin')),
      React.createElement('span', { className: 'session-pill admin' }, 'Admin')
    );
  }

  const createdStr = userProfile && userProfile.createdAt
    ? new Date(userProfile.createdAt).toLocaleDateString('id-ID', { day: 'numeric', month: 'short', year: 'numeric' })
    : '-';

  async function handleActionSubmit(e) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setMsg('');
    try {
      let err = null;
      if (activeAction === 'email') err = await changeUserEmail(curPwd, newVal);
      else if (activeAction === 'password') err = await changeUserPassword(curPwd, newVal);
      else if (activeAction === 'delete') err = await deleteOwnAccount(curPwd);
      if (err) setMsg(err);
      else { setActiveAction(null); setCurPwd(''); setNewVal(''); }
    } finally {
      setBusy(false);
    }
  }

  return React.createElement('div', { className: 'surface-card', style: { margin: '0 16px 12px', padding: 16, display: 'flex', flexDirection: 'column', gap: 8 } },
    React.createElement('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 } },
      React.createElement('strong', { style: { fontSize: 14.5 } }, 'Keamanan Akun'),
      React.createElement('span', { className: 'session-pill user' }, 'User')
    ),
    React.createElement('div', { className: 'security-row' },
      React.createElement('span', { style: { color: 'var(--text-2)' } }, 'Username'),
      React.createElement('strong', null, '@' + currentUser.username)
    ),
    React.createElement('div', { className: 'security-row' },
      React.createElement('span', { style: { color: 'var(--text-2)' } }, 'Email'),
      React.createElement('span', null, currentUser.email || '-')
    ),
    React.createElement('div', { className: 'security-row' },
      React.createElement('span', { style: { color: 'var(--text-2)' } }, 'Status Verifikasi'),
      React.createElement('span', { className: 'badge-pill ' + (currentUser.emailVerified ? 'badge-done' : 'badge-pending') },
        currentUser.emailVerified ? 'Terverifikasi' : 'Belum Terverifikasi'
      )
    ),
    React.createElement('div', { className: 'security-row' },
      React.createElement('span', { style: { color: 'var(--text-2)' } }, 'Terdaftar Sejak'),
      React.createElement('span', null, createdStr)
    ),
    React.createElement('div', { style: { display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 6 } },
      React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1, fontSize: 12, height: 36 }, onClick: () => { setActiveAction(activeAction === 'email' ? null : 'email'); setMsg(''); setCurPwd(''); setNewVal(''); } }, 'Ubah Email'),
      React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1, fontSize: 12, height: 36 }, onClick: () => { setActiveAction(activeAction === 'password' ? null : 'password'); setMsg(''); setCurPwd(''); setNewVal(''); } }, 'Ubah Password'),
      React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1, fontSize: 12, height: 36 }, onClick: async () => { const r = await resetPassword(currentUser.email); showGlobalToast(r.msg); } }, 'Reset via Email')
    ),
    React.createElement('button', { type: 'button', className: 'btn btn-danger', style: { width: '100%', fontSize: 12, height: 36, marginTop: 2 }, onClick: () => { setActiveAction(activeAction === 'delete' ? null : 'delete'); setMsg(''); setCurPwd(''); } }, 'Hapus Akun Permanen'),
    activeAction && React.createElement('form', { onSubmit: handleActionSubmit, style: { display: 'flex', flexDirection: 'column', gap: 8, marginTop: 8, paddingTop: 10, borderTop: '1px solid var(--border)' } },
      React.createElement('input', {
        className: 'field-input',
        type: 'password',
        placeholder: 'Password saat ini (wajib untuk konfirmasi)',
        value: curPwd,
        onChange: (e) => setCurPwd(e.target.value),
      }),
      activeAction !== 'delete' && React.createElement('input', {
        className: 'field-input',
        type: activeAction === 'email' ? 'email' : 'password',
        placeholder: activeAction === 'email' ? 'Email baru' : 'Password baru (min. 8 karakter)',
        value: newVal,
        onChange: (e) => setNewVal(e.target.value),
      }),
      activeAction === 'delete' && React.createElement('p', { style: { fontSize: 11.5, color: 'var(--danger)' } },
        'Tindakan ini menghapus profil dan melepaskan username secara permanen.'
      ),
      msg && React.createElement('p', { className: 'field-err' }, msg),
      React.createElement('button', { type: 'submit', className: activeAction === 'delete' ? 'btn btn-danger' : 'btn btn-primary', disabled: busy },
        busy ? React.createElement(Icon, { name: 'loader', size: 15 }) : (activeAction === 'delete' ? 'Konfirmasi Hapus Akun' : 'Simpan Perubahan')
      )
    )
  );
}

function AdminUserManagementSection() {
  const { isAdmin, users } = useApp();
  const [q, setQ] = useState('');
  if (!isAdmin) return null;

  const filtered = users.filter((u) => {
    const term = q.trim().toLowerCase();
    if (!term) return true;
    return (u.username || '').toLowerCase().includes(term) || (u.email || '').toLowerCase().includes(term);
  });

  return React.createElement('div', { className: 'surface-card', style: { margin: '0 16px 12px', padding: 16, display: 'flex', flexDirection: 'column', gap: 10 } },
    React.createElement('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between' } },
      React.createElement('strong', { style: { fontSize: 14.5 } }, 'Manajemen User'),
      React.createElement('span', { className: 'badge-pill' }, filtered.length + ' akun')
    ),
    React.createElement('input', {
      className: 'field-input',
      type: 'text',
      placeholder: 'Cari username atau email...',
      value: q,
      onChange: (e) => setQ(e.target.value),
    }),
    React.createElement('div', { style: { maxHeight: 220, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6 } },
      filtered.length === 0
        ? React.createElement('p', { style: { fontSize: 12, color: 'var(--text-2)' } }, 'Belum ada user terdaftar.')
        : filtered.map((u) =>
            React.createElement('div', { key: u.id || u.uid || u.username, className: 'security-row' },
              React.createElement('div', { style: { minWidth: 0 } },
                React.createElement('div', { style: { fontWeight: 700, fontSize: 13 } }, '@' + (u.username || 'user')),
                React.createElement('div', { style: { fontSize: 11.5, color: 'var(--text-2)', overflow: 'hidden', textOverflow: 'ellipsis' } }, u.email || '-')
              ),
              React.createElement('span', { className: 'badge-pill ' + (u.role === 'admin' ? 'badge-new' : 'badge-done') }, u.role || 'user')
            )
          )
    )
  );
}

function ProfileScreen() {
  const { adminProfile, updateAdminProfile, isAdmin, isOwner, logout, currentUser, adminSlots, saveAdminSlots } = useApp();
  const [editMode, setEditMode] = useState(false);
  const [form, setForm] = useState({ ...adminProfile });
  const [photoError, setPhotoError] = useState(false);
  const [photoUploading, setPhotoUploading] = useState(false);
  const [showImgUrl, setShowImgUrl] = useState(false);
  const [openPopupIdx, setOpenPopupIdx] = useState(null);
  const [editingSlot, setEditingSlot] = useState(null);
  const photoFileRef = useRef();

  async function handlePhotoFile(e) {
    const file = e.target.files[0];
    if (!file) return;
    setPhotoUploading(true);
    try {
      const blob = await compressImage(file, 720, 0.82);
      const url = await uploadViaBackend({
        target: 'cloudinary',
        fileOrBlob: blob,
        fileName: 'avatar.jpg',
        fileId: 'avatar_' + Date.now(),
      });
      setForm((f) => ({ ...f, photo: url }));
      setPhotoError(false);
    } catch {
      showGlobalToast('Gagal upload foto');
    }
    setPhotoUploading(false);
  }

  async function handleSlotSave(slotData) {
    const cur = adminSlots || [];
    const next = editingSlot === 'new' ? [...cur, slotData] : cur.map((s, i) => (i === editingSlot.idx ? slotData : s));
    await saveAdminSlots(next);
    setEditingSlot(null);
    setOpenPopupIdx(null);
  }

  async function handleSlotDelete(idx) {
    await saveAdminSlots((adminSlots || []).filter((_, i) => i !== idx));
    setOpenPopupIdx(null);
  }

  if (editingSlot !== null) {
    return React.createElement(SlotEditSheet, {
      slot: editingSlot === 'new' ? null : editingSlot.slot,
      onClose: () => setEditingSlot(null),
      onSave: handleSlotSave,
    });
  }
  if (showImgUrl) {
    return React.createElement(ImgUrlScreen, { onClose: () => setShowImgUrl(false) });
  }

  const slots = adminSlots || [];

  return React.createElement('div', { className: 'screen', onClick: () => setOpenPopupIdx(null) },
    React.createElement('div', { className: 'section-head' },
      React.createElement('h1', { className: 'section-title' }, 'Info & Profil')
    ),
    isAdmin && !isOwner && React.createElement('div', { className: 'banner-box banner-info' },
      React.createElement(Icon, { name: 'lock', size: 15 }),
      React.createElement('span', null, 'Hanya Owner (Admin ZFirr) yang dapat mengedit profil utama.')
    ),
    React.createElement('div', { className: 'profile-hero' },
      React.createElement('span', { className: 'badge-pill', style: { background: 'var(--bg-2)', color: 'var(--text-2)' } }, isAdmin ? 'Admin' : 'Info Kreator'),
      React.createElement('div', {
        className: 'avatar-circle',
        style: { cursor: isOwner && editMode ? 'pointer' : 'default' },
        onClick: isOwner && editMode ? () => photoFileRef.current && photoFileRef.current.click() : undefined,
      },
        (editMode ? form.photo : adminProfile.photo) && !photoError
          ? React.createElement('img', { src: editMode ? form.photo : adminProfile.photo, alt: adminProfile.name, onError: () => setPhotoError(true) })
          : React.createElement(Icon, { name: 'user', size: 36 }),
        isOwner && editMode && React.createElement('div', { className: 'avatar-overlay' },
          React.createElement(Icon, { name: photoUploading ? 'loader' : 'camera', size: 20 })
        )
      ),
      isOwner && editMode && React.createElement('input', { ref: photoFileRef, type: 'file', accept: 'image/*', style: { display: 'none' }, onChange: handlePhotoFile }),

      editMode
        ? React.createElement('div', { style: { width: '100%', display: 'flex', flexDirection: 'column', gap: 8 } },
            React.createElement('input', { className: 'field-input', placeholder: 'Nama', value: form.name, onChange: (e) => setForm((f) => ({ ...f, name: e.target.value })) }),
            React.createElement('input', { className: 'field-input', placeholder: 'URL Foto Profil', value: form.photo, onChange: (e) => { setForm((f) => ({ ...f, photo: e.target.value })); setPhotoError(false); } }),
            React.createElement('input', { className: 'field-input', placeholder: 'Bio', value: form.bio, onChange: (e) => setForm((f) => ({ ...f, bio: e.target.value })) }),
            React.createElement('input', { className: 'field-input', placeholder: 'Link Bio', value: form.bioLink, onChange: (e) => setForm((f) => ({ ...f, bioLink: e.target.value })) }),
            React.createElement('input', { className: 'field-input', placeholder: 'TikTok URL', value: form.tiktok, onChange: (e) => setForm((f) => ({ ...f, tiktok: e.target.value })) }),
            React.createElement('input', { className: 'field-input', placeholder: 'YouTube URL', value: form.youtube, onChange: (e) => setForm((f) => ({ ...f, youtube: e.target.value })) }),
            React.createElement('input', { className: 'field-input', placeholder: 'Instagram URL', value: form.instagram, onChange: (e) => setForm((f) => ({ ...f, instagram: e.target.value })) }),
            React.createElement('input', { className: 'field-input', placeholder: 'Saweria URL', value: form.saweria, onChange: (e) => setForm((f) => ({ ...f, saweria: e.target.value })) })
          )
        : React.createElement(React.Fragment, null,
            React.createElement('h2', { style: { fontSize: 19, fontWeight: 800 } }, adminProfile.name),
            adminProfile.bio && React.createElement('p', { style: { fontSize: 13, color: 'var(--text-2)', maxWidth: 320 } }, adminProfile.bio),
            adminProfile.bioLink && React.createElement('a', { href: adminProfile.bioLink, target: '_blank', rel: 'noopener noreferrer', className: 'chip', style: { color: 'var(--accent)' } },
              React.createElement(Icon, { name: 'link', size: 13 }), formatLinkDisplay(adminProfile.bioLink)
            ),
            React.createElement('div', { className: 'social-links' },
              adminProfile.tiktok && React.createElement('a', { href: adminProfile.tiktok, target: '_blank', rel: 'noopener noreferrer', className: 'social-btn', title: 'TikTok' }, React.createElement(Icon, { name: 'tiktok', size: 18 })),
              adminProfile.youtube && React.createElement('a', { href: adminProfile.youtube, target: '_blank', rel: 'noopener noreferrer', className: 'social-btn', title: 'YouTube', style: { color: '#EF4444' } }, React.createElement(Icon, { name: 'youtube', size: 18 })),
              adminProfile.instagram && React.createElement('a', { href: adminProfile.instagram, target: '_blank', rel: 'noopener noreferrer', className: 'social-btn', title: 'Instagram', style: { color: '#EC4899' } }, React.createElement(Icon, { name: 'instagram', size: 18 })),
              adminProfile.saweria && React.createElement('a', { href: adminProfile.saweria, target: '_blank', rel: 'noopener noreferrer', className: 'social-btn', title: 'Saweria', style: { color: '#F59E0B' } }, React.createElement(Icon, { name: 'coffee', size: 18 }))
            )
          ),

      (slots.length > 0 || isOwner) && React.createElement('div', { className: 'admin-slots-row' },
        slots.map((slot, idx) =>
          React.createElement('div', { key: idx, style: { position: 'relative' } },
            React.createElement('button', {
              type: 'button',
              className: 'slot-avatar-btn',
              style: { border: '2px solid ' + (slot.outlineColor || 'var(--accent)') },
              onClick: (e) => { e.stopPropagation(); setOpenPopupIdx(openPopupIdx === idx ? null : idx); },
            },
              slot.photo
                ? React.createElement('img', { src: slot.photo, alt: slot.name })
                : React.createElement(Icon, { name: 'user', size: 18 })
            ),
            openPopupIdx === idx && React.createElement('div', { className: 'slot-popover', onClick: (e) => e.stopPropagation() },
              React.createElement('span', { className: 'badge-pill', style: { background: 'var(--bg-2)' } }, slot.role || `Admin ${idx + 2}`),
              React.createElement('strong', { style: { fontSize: 14 } }, slot.name),
              slot.bio && React.createElement('p', { style: { fontSize: 11.5, color: 'var(--text-2)', textAlign: 'center' } }, slot.bio),
              isOwner && React.createElement('div', { style: { display: 'flex', gap: 6, width: '100%', marginTop: 6 } },
                React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1, height: 32, fontSize: 12 }, onClick: () => { setEditingSlot({ slot, idx }); setOpenPopupIdx(null); } }, 'Edit'),
                React.createElement('button', { type: 'button', className: 'btn btn-danger', style: { flex: 1, height: 32, fontSize: 12 }, onClick: () => handleSlotDelete(idx) }, 'Hapus')
              )
            )
          )
        ),
        isOwner && slots.length < 3 && React.createElement('button', {
          type: 'button',
          className: 'slot-avatar-btn',
          style: { border: '1.5px dashed var(--border-strong)', color: 'var(--text-2)' },
          onClick: (e) => { e.stopPropagation(); setEditingSlot('new'); },
        }, React.createElement(Icon, { name: 'plus', size: 17 }))
      )
    ),

    React.createElement('div', { style: { padding: '0 16px 12px', display: 'flex', gap: 8, flexWrap: 'wrap' } },
      isOwner && (editMode
        ? React.createElement(React.Fragment, null,
            React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { flex: 1 }, onClick: () => { updateAdminProfile(form); setEditMode(false); showGlobalToast('Profil disimpan'); } }, 'Simpan'),
            React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1 }, onClick: () => { setForm({ ...adminProfile }); setEditMode(false); } }, 'Batal')
          )
        : React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1 }, onClick: () => setEditMode(true) },
            React.createElement(Icon, { name: 'edit', size: 15 }), ' Edit Profil'
          )),
      isOwner && React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1 }, onClick: () => setShowImgUrl(true) },
        React.createElement(Icon, { name: 'image', size: 15 }), ' IMG → URL'
      ),
      currentUser && React.createElement('button', { type: 'button', className: 'btn btn-danger', style: { flex: 1 }, onClick: logout },
        React.createElement(Icon, { name: 'logout', size: 15 }), ' Keluar'
      )
    ),

    React.createElement(AccountSecuritySection, null),
    React.createElement(AdminUserManagementSection, null),
    React.createElement(AppSettingsSection, null),
    React.createElement(FAQSection, null)
  );
}

// ==================== FILE VAULT SCREEN ====================
const FOLDER_COLORS = ['#FF6B35', '#FF3D6E', '#22C55E', '#3B82F6', '#F59E0B', '#A78BFA', '#F5F5F5'];

function FolderPanel({ mode, initial, onClose, onSave }) {
  const DEFAULT_EMOJIS = ['📁', '🎮', '🖼️', '🎵', '📦', '⚔️', '🐉', '🏠', '💎', '🔧'];
  const [form, setForm] = useState({
    name: initial?.name || '',
    icon: initial?.icon || '📁',
    iconType: initial?.iconType || 'emoji',
    iconUrl: initial?.iconUrl || '',
    iconData: initial?.iconData || '',
    color: initial?.color || '#FF6B35',
    tags: initial?.tags || [],
  });
  const [tagInput, setTagInput] = useState('');

  function addTag() {
    const t = tagInput.trim().replace(/^#/, '').toLowerCase();
    if (t && !form.tags.includes(t) && form.tags.length < 8) setForm((f) => ({ ...f, tags: [...f.tags, t] }));
    setTagInput('');
  }

  return React.createElement('div', { className: 'modal-overlay', onClick: onClose },
    React.createElement('div', { className: 'modal-sheet', role: 'dialog', 'aria-modal': 'true', onClick: (e) => e.stopPropagation() },
      React.createElement('div', { className: 'modal-body' },
        React.createElement('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' } },
          React.createElement('strong', { style: { fontSize: 16 } }, mode === 'add' ? 'Folder Baru' : 'Edit Folder'),
          React.createElement('button', { type: 'button', className: 'icon-btn', onClick: onClose }, React.createElement(Icon, { name: 'x', size: 16 }))
        ),
        React.createElement('input', { className: 'field-input', placeholder: 'Nama folder *', value: form.name, onChange: (e) => setForm((f) => ({ ...f, name: e.target.value })) }),
        React.createElement('div', { style: { display: 'flex', gap: 6, flexWrap: 'wrap' } },
          DEFAULT_EMOJIS.map((em) =>
            React.createElement('button', {
              key: em, type: 'button',
              style: { fontSize: 20, padding: 6, borderRadius: 8, background: form.icon === em ? 'var(--surface-hover)' : 'transparent', border: form.icon === em ? '1px solid var(--accent)' : '1px solid transparent' },
              onClick: () => setForm((f) => ({ ...f, iconType: 'emoji', icon: em })),
            }, em)
          )
        ),
        React.createElement('div', { style: { display: 'flex', gap: 8 } },
          FOLDER_COLORS.map((c) =>
            React.createElement('button', {
              key: c, type: 'button',
              style: { width: 24, height: 24, borderRadius: '50%', background: c, border: form.color === c ? '2px solid #fff' : 'none' },
              onClick: () => setForm((f) => ({ ...f, color: c })),
            })
          )
        ),
        React.createElement('div', { style: { display: 'flex', gap: 8 } },
          React.createElement('input', { className: 'field-input', placeholder: 'Tambah tag (#3d...)', value: tagInput, onChange: (e) => setTagInput(e.target.value), onKeyDown: (e) => e.key === 'Enter' && addTag() }),
          React.createElement('button', { type: 'button', className: 'btn btn-secondary', onClick: addTag }, React.createElement(Icon, { name: 'plus', size: 15 }))
        ),
        form.tags.length > 0 && React.createElement('div', { style: { display: 'flex', gap: 6, flexWrap: 'wrap' } },
          form.tags.map((t) =>
            React.createElement('span', { key: t, className: 'chip', onClick: () => setForm((f) => ({ ...f, tags: f.tags.filter((x) => x !== t) })) }, `#${t} ×`)
          )
        ),
        React.createElement('div', { style: { display: 'flex', gap: 8 } },
          React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1 }, onClick: onClose }, 'Batal'),
          React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { flex: 1 }, disabled: !form.name.trim(), onClick: () => onSave(form) }, 'Simpan')
        )
      )
    )
  );
}

function FilesPanel({ onClose, onSave }) {
  const [queued, setQueued] = useState([]);
  const [uploading, setUploading] = useState(false);
  const [prog, setProg] = useState({});
  const fileRef = useRef();

  function handleFiles(fileList) {
    const arr = Array.from(fileList).slice(0, 10 - queued.length);
    const valid = arr.filter((f) => f.size <= 1073741824);
    if (valid.length < arr.length) showGlobalToast('Sebagian file melebihi batas 1GB');
    setQueued((prev) => [...prev, ...valid.map((f) => ({ name: f.name, size: f.size, blob: f }))].slice(0, 10));
  }

  async function handleSave() {
    if (!queued.length) return;
    setUploading(true);
    await onSave(queued.map((f, i) => ({ ...f, onProgress: (pct) => setProg((p) => ({ ...p, [i]: pct })) })));
    setUploading(false);
  }

  return React.createElement('div', { className: 'modal-overlay', onClick: onClose },
    React.createElement('div', { className: 'modal-sheet', role: 'dialog', 'aria-modal': 'true', onClick: (e) => e.stopPropagation() },
      React.createElement('div', { className: 'modal-body' },
        React.createElement('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' } },
          React.createElement('strong', { style: { fontSize: 16 } }, 'Tambah File (maks. 10)'),
          React.createElement('button', { type: 'button', className: 'icon-btn', disabled: uploading, onClick: onClose }, React.createElement(Icon, { name: 'x', size: 16 }))
        ),
        React.createElement('input', { ref: fileRef, type: 'file', multiple: true, style: { display: 'none' }, onChange: (e) => handleFiles(e.target.files) }),
        !uploading && queued.length < 10 && React.createElement('div', { className: 'upload-drop', onClick: () => fileRef.current && fileRef.current.click() },
          React.createElement(Icon, { name: 'upload', size: 24 }),
          React.createElement('span', { style: { fontSize: 12 } }, 'Ketuk untuk pilih file')
        ),
        queued.map((f, i) =>
          React.createElement('div', { key: i, style: { padding: '8px 10px', background: 'var(--bg-2)', borderRadius: 'var(--r-sm)', display: 'flex', alignItems: 'center', gap: 8 } },
            React.createElement(Icon, { name: 'file', size: 15 }),
            React.createElement('div', { style: { flex: 1, minWidth: 0 } },
              React.createElement('div', { className: 'list-title', style: { fontSize: 12.5 } }, f.name),
              uploading && prog[i] != null && React.createElement('div', { className: 'progress-track', style: { marginTop: 4 } },
                React.createElement('div', { className: 'progress-fill', style: { width: prog[i] + '%' } })
              )
            ),
            React.createElement('span', { style: { fontSize: 11, color: 'var(--text-muted)' } }, fmtSize(f.size)),
            !uploading && React.createElement('button', { type: 'button', onClick: () => setQueued((p) => p.filter((_, j) => j !== i)) }, React.createElement(Icon, { name: 'x', size: 14 }))
          )
        ),
        React.createElement('div', { style: { display: 'flex', gap: 8 } },
          React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1 }, disabled: uploading, onClick: onClose }, 'Batal'),
          queued.length > 0 && React.createElement('button', { type: 'button', className: 'btn btn-primary', style: { flex: 1 }, disabled: uploading, onClick: handleSave }, uploading ? 'Mengupload...' : `Simpan (${queued.length})`)
        )
      )
    )
  );
}

function FileVaultScreen({ onClose, searchQuery: externalQuery }) {
  const { isAdmin } = useApp();
  const [data, setData] = useState({ folders: [] });
  const [loading, setLoading] = useState(true);
  const [selectMode, setSelectMode] = useState(false);
  const [selectedFolders, setSelectedFolders] = useState([]);
  const [localSearch, setLocalSearch] = useState('');
  const [modal, setModal] = useState(null);
  useModalLock(Boolean(modal), () => setModal(null));

  useEffect(() => {
    const db = window.__db;
    if (!db) {
      setData(Storage.get('zf_vault_data', { folders: [] }));
      setLoading(false);
      return;
    }
    db.collection('vault').doc('folders').get().then((snap) => {
      setData({ folders: snap.exists ? snap.data().folders || [] : [] });
      setLoading(false);
    }).catch(() => {
      setData(Storage.get('zf_vault_data', { folders: [] }));
      setLoading(false);
    });
  }, []);

  async function persistData(newData) {
    const stripped = {
      folders: (newData.folders || []).map((f) => ({
        ...f,
        files: (f.files || []).map(({ dataUrl, ...rest }) => rest),
      })),
    };
    const db = window.__db;
    if (db) {
      try { await db.collection('vault').doc('folders').set(stripped); } catch {
        showGlobalToast('Gagal menyinkronkan FileVault ke server', 'error');
      }
    }
    Storage.set('zf_vault_data', stripped);
  }

  function updateData(fn) {
    setData((prev) => {
      const next = fn(JSON.parse(JSON.stringify(prev)));
      persistData(next);
      return next;
    });
  }

  const q = (localSearch || externalQuery || '').trim().toLowerCase();
  const filtered = useMemo(() => {
    if (!q) return data.folders;
    return data.folders.filter((f) =>
      (f.name || '').toLowerCase().includes(q) ||
      (f.tags || []).some((t) => t.toLowerCase().includes(q.replace('#', ''))) ||
      (f.files || []).some((file) => (file.name || '').toLowerCase().includes(q))
    );
  }, [data, q]);

  return React.createElement('div', { className: 'screen' },
    React.createElement('header', { className: 'top-header' },
      React.createElement('button', { type: 'button', className: 'icon-btn', onClick: onClose }, React.createElement(Icon, { name: 'arrowLeft', size: 16 })),
      React.createElement('span', { className: 'brand-name', style: { flex: 1 } }, 'FileVault'),
      React.createElement('div', { className: 'header-actions' },
        isAdmin && selectMode && React.createElement('button', { type: 'button', className: 'icon-btn', onClick: () => setSelectedFolders(data.folders.map((f) => f.id)) }, React.createElement(Icon, { name: 'checkDouble', size: 15 })),
        isAdmin && selectMode && selectedFolders.length > 0 && React.createElement('button', { type: 'button', className: 'icon-btn danger', onClick: () => setModal({ type: 'confirmDelete', ids: selectedFolders }) }, React.createElement(Icon, { name: 'trash', size: 15 })),
        isAdmin && data.folders.length > 0 && React.createElement('button', { type: 'button', className: 'icon-btn' + (selectMode ? ' active' : ''), onClick: () => { setSelectMode((s) => !s); setSelectedFolders([]); } }, React.createElement(Icon, { name: 'listCheck', size: 15 })),
        isAdmin && !selectMode && React.createElement('button', { type: 'button', className: 'icon-btn active', onClick: () => setModal('addFolder') }, React.createElement(Icon, { name: 'plus', size: 16 }))
      )
    ),
    React.createElement('div', { className: 'search-section' },
      React.createElement('div', { className: 'search-box' },
        React.createElement(Icon, { name: 'search', size: 16 }),
        React.createElement('input', { type: 'text', placeholder: 'Cari folder, file, tag...', value: localSearch, onChange: (e) => setLocalSearch(e.target.value) })
      )
    ),
    loading
      ? React.createElement('div', { className: 'empty-box' }, React.createElement(Icon, { name: 'loader', size: 28 }), React.createElement('p', null, 'Memuat FileVault...'))
      : filtered.length === 0
        ? React.createElement('div', { className: 'empty-box' }, React.createElement(Icon, { name: 'folder', size: 36 }), React.createElement('p', null, 'Belum ada folder'))
        : React.createElement('div', { style: { padding: '0 16px', display: 'flex', flexDirection: 'column', gap: 10 } },
            filtered.map((folder) => {
              const isSel = selectedFolders.includes(folder.id);
              return React.createElement('div', { key: folder.id, className: 'surface-card', style: { margin: 0, borderLeft: '3px solid ' + (folder.color || 'var(--accent)') } },
                React.createElement('div', { style: { display: 'flex', alignItems: 'center', gap: 10, cursor: 'pointer' }, onClick: () => !selectMode && updateData((d) => { const f = d.folders.find((x) => x.id === folder.id); if (f) f.expanded = !f.expanded; return d; }) },
                  selectMode && React.createElement('div', {
                    className: 'checkbox-box' + (isSel ? ' checked' : ''),
                    onClick: (e) => { e.stopPropagation(); setSelectedFolders((s) => (isSel ? s.filter((x) => x !== folder.id) : [...s, folder.id])); },
                  }, isSel && React.createElement(Icon, { name: 'check', size: 12 })),
                  React.createElement('span', { style: { fontSize: 20 } }, folder.icon || '📁'),
                  React.createElement('div', { style: { flex: 1, minWidth: 0 } },
                    React.createElement('div', { className: 'list-title' }, folder.name),
                    React.createElement('div', { className: 'list-sub' }, `${(folder.files || []).length} file`)
                  ),
                  isAdmin && React.createElement('button', {
                    type: 'button',
                    className: 'icon-btn' + (folder.locked ? ' danger' : ''),
                    style: { width: 30, height: 30 },
                    onClick: (e) => { e.stopPropagation(); updateData((d) => { const f = d.folders.find((x) => x.id === folder.id); if (f) { f.locked = !f.locked; (f.files || []).forEach((x) => { x.locked = f.locked; }); } return d; }); },
                  }, React.createElement(Icon, { name: folder.locked ? 'lock' : 'unlock', size: 13 })),
                  isAdmin && React.createElement('button', {
                    type: 'button',
                    className: 'icon-btn',
                    style: { width: 30, height: 30 },
                    onClick: (e) => { e.stopPropagation(); setModal({ type: 'editFolder', folder }); },
                  }, React.createElement(Icon, { name: 'edit', size: 13 })),
                  React.createElement(Icon, { name: folder.expanded ? 'chevronUp' : 'chevronDown', size: 15 })
                ),
                folder.expanded && React.createElement('div', { style: { borderTop: '1px solid var(--border)', paddingTop: 8, display: 'flex', flexDirection: 'column', gap: 6 } },
                  folder.locked && !isAdmin
                    ? React.createElement('p', { style: { fontSize: 12, color: 'var(--danger)', textAlign: 'center', padding: 8 } }, 'Folder dikunci')
                    : React.createElement(React.Fragment, null,
                        (folder.files || []).map((file) =>
                          React.createElement('div', { key: file.id, style: { display: 'flex', alignItems: 'center', gap: 8, padding: '6px 0' } },
                            React.createElement(Icon, { name: 'file', size: 15 }),
                            React.createElement('div', { style: { flex: 1, minWidth: 0 } },
                              React.createElement('div', { className: 'list-title', style: { fontSize: 12.5 } }, file.name),
                              React.createElement('div', { className: 'list-sub' }, fmtSize(file.size))
                            ),
                            (!file.locked || isAdmin) && file.downloadUrl && React.createElement('a', { href: file.downloadUrl, target: '_blank', rel: 'noopener noreferrer', download: file.name, className: 'icon-btn', style: { width: 30, height: 30 } }, React.createElement(Icon, { name: 'download', size: 14 })),
                            isAdmin && React.createElement('button', {
                              type: 'button',
                              className: 'icon-btn danger',
                              style: { width: 30, height: 30 },
                              onClick: () => updateData((d) => { const f = d.folders.find((x) => x.id === folder.id); if (f) f.files = (f.files || []).filter((x) => x.id !== file.id); return d; }),
                            }, React.createElement(Icon, { name: 'trash', size: 13 }))
                          )
                        ),
                        isAdmin && React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { height: 36, fontSize: 12.5 }, onClick: () => setModal({ type: 'addFiles', folderId: folder.id }) },
                          React.createElement(Icon, { name: 'plus', size: 14 }), ' Tambah File'
                        )
                      )
                )
              );
            })
          ),

    modal === 'addFolder' && React.createElement(FolderPanel, {
      mode: 'add',
      onClose: () => setModal(null),
      onSave: (fd) => { updateData((d) => { d.folders.push({ id: Date.now().toString(), ...fd, files: [], expanded: false }); return d; }); setModal(null); },
    }),
    modal && modal.type === 'editFolder' && React.createElement(FolderPanel, {
      mode: 'edit',
      initial: modal.folder,
      onClose: () => setModal(null),
      onSave: (fd) => { updateData((d) => { const idx = d.folders.findIndex((x) => x.id === modal.folder.id); if (idx >= 0) d.folders[idx] = { ...d.folders[idx], ...fd }; return d; }); setModal(null); },
    }),
    modal && modal.type === 'addFiles' && React.createElement(FilesPanel, {
      onClose: () => setModal(null),
      onSave: async (files) => {
        const uploaded = await Promise.all(files.map(async (f) => {
          const fid = Date.now().toString() + Math.random().toString(36).slice(2);
          try {
            const url = await VaultStorage.upload(fid, f.blob, f.name, f.onProgress);
            return { id: fid, name: f.name, size: f.size, locked: false, downloadUrl: url };
          } catch {
            return { id: fid, name: f.name, size: f.size, locked: false, downloadUrl: null };
          }
        }));
        updateData((d) => { const f = d.folders.find((x) => x.id === modal.folderId); if (f) (f.files = f.files || []).push(...uploaded); return d; });
        setModal(null);
      },
    }),
    modal && modal.type === 'confirmDelete' && React.createElement('div', { className: 'modal-overlay', style: { alignItems: 'center', padding: 16 }, onClick: () => setModal(null) },
      React.createElement('div', { className: 'surface-card', style: { width: '100%', maxWidth: 340, margin: 0, textAlign: 'center' }, onClick: (e) => e.stopPropagation() },
        React.createElement('strong', { style: { fontSize: 15 } }, `Hapus ${modal.ids.length} folder?`),
        React.createElement('p', { style: { fontSize: 12.5, color: 'var(--text-2)' } }, 'Semua file di dalamnya akan ikut terhapus.'),
        React.createElement('div', { style: { display: 'flex', gap: 8 } },
          React.createElement('button', { type: 'button', className: 'btn btn-secondary', style: { flex: 1 }, onClick: () => setModal(null) }, 'Batal'),
          React.createElement('button', { type: 'button', className: 'btn btn-danger', style: { flex: 1 }, onClick: () => { updateData((d) => { d.folders = d.folders.filter((x) => !modal.ids.includes(x.id)); return d; }); setSelectedFolders([]); setSelectMode(false); setModal(null); } }, 'Hapus')
        )
      )
    )
  );
}

// ==================== APP & ERROR BOUNDARY ====================
class ErrorBoundary extends React.Component {
  constructor(props) { super(props); this.state = { hasError: false }; }
  static getDerivedStateFromError() { return { hasError: true }; }
  componentDidCatch(err) { console.error('[ZFApp Error]', err); }
  render() {
    if (this.state.hasError) {
      return React.createElement('div', { className: 'empty-box', style: { minHeight: '100dvh', justifyContent: 'center' } },
        React.createElement(Icon, { name: 'alert', size: 40, color: 'var(--danger)' }),
        React.createElement('p', null, 'Terjadi kesalahan. Silakan muat ulang.'),
        React.createElement('button', { type: 'button', className: 'btn btn-primary', onClick: () => window.location.reload() }, 'Muat Ulang')
      );
    }
    return this.props.children;
  }
}

function App() {
  const { currentUser, authReady, activeTab, popup, editingItem, setEditingItem, updateContent, swUpdateReg, applySwUpdate } = useApp();
  const [splash, setSplash] = useState(true);

  if (splash || !authReady) return React.createElement(SplashScreen, { onDone: () => setSplash(false) });
  if (!currentUser) return React.createElement(LoginScreen, null);

  function renderScreen() {
    switch (activeTab) {
      case 'notif': return React.createElement(NotificationsScreen, null);
      case 'profile': return React.createElement(ProfileScreen, null);
      case 'wishlist': return React.createElement(WishlistScreen, null);
      case 'upload': return React.createElement(UploadScreen, null);
      case 'request': return React.createElement(RequestScreen, null);
      default: return React.createElement(HomeScreen, null);
    }
  }

  return React.createElement('div', { className: 'app-shell' },
    swUpdateReg && React.createElement('div', { className: 'update-banner' },
      React.createElement('span', null, 'Versi baru tersedia'),
      React.createElement('button', { type: 'button', onClick: applySwUpdate }, 'Perbarui')
    ),
    React.createElement('main', { className: 'page-scroll' }, renderScreen()),
    popup && React.createElement(ContentPopup, null),
    editingItem && React.createElement(EditModal, {
      item: editingItem,
      onClose: () => setEditingItem(null),
      onSave: (id, updates) => { updateContent(id, updates); setEditingItem(null); },
    }),
    React.createElement(LoginRequiredModal, null),
    React.createElement(BottomNav, null)
  );
}

ReactDOM.render(
  React.createElement(ErrorBoundary, null,
    React.createElement(AppProvider, null,
      React.createElement(App, null)
    )
  ),
  document.getElementById('root')
);
