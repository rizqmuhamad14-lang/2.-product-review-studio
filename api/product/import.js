
import dns from 'node:dns/promises';
import net from 'node:net';

const TIMEOUT = 12000;
const MAX_BYTES = 2500000;

const KNOWN_HOSTS = [
  'shopee.co.id', 'shopee.com', 'shopee.vn', 'shopee.ph',
  'shopee.sg', 'shopee.com.my', 'shopee.co.th', 'shopee.tw',
  'tokopedia.com', 'tiktok.com', 'tiktokshop.com',
  'lazada.co.id', 'lazada.com', 'lazada.vn',
  'lazada.com.ph', 'lazada.com.my', 'lazada.co.th',
  'lazada.sg', 'blibli.com', 'bukalapak.com',
  'jd.id', 'zalora.co.id', 'ralali.com',
  'amazon.com', 'amazon.co.uk', 'amazon.sg',
  'ebay.com', 'aliexpress.com'
];

const EXTRA_HOSTS = (process.env.EXTRA_ALLOWED_HOSTS || '')
  .split(',').map(x => x.trim().toLowerCase()).filter(Boolean);

const ALLOWED_HOSTS = [...KNOWN_HOSTS, ...EXTRA_HOSTS];

function send(res, status, data) {
  return res.status(status).json(data);
}

function isAllowedHost(host) {
  return ALLOWED_HOSTS.some(
    d => host === d || host.endsWith('.' + d)
  );
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) || p[0] >= 224;
  }

  if (net.isIPv6(ip)) {
    const s = ip.toLowerCase();
    return s === '::1' || s === '::' ||
      s.startsWith('fc') || s.startsWith('fd') ||
      s.startsWith('fe8') || s.startsWith('fe9') ||
      s.startsWith('fea') || s.startsWith('feb') ||
      s.startsWith('::ffff:127.') ||
      s.startsWith('::ffff:10.');
  }

  return true;
}

async function validateUrl(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error('URL produk tidak valid.');
  }

  if (!['http:', 'https:'].includes(u.protocol))
    throw new Error('Hanya URL HTTP/HTTPS yang didukung.');

  if (u.username || u.password)
    throw new Error('URL dengan username/password tidak diizinkan.');

  if (!isAllowedHost(u.hostname.toLowerCase()))
    throw new Error('Domain marketplace belum diizinkan.');

  const records = await dns.lookup(u.hostname, {
    all: true,
    verbatim: true
  });

  if (!records.length || records.some(r => isPrivateIp(r.address)))
    throw new Error('Alamat tujuan tidak aman.');

  return u;
}

async function safeFetch(raw) {
  let current = raw;

  for (let i = 0; i < 4; i++) {
    const u = await validateUrl(current);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT);

    let response;

    try {
      response = await fetch(u, {
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'Mozilla/5.0 ProductReviewStudio/1.0',
          'Accept': 'text/html,application/xhtml+xml,application/ld+json;q=0.9,*/*;q=0.5',
          'Accept-Language': 'id-ID,id;q=0.9,en;q=0.7'
        }
      });
    } catch (e) {
      if (e.name === 'AbortError')
        throw new Error('Waktu membaca halaman habis.');

      throw new Error('Marketplace tidak dapat diakses dari server.');
    } finally {
      clearTimeout(timer);
    }

    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get('location');
      if (!location) throw new Error('Alamat pengalihan tidak ditemukan.');

      current = new URL(location, u).toString();
      continue;
    }

    if (!response.ok)
      throw new Error(`Marketplace merespons HTTP ${response.status}.`);

    const type = response.headers.get('content-type') || '';
    if (!/text\/html|application\/xhtml\+xml/i.test(type))
      throw new Error('URL bukan halaman produk HTML.');

    const declared = Number(response.headers.get('content-length') || 0);
    if (declared > MAX_BYTES)
      throw new Error('Halaman terlalu besar.');

    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      total += value.byteLength;
      if (total > MAX_BYTES) {
        await reader.cancel();
        throw new Error('Halaman terlalu besar.');
      }

      chunks.push(value);
    }

    const bytes = new Uint8Array(total);
    let offset = 0;

    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }

    return {
      html: new TextDecoder('utf-8').decode(bytes),
      finalUrl: u.toString()
    };
  }

  throw new Error('Terlalu banyak pengalihan URL.');
}

function clean(s = '') {
  return String(s)
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/\s+/g, ' ')
    .trim();
}

function meta(html, key) {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(
    `<meta\\b(?=[^>]*(?:property|name)=["']${escaped}["'])[^>]*content=["']([^"']*)["'][^>]*>`,
    'i'
  );

  return clean((html.match(re) || [])[1] || '');
}

function walkProduct(x, out = []) {
  if (!x) return out;

  if (Array.isArray(x)) {
    for (const v of x) walkProduct(v, out);
    return out;
  }

  if (typeof x !== 'object') return out;

  const t = x['@type'];
  const types = Array.isArray(t) ? t : [t];

  if (types.some(v => /Product/i.test(String(v || ''))))
    out.push(x);

  if (x['@graph']) walkProduct(x['@graph'], out);

  return out;
}

function parseJsonLd(html) {
  const found = [];
  const re = /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let m;

  while ((m = re.exec(html))) {
    try {
      found.push(...walkProduct(JSON.parse(m[1].trim())));
    } catch {}
  }

  return found[0] || {};
}

function asText(v) {
  if (typeof v === 'string' || typeof v === 'number')
    return String(v);

  if (Array.isArray(v))
    return v.map(asText).filter(Boolean).join(', ');

  if (v && typeof v === 'object')
    return String(v.name || v.value || v['@value'] || '');

  return '';
}

function asImages(v) {
  const a = Array.isArray(v) ? v : [v];

  return [...new Set(a.map(x =>
    typeof x === 'string' ? x : (x?.url || x?.contentUrl || '')
  ).filter(x => /^https?:\/\//i.test(x)))].slice(0, 15);
}

function extract(html, finalUrl) {
  const p = parseJsonLd(html);

  const title = clean(
    p.name || meta(html, 'og:title') ||
    meta(html, 'twitter:title') ||
    (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || ''
  );

  const description = clean(
    p.description || meta(html, 'og:description') ||
    meta(html, 'description')
  );

  const image = asImages(p.image).concat(
    asImages(meta(html, 'og:image'))
  );

  const offers = Array.isArray(p.offers)
    ? (p.offers[0] || {})
    : (p.offers || {});

  const specs = {};

  for (const key of ['sku', 'mpn', 'color', 'material', 'size', 'weight']) {
    if (p[key]) specs[key] = asText(p[key]?.value || p[key]);
  }

  return {
    name: title,
    title,
    description,
    images: [...new Set(image)],
    image: image[0] || '',
    brand: asText(p.brand?.name || p.brand),
    category: asText(p.category),
    price: asText(offers.price || offers.lowPrice ||
      meta(html, 'product:price:amount')),
    currency: asText(offers.priceCurrency ||
      meta(html, 'product:price:currency')),
    seller: asText(offers.seller?.name || offers.seller),
    stock: asText(offers.availability).split('/').pop(),
    color: asText(p.color),
    specifications: specs,
    variants: [],
    sourceUrl: finalUrl,
    extraction: {
      method: Object.keys(p).length
        ? 'JSON-LD + metadata'
        : 'Open Graph / HTML metadata',
      structuredProduct: Object.keys(p).length > 0
    }
  };
}

function detectMarketplace(host) {
  if (/shopee\./i.test(host)) return 'Shopee';
  if (/tokopedia\.com$/i.test(host)) return 'Tokopedia';
  if (/tiktok(shop)?\.com$/i.test(host)) return 'TikTok Shop';
  if (/lazada\./i.test(host)) return 'Lazada';
  return 'Marketplace / toko online lain';
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return send(res, 405, { error: 'Method tidak diizinkan.' });
  }

  const origin = req.headers.origin;
  const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
    .split(',').map(x => x.trim()).filter(Boolean);

  if (origin && allowedOrigins.length && !allowedOrigins.includes(origin))
    return send(res, 403, { error: 'Origin tidak diizinkan oleh CORS.' });

  if (origin && allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }

  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') return res.status(204).end();

  let body = req.body;

  if (typeof body === 'string') {
    try {
      body = JSON.parse(body);
    } catch {
      return send(res, 400, { error: 'Body harus berupa JSON.' });
    }
  }

  if (!body || typeof body.url !== 'string' || body.url.length > 3000)
    return send(res, 400, { error: 'Field url wajib berupa URL yang valid.' });

  try {
    const { html, finalUrl } = await safeFetch(body.url);
    const product = extract(html, finalUrl);

    if (!product.name)
      return send(res, 422, {
        error: 'Nama produk tidak ditemukan. Halaman mungkin membutuhkan login atau memblokir akses otomatis.'
      });

    return send(res, 200, {
      ok: true,
      marketplace: detectMarketplace(new URL(finalUrl).hostname),
      product,
      notice: 'Periksa kembali harga, variasi, stok, dan spesifikasi sebelum digunakan.'
    });
  } catch (e) {
    return send(res, 422, {
      error: e.message || 'Gagal membaca halaman produk.'
    });
  }
}

