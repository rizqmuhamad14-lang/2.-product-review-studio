import http from 'node:http';
import dns from 'node:dns/promises';
import net from 'node:net';

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const TIMEOUT = Number(process.env.REQUEST_TIMEOUT_MS || 12000);
const MAX_BYTES = Number(process.env.MAX_HTML_BYTES || 2_500_000);
const ALLOWED_ORIGINS = new Set((process.env.ALLOWED_ORIGINS || 'http://localhost:5500,http://127.0.0.1:5500').split(',').map(x => x.trim()).filter(Boolean));
const KNOWN_HOSTS = [
  'shopee.co.id','shopee.com','shopee.vn','shopee.ph','shopee.sg','shopee.com.my','shopee.co.th','shopee.tw',
  'tokopedia.com','tiktok.com','tiktokshop.com','lazada.co.id','lazada.com','lazada.vn','lazada.com.ph','lazada.com.my','lazada.co.th','lazada.sg',
  'blibli.com','bukalapak.com','jd.id','zalora.co.id','ralali.com','amazon.com','amazon.co.uk','amazon.sg','ebay.com','aliexpress.com'
];
const EXTRA_HOSTS = (process.env.EXTRA_ALLOWED_HOSTS || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
const ALLOWED_HOSTS = [...KNOWN_HOSTS, ...EXTRA_HOSTS];
const requestCounts = new Map();

function send(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, { 'Content-Type':'application/json; charset=utf-8', 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff' });
  res.end(body);
}
function isAllowedHost(host) { return ALLOWED_HOSTS.some(d => host === d || host.endsWith('.' + d)); }
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    return p[0] === 10 || p[0] === 127 || p[0] === 0 || (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || p[0] >= 224;
  }
  if (net.isIPv6(ip)) {
    const s = ip.toLowerCase();
    return s === '::1' || s === '::' || s.startsWith('fc') || s.startsWith('fd') || s.startsWith('fe8') || s.startsWith('fe9') || s.startsWith('fea') || s.startsWith('feb') || s.startsWith('::ffff:127.') || s.startsWith('::ffff:10.');
  }
  return true;
}
async function validateUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error('URL produk tidak valid.'); }
  if (!['http:','https:'].includes(u.protocol)) throw new Error('Hanya URL HTTP/HTTPS yang didukung.');
  if (u.username || u.password) throw new Error('URL dengan username/password tidak diizinkan.');
  if (!isAllowedHost(u.hostname.toLowerCase())) throw new Error('Domain belum diizinkan. Tambahkan domain marketplace tersebut ke EXTRA_ALLOWED_HOSTS pada backend.');
  const records = await dns.lookup(u.hostname, { all:true, verbatim:true });
  if (!records.length || records.some(r => isPrivateIp(r.address))) throw new Error('Alamat tujuan tidak aman atau tidak dapat diverifikasi.');
  return u;
}
async function safeFetch(raw) {
  let current = raw;
  for (let i=0; i<4; i++) {
    const u = await validateUrl(current);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT);
    let response;
    try {
      response = await fetch(u, { redirect:'manual', signal:controller.signal, headers:{
        'User-Agent':'Mozilla/5.0 (compatible; ProductReviewStudio/1.0; +https://localhost)',
        'Accept':'text/html,application/xhtml+xml,application/ld+json;q=0.9,*/*;q=0.5',
        'Accept-Language':'id-ID,id;q=0.9,en;q=0.7'
      }});
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('Waktu membaca halaman habis. Coba lagi atau gunakan URL produk lain.');
      throw new Error('Halaman tidak dapat diakses dari server. Marketplace mungkin membatasi akses otomatis.');
    } finally { clearTimeout(timer); }
    if ([301,302,303,307,308].includes(response.status)) {
      const location = response.headers.get('location');
      if (!location) throw new Error('Marketplace mengirim pengalihan tanpa alamat tujuan.');
      current = new URL(location, u).toString();
      continue;
    }
    if (!response.ok) throw new Error(`Marketplace merespons HTTP ${response.status}. Bisa jadi halaman membutuhkan login atau memblokir bot.`);
    const type = response.headers.get('content-type') || '';
    if (!/text\/html|application\/xhtml\+xml/i.test(type)) throw new Error('URL tidak mengarah ke halaman produk HTML yang dapat dibaca.');
    const declared = Number(response.headers.get('content-length') || 0);
    if (declared > MAX_BYTES) throw new Error('Halaman terlalu besar untuk diproses.');
    const reader = response.body.getReader(); let chunks=[]; let total=0;
    while (true) {
      const {done,value} = await reader.read(); if (done) break;
      total += value.byteLength; if (total > MAX_BYTES) { await reader.cancel(); throw new Error('Halaman terlalu besar untuk diproses.'); }
      chunks.push(value);
    }
    const bytes = new Uint8Array(total); let offset=0; for (const c of chunks) { bytes.set(c,offset); offset += c.byteLength; }
    return { html:new TextDecoder('utf-8').decode(bytes), finalUrl:u.toString() };
  }
  throw new Error('Terlalu banyak pengalihan URL.');
}
function decodeEntities(s='') {
  return String(s).replace(/&amp;/g,'&').replace(/&quot;/g,'"').replace(/&#39;|&apos;/g,"'").replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&#(\d+);/g,(_,n)=>String.fromCodePoint(Number(n))).replace(/&#x([\da-f]+);/gi,(_,n)=>String.fromCodePoint(parseInt(n,16))).trim();
}
function clean(s='') { return decodeEntities(String(s).replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi,' ').replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi,' ').replace(/<[^>]+>/g,' ').replace(/\s+/g,' ')); }
function attr(html, key) {
  const esc = key.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
  const re = new RegExp(`<meta\\b(?=[^>]*(?:property|name)=["']${esc}["'])[^>]*content=["']([^"']*)["'][^>]*>|<meta\\b(?=[^>]*(?:property|name)=["']${esc}["'])[^>]*content=["']([^"']*)["'][^>]*>`, 'i');
  const m = html.match(re); return m ? decodeEntities(m[1] || m[2] || '') : '';
}
function meta(html, keys) { for (const k of keys) { const v=attr(html,k); if(v) return v; } return ''; }
function walkProduct(x, out=[]) {
  if (!x) return out;
  if (Array.isArray(x)) { for (const v of x) walkProduct(v,out); return out; }
  if (typeof x !== 'object') return out;
  const t=x['@type']; const types=Array.isArray(t)?t:[t];
  if (types.some(v => /Product/i.test(String(v||'')))) out.push(x);
  if (x['@graph']) walkProduct(x['@graph'],out);
  return out;
}
function parseJsonLd(html) {
  const found=[]; const re=/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi; let m;
  while((m=re.exec(html))) { try { found.push(...walkProduct(JSON.parse(m[1].trim()))); } catch {} }
  return found[0] || {};
}
function asText(v) { if (typeof v==='string'||typeof v==='number') return String(v); if(Array.isArray(v)) return v.map(asText).filter(Boolean).join(', '); if(v&&typeof v==='object') return String(v.name||v.value||v['@value']||''); return ''; }
function asImages(v) { const a=Array.isArray(v)?v:[v]; return [...new Set(a.map(x=>typeof x==='string'?x:(x?.url||x?.contentUrl||'')).filter(x=>/^https?:\/\//i.test(x)))].slice(0,15); }
function extract(html, finalUrl) {
  const p=parseJsonLd(html);
  const title=clean(p.name || meta(html,['og:title','twitter:title']) || (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)||[])[1] || '');
  const description=clean(p.description || meta(html,['og:description','description','twitter:description']));
  const image=asImages(p.image).concat(asImages(meta(html,['og:image','twitter:image'])));
  const offers=Array.isArray(p.offers)?p.offers[0]:(p.offers||{});
  const brand=asText(p.brand?.name || p.brand);
  const seller=asText(offers.seller?.name || offers.seller);
  const price=asText(offers.price || offers.lowPrice || meta(html,['product:price:amount','og:price:amount']));
  const currency=asText(offers.priceCurrency || meta(html,['product:price:currency','og:price:currency']));
  const specs={};
  if (p.sku) specs.SKU=asText(p.sku);
  if (p.mpn) specs.MPN=asText(p.mpn);
  if (p.color) specs.Warna=asText(p.color);
  if (p.material) specs.Material=asText(p.material);
  if (p.size) specs.Ukuran=asText(p.size);
  if (p.weight) specs.Berat=asText(p.weight?.value || p.weight);
  if (p.additionalProperty) for (const item of (Array.isArray(p.additionalProperty)?p.additionalProperty:[p.additionalProperty])) if(item?.name && (item.value||item.valueReference)) specs[clean(item.name)]=clean(asText(item.value||item.valueReference));
  const category=asText(p.category);
  const availability=asText(offers.availability).split('/').pop();
  return {
    name:title, title, description, images:[...new Set(image)], image:image[0]||'', brand,
    category, price, currency, seller, stock:availability, color:asText(p.color),
    specifications:specs, variants:[], sourceUrl:finalUrl,
    extraction:{ method:Object.keys(p).length?'JSON-LD + metadata':'Open Graph / HTML metadata', structuredProduct:Object.keys(p).length>0 }
  };
}
function detectMarketplace(host) {
  if (/shopee\./i.test(host)) return 'Shopee'; if (/tokopedia\.com$/i.test(host)) return 'Tokopedia';
  if (/tiktok(shop)?\.com$/i.test(host)) return 'TikTok Shop'; if (/lazada\./i.test(host)) return 'Lazada';
  return 'Marketplace / toko online lain';
}
function rateLimit(req) {
  const ip=(req.socket.remoteAddress||'unknown').replace('::ffff:',''); const now=Date.now();
  const item=requestCounts.get(ip) || {start:now,count:0}; if(now-item.start>60_000){item.start=now;item.count=0;} item.count++; requestCounts.set(ip,item); return item.count<=20;
}
const server=http.createServer(async (req,res)=>{
  const origin=req.headers.origin;
  if(origin && ALLOWED_ORIGINS.has(origin)){res.setHeader('Access-Control-Allow-Origin',origin);res.setHeader('Vary','Origin');}
  res.setHeader('Access-Control-Allow-Methods','GET, POST, OPTIONS'); res.setHeader('Access-Control-Allow-Headers','Content-Type');
  if(req.method==='OPTIONS'){res.writeHead(204);return res.end();}
  const path=new URL(req.url,'http://localhost').pathname;
  if(req.method==='GET' && path==='/health') return send(res,200,{ok:true,service:'Product Review Studio backend'});
  if(req.method!=='POST' || path!=='/api/product/import') return send(res,404,{error:'Endpoint tidak ditemukan.'});
  if(origin && !ALLOWED_ORIGINS.has(origin)) return send(res,403,{error:'Origin tidak diizinkan oleh CORS.'});
  if(!rateLimit(req)) return send(res,429,{error:'Terlalu banyak permintaan. Coba lagi satu menit.'});
  let raw=''; for await (const chunk of req) { raw+=chunk; if(raw.length>20_000) return send(res,413,{error:'Request terlalu besar.'}); }
  let body; try{body=JSON.parse(raw||'{}');}catch{return send(res,400,{error:'Body harus berupa JSON.'});}
  if(typeof body.url!=='string' || body.url.length>3000) return send(res,400,{error:'Field url wajib berupa URL yang valid.'});
  try {
    const {html,finalUrl}=await safeFetch(body.url);
    const product=extract(html,finalUrl);
    if(!product.name) return send(res,422,{error:'Nama produk tidak ditemukan. Halaman mungkin membutuhkan login, memblokir akses server, atau tidak menyediakan metadata produk publik.'});
    return send(res,200,{ok:true,marketplace:detectMarketplace(new URL(finalUrl).hostname),product,notice:'Data yang tersedia bergantung pada metadata publik halaman. Periksa kembali harga, variasi, stok, dan spesifikasi sebelum digunakan.'});
  } catch(e) { return send(res,422,{error:e.message||'Gagal membaca halaman produk.'}); }
});
server.listen(PORT,HOST,()=>console.log(`Product Review Studio backend berjalan di http://${HOST}:${PORT}`));
