"use strict";
/* ============================================================================
 * Freedom Remote v9.6 Universal Web Controller (PC Browser + Tablet + Phone)
 * 1. Self-Contained Crypto (WebCrypto + Pure-JS SHA-256 / HMAC / AES-256-GCM)
 * 2. Parallel WSS connection attempts, LAN WebSocket and foreground recovery.
 * 3. 1:1 Desktop Physical Mouse/Wheel/Keyboard + Mobile/Tablet Touch Gestures
 * ============================================================================ */
const TE = new TextEncoder(), TD = new TextDecoder();
const HAS_SUBTLE = !!(window.crypto && window.crypto.subtle);

function randBytes(n){
  const b = new Uint8Array(n);
  if(window.crypto && window.crypto.getRandomValues) window.crypto.getRandomValues(b);
  else for(let i=0;i<n;i++) b[i]=(Math.random()*256)|0;
  return b;
}
function toHex(u8){let s="";for(let i=0;i<u8.length;i++) s+=u8[i].toString(16).padStart(2,"0");return s;}
function b64ToU8(s){const bin=atob(s),u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++) u[i]=bin.charCodeAt(i);return u;}
function toBase64(bytes){
  const u = new Uint8Array(bytes); let s = "";
  for(let i=0;i<u.length;i+=8192) s += String.fromCharCode(...u.subarray(i, i+8192));
  return btoa(s);
}

// --- Pure-JS SHA-256 & HMAC-SHA256 ---
const SHA_K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
]);
SHA_K[9] = 0x12835b01;
function sha256Sync(msg){
  const len = msg.length, padLen = ((len + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen); buf.set(msg); buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, Math.floor(len / 0x20000000), false);
  dv.setUint32(padLen - 4, (len << 3) >>> 0, false);
  let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
  const w = new Uint32Array(64);
  for(let o=0;o<padLen;o+=64){
    for(let i=0;i<16;i++) w[i]=dv.getUint32(o+i*4,false);
    for(let i=16;i<64;i++){
      const s0=((w[i-15]>>>7)|(w[i-15]<<25))^((w[i-15]>>>18)|(w[i-15]<<14))^(w[i-15]>>>3);
      const s1=((w[i-2]>>>17)|(w[i-2]<<15))^((w[i-2]>>>19)|(w[i-2]<<13))^(w[i-2]>>>10);
      w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;
    }
    let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
    for(let i=0;i<64;i++){
      const S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7));
      const ch=(e&f)^((~e)&g);
      const t1=(h+S1+ch+SHA_K[i]+w[i])>>>0;
      const S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10));
      const maj=(a&b)^(a&c)^(b&c);
      const t2=(S0+maj)>>>0;
      h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
    }
    h0=(h0+a)>>>0;h1=(h1+b)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;
    h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0;
  }
  const out = new Uint8Array(32), od = new DataView(out.buffer);
  [h0,h1,h2,h3,h4,h5,h6,h7].forEach((v,i)=>od.setUint32(i*4,v,false));
  return out;
}
function hmacSha256Sync(key, msg){
  const k = key.length > 64 ? sha256Sync(key) : key;
  const ipad = new Uint8Array(64 + msg.length), opad = new Uint8Array(96);
  ipad.fill(0x36, 0, 64); opad.fill(0x5c, 0, 64);
  for(let i=0;i<k.length;i++){ipad[i]^=k[i];opad[i]^=k[i];}
  ipad.set(msg, 64); opad.set(sha256Sync(ipad), 64);
  return sha256Sync(opad);
}

// --- Pure-JS AES-256 + GCM ---
const SBOX = new Uint8Array([
  99,124,119,123,242,107,111,197,48,1,103,43,254,215,171,118,202,130,201,125,250,89,71,240,173,212,162,175,156,164,114,192,
  183,253,147,38,54,63,247,204,52,165,229,241,113,216,49,21,4,199,35,195,24,150,5,154,7,18,128,226,235,39,178,117,
  9,131,44,26,27,110,90,160,82,59,214,179,41,227,47,132,83,209,0,237,32,252,177,91,106,203,190,57,74,76,88,207,
  208,239,170,251,67,77,51,133,69,249,2,127,80,60,159,168,81,163,64,143,146,157,56,245,188,182,218,33,16,255,243,210,
  205,12,19,236,95,151,68,23,196,167,126,61,100,93,25,115,96,129,79,220,34,42,144,136,70,238,184,20,222,94,11,219,
  224,50,58,10,73,6,36,92,194,211,172,98,145,149,228,121,231,200,55,109,141,213,78,169,108,86,244,234,101,122,174,8,
  186,120,37,46,28,166,180,198,232,221,116,31,75,189,139,138,112,62,181,102,72,3,246,14,97,53,87,185,134,193,29,158,
  225,248,152,17,105,217,142,148,155,30,135,233,206,85,40,223,140,161,137,13,191,230,66,104,65,153,45,15,176,84,187,22
]);
const RCON = [0,1,2,4,8,16,32,64,128,27,54];
function aes256Expand(key){
  const rk = new Uint8Array(240); rk.set(key);
  let i = 32, r = 1;
  while(i < 240){
    let t0=rk[i-4],t1=rk[i-3],t2=rk[i-2],t3=rk[i-1];
    if(i % 32 === 0){ const x=t0; t0=SBOX[t1]^RCON[r++]; t1=SBOX[t2]; t2=SBOX[t3]; t3=SBOX[x]; }
    else if(i % 32 === 16){ t0=SBOX[t0]; t1=SBOX[t1]; t2=SBOX[t2]; t3=SBOX[t3]; }
    rk[i]=rk[i-32]^t0; rk[i+1]=rk[i-31]^t1; rk[i+2]=rk[i-30]^t2; rk[i+3]=rk[i-29]^t3;
    i+=4;
  }
  return rk;
}
function xtime(a){return ((a<<1)^((a&0x80)?0x1b:0))&0xff;}
const _AES_S = new Uint8Array(16);
function aes256EncBlock(rk, inp, out){
  const s = _AES_S;
  for(let i=0;i<16;i++) s[i]=inp[i]^rk[i];
  for(let r=1;r<=14;r++){
    const b0=SBOX[s[0]],b1=SBOX[s[5]],b2=SBOX[s[10]],b3=SBOX[s[15]];
    const b4=SBOX[s[4]],b5=SBOX[s[9]],b6=SBOX[s[14]],b7=SBOX[s[3]];
    const b8=SBOX[s[8]],b9=SBOX[s[13]],b10=SBOX[s[2]],b11=SBOX[s[7]];
    const b12=SBOX[s[12]],b13=SBOX[s[1]],b14=SBOX[s[6]],b15=SBOX[s[11]];
    const o = r*16;
    if(r < 14){
      let t = b0^b1^b2^b3;
      s[0]=b0^t^xtime(b0^b1)^rk[o]; s[1]=b1^t^xtime(b1^b2)^rk[o+1]; s[2]=b2^t^xtime(b2^b3)^rk[o+2]; s[3]=b3^t^xtime(b3^b0)^rk[o+3];
      t = b4^b5^b6^b7;
      s[4]=b4^t^xtime(b4^b5)^rk[o+4]; s[5]=b5^t^xtime(b5^b6)^rk[o+5]; s[6]=b6^t^xtime(b6^b7)^rk[o+6]; s[7]=b7^t^xtime(b7^b4)^rk[o+7];
      t = b8^b9^b10^b11;
      s[8]=b8^t^xtime(b8^b9)^rk[o+8]; s[9]=b9^t^xtime(b9^b10)^rk[o+9]; s[10]=b10^t^xtime(b10^b11)^rk[o+10]; s[11]=b11^t^xtime(b11^b8)^rk[o+11];
      t = b12^b13^b14^b15;
      s[12]=b12^t^xtime(b12^b13)^rk[o+12]; s[13]=b13^t^xtime(b13^b14)^rk[o+13]; s[14]=b14^t^xtime(b14^b15)^rk[o+14]; s[15]=b15^t^xtime(b15^b12)^rk[o+15];
    } else {
      out[0]=b0^rk[o]; out[1]=b1^rk[o+1]; out[2]=b2^rk[o+2]; out[3]=b3^rk[o+3];
      out[4]=b4^rk[o+4]; out[5]=b5^rk[o+5]; out[6]=b6^rk[o+6]; out[7]=b7^rk[o+7];
      out[8]=b8^rk[o+8]; out[9]=b9^rk[o+9]; out[10]=b10^rk[o+10]; out[11]=b11^rk[o+11];
      out[12]=b12^rk[o+12]; out[13]=b13^rk[o+13]; out[14]=b14^rk[o+14]; out[15]=b15^rk[o+15];
    }
  }
}
const GHASH_R4 = new Uint32Array(16);
for(let i=0;i<16;i++){
  let v=i, r=0;
  for(let b=0;b<4;b++){ const lsb=v&1; v>>>=1; r=(r>>>1)^(lsb?0xe1000000:0); }
  GHASH_R4[i] = r >>> 0;
}
function ghashBuildTable(h){
  const m = new Uint32Array(64);
  const dv = new DataView(h.buffer, h.byteOffset, 16);
  m[32]=dv.getUint32(0,false); m[33]=dv.getUint32(4,false); m[34]=dv.getUint32(8,false); m[35]=dv.getUint32(12,false);
  for(const [src, dst] of [[32,16],[16,8],[8,4]]){
    let w0=m[src], w1=m[src+1], w2=m[src+2], w3=m[src+3];
    const lsb = w3 & 1;
    w3=(w3>>>1)|(w2<<31); w2=(w2>>>1)|(w1<<31); w1=(w1>>>1)|(w0<<31);
    w0=(w0>>>1)^(lsb?0xe1000000:0);
    m[dst]=w0>>>0; m[dst+1]=w1>>>0; m[dst+2]=w2>>>0; m[dst+3]=w3>>>0;
  }
  for(let i=2;i<16;i++){
    if((i&(i-1))===0) continue;
    const p=i&-i, q=i^p, o=i*4, po=p*4, qo=q*4;
    m[o]=(m[po]^m[qo])>>>0; m[o+1]=(m[po+1]^m[qo+1])>>>0;
    m[o+2]=(m[po+2]^m[qo+2])>>>0; m[o+3]=(m[po+3]^m[qo+3])>>>0;
  }
  return m;
}
function ghashMul4(y, m){
  let z0=0, z1=0, z2=0, z3=0;
  for(let i=15;i>=0;i--){
    const b = y[i];
    let rem = z3 & 15;
    z3=(z3>>>4)|(z2<<28); z2=(z2>>>4)|(z1<<28); z1=(z1>>>4)|(z0<<28); z0=(z0>>>4)^GHASH_R4[rem];
    let o = (b & 15) * 4;
    z0^=m[o]; z1^=m[o+1]; z2^=m[o+2]; z3^=m[o+3];
    rem = z3 & 15;
    z3=(z3>>>4)|(z2<<28); z2=(z2>>>4)|(z1<<28); z1=(z1>>>4)|(z0<<28); z0=(z0>>>4)^GHASH_R4[rem];
    o = (b >>> 4) * 4;
    z0^=m[o]; z1^=m[o+1]; z2^=m[o+2]; z3^=m[o+3];
  }
  y[0]=(z0>>>24)&255; y[1]=(z0>>>16)&255; y[2]=(z0>>>8)&255; y[3]=z0&255;
  y[4]=(z1>>>24)&255; y[5]=(z1>>>16)&255; y[6]=(z1>>>8)&255; y[7]=z1&255;
  y[8]=(z2>>>24)&255; y[9]=(z2>>>16)&255; y[10]=(z2>>>8)&255; y[11]=z2&255;
  y[12]=(z3>>>24)&255; y[13]=(z3>>>16)&255; y[14]=(z3>>>8)&255; y[15]=z3&255;
}
function gcmGhash(m, ct){
  const y = new Uint8Array(16);
  for(let o=0;o<ct.length;o+=16){
    const n = Math.min(16, ct.length - o);
    for(let i=0;i<n;i++) y[i]^=ct[o+i];
    ghashMul4(y, m);
  }
  const cBits = ct.length * 8;
  const hi = Math.floor(cBits / 0x100000000), lo = cBits >>> 0;
  y[8]^=(hi>>>24)&255; y[9]^=(hi>>>16)&255; y[10]^=(hi>>>8)&255; y[11]^=hi&255;
  y[12]^=(lo>>>24)&255; y[13]^=(lo>>>16)&255; y[14]^=(lo>>>8)&255; y[15]=lo&255;
  ghashMul4(y, m);
  return y;
}

class PacketCipher {
  constructor(rawKey){
    this.keyBytes = rawKey.length === 32 ? new Uint8Array(rawKey) : sha256Sync(rawKey);
    this.rk = aes256Expand(this.keyBytes);
    this.H = new Uint8Array(16);
    aes256EncBlock(this.rk, new Uint8Array(16), this.H);
    this.M = ghashBuildTable(this.H);
    this._ckPromise = HAS_SUBTLE
      ? window.crypto.subtle.importKey("raw", this.keyBytes, {name:"AES-GCM"}, false, ["encrypt","decrypt"]).catch(()=>null)
      : Promise.resolve(null);
  }
  async encryptRaw(plain){
    const nonce = randBytes(12), ck = await this._ckPromise;
    if(ck){
      const res = new Uint8Array(await window.crypto.subtle.encrypt({name:"AES-GCM",iv:nonce}, ck, plain));
      const out = new Uint8Array(12 + res.length);
      out.set(nonce, 0); out.set(res, 12); return out;
    }
    const j0 = new Uint8Array(16); j0.set(nonce, 0); j0[15] = 1;
    const ctr = new Uint8Array(j0), ks = new Uint8Array(16), ct = new Uint8Array(plain.length);
    for(let o=0;o<plain.length;o+=16){
      let c = ((ctr[12]<<24)|(ctr[13]<<16)|(ctr[14]<<8)|ctr[15]) + 1;
      ctr[12]=(c>>>24)&255; ctr[13]=(c>>>16)&255; ctr[14]=(c>>>8)&255; ctr[15]=c&255;
      aes256EncBlock(this.rk, ctr, ks);
      const n = Math.min(16, plain.length - o);
      for(let i=0;i<n;i++) ct[o+i]=plain[o+i]^ks[i];
    }
    const s = gcmGhash(this.M, ct), ej0 = new Uint8Array(16);
    aes256EncBlock(this.rk, j0, ej0);
    const out = new Uint8Array(12 + ct.length + 16);
    out.set(nonce, 0); out.set(ct, 12);
    for(let i=0;i<16;i++) out[12+ct.length+i]=s[i]^ej0[i];
    return out;
  }
  async decryptRaw(data){
    if(data.length < 28) throw new Error("short");
    const nonce = data.subarray(0, 12), body = data.subarray(12), ck = await this._ckPromise;
    if(ck) return new Uint8Array(await window.crypto.subtle.decrypt({name:"AES-GCM",iv:nonce}, ck, body));
    const ct = body.subarray(0, body.length - 16), tag = body.subarray(body.length - 16);
    const j0 = new Uint8Array(16); j0.set(nonce, 0); j0[15] = 1;
    const s = gcmGhash(this.M, ct), ej0 = new Uint8Array(16);
    aes256EncBlock(this.rk, j0, ej0);
    let diff = 0;
    for(let i=0;i<16;i++) diff |= (s[i]^ej0[i]^tag[i]);
    if(diff !== 0) throw new Error("GCM auth failed");
    const ctr = new Uint8Array(j0), ks = new Uint8Array(16), plain = new Uint8Array(ct.length);
    for(let o=0;o<ct.length;o+=16){
      let c = ((ctr[12]<<24)|(ctr[13]<<16)|(ctr[14]<<8)|ctr[15]) + 1;
      ctr[12]=(c>>>24)&255; ctr[13]=(c>>>16)&255; ctr[14]=(c>>>8)&255; ctr[15]=c&255;
      aes256EncBlock(this.rk, ctr, ks);
      const n = Math.min(16, ct.length - o);
      for(let i=0;i<n;i++) plain[o+i]=ct[o+i]^ks[i];
    }
    return plain;
  }
  async encryptPacket(msgType, payload){
    const p = new Uint8Array(1 + payload.length); p[0] = msgType; p.set(payload, 1);
    return this.encryptRaw(p);
  }
  async decryptPacket(data){
    const p = await this.decryptRaw(data);
    return {type: p[0], payload: p.subarray(1)};
  }
  encryptJson(obj){return this.encryptPacket(1, TE.encode(JSON.stringify(obj)));}
}

function teamTopicHash(secret, devId){
  return toHex(sha256Sync(TE.encode("fr3::" + secret.trim() + "::" + devId.trim()))).slice(0, 24);
}
function makeTeamCipher(secret){
  return new PacketCipher(sha256Sync(TE.encode("fr3-sig-key::" + secret.trim())));
}
function computeAuthProof(secret, pass, nonce){
  const ak = sha256Sync(TE.encode(secret.trim() + "::" + pass.trim()));
  return toHex(hmacSha256Sync(ak, TE.encode(nonce)));
}
function deriveHandshakeKey(secret, pass, nonce){
  return sha256Sync(TE.encode("hs::" + secret.trim() + "::" + pass.trim() + "::" + nonce));
}

/* ============================================================================
 * 2. FramedChunker & Multi-Broker Browser MQTT / Direct LAN WebSocket Client
 * ============================================================================ */
class FramedChunker {
  constructor(){ this.seq = 0; this.bufs = new Map(); }
  pack(isText, u8){
    this.seq = (this.seq + 1) & 0xFFFF;
    const mid = this.seq, flag = isText ? 1 : 0, maxB = 48 * 1024;
    const total = Math.max(1, Math.ceil(u8.length / maxB)), out = [];
    for(let i=0;i<total;i++){
      const sub = u8.subarray(i*maxB, Math.min(u8.length, (i+1)*maxB));
      const pkt = new Uint8Array(9 + sub.length), dv = new DataView(pkt.buffer);
      pkt[0]=0xF3; pkt[1]=0x01; pkt[2]=flag;
      dv.setUint16(3, mid, false); dv.setUint16(5, i, false); dv.setUint16(7, total, false);
      pkt.set(sub, 9); out.push(pkt);
    }
    return out;
  }
  feed(raw){
    if(raw.length < 9 || raw[0]!==0xF3 || raw[1]!==0x01) return null;
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const isText = raw[2] !== 0, mid = dv.getUint16(3, false), idx = dv.getUint16(5, false), total = dv.getUint16(7, false);
    const body = raw.subarray(9);
    if(total <= 1) return {isText, data: body};
    if(this.bufs.size > 32){
      const now = Date.now();
      for(const [k,v] of this.bufs) if(now - v.ts > 15000) this.bufs.delete(k);
    }
    let slot = this.bufs.get(mid);
    if(!slot || slot.total !== total){ slot = {isText, total, parts: new Array(total), got: 0, ts: Date.now()}; this.bufs.set(mid, slot); }
    if(idx < total && !slot.parts[idx]){ slot.parts[idx] = body; slot.got++; }
    if(slot.got >= slot.total){
      this.bufs.delete(mid);
      let len = 0; for(const p of slot.parts) len += p.length;
      const full = new Uint8Array(len); let o = 0;
      for(const p of slot.parts){ full.set(p, o); o += p.length; }
      return {isText: slot.isText, data: full};
    }
    return null;
  }
}

class BrowserMqttWs {
  constructor(url){
    this.url = url; this.ws = null; this.connected = false; this.pid = 1;
    this.onLost = null; this.waiting = new Map(); this.subs = new Map(); this.rx = new Uint8Array(0); this.ka = null;
  }
  static encLen(n){ const a=[]; do{ let b=n%128; n=(n/128)|0; if(n>0)b|=0x80; a.push(b); }while(n>0); return a; }
  static decLen(b, o){ let m=1,v=0,p=o; for(let i=0;i<4;i++){ if(p>=b.length) return null; const c=b[p++]; v+=(c&127)*m; if((c&128)===0) return [v,p]; m*=128; } return null; }
  connect(timeoutMs=7500){
    return new Promise((resolve)=>{
      let settled = false;
      const done = (ok)=>{ if(!settled){ settled=true; clearTimeout(timer); this.cancelConnect=null; resolve(ok); } };
      this.cancelConnect = ()=>done(false);
      const timer = setTimeout(()=>{ this.close(); done(false); }, timeoutMs);
      try{ this.ws = new WebSocket(this.url, ["mqtt"]); }catch(_){ clearTimeout(timer); done(false); return; }
      this.ws.binaryType = "arraybuffer";
      this.ws.onopen = ()=>{
        if(!this.ws || settled) return;
        const cid = TE.encode("fmw_" + toHex(randBytes(4)));
        const vh = [0,4,77,81,84,84,4,2,0,25];
        const pl = [(cid.length>>8)&255, cid.length&255, ...cid];
        const rem = BrowserMqttWs.encLen(vh.length + pl.length);
        this.ws.send(new Uint8Array([0x10, ...rem, ...vh, ...pl]));
      };
      this.ws.onmessage = (ev)=>{
        if(!this.ws) return;
        const chunk = new Uint8Array(ev.data);
        const merged = new Uint8Array(this.rx.length + chunk.length);
        merged.set(this.rx, 0); merged.set(chunk, this.rx.length);
        let o = 0;
        while(o + 2 <= merged.length){
          const pt = merged[o] >> 4, fl = merged[o] & 15;
          const dl = BrowserMqttWs.decLen(merged, o + 1);
          if(!dl) break;
          const [rl, bs] = dl, end = bs + rl;
          if(end > merged.length) break;
          if(pt === 2 && rl >= 2){
            clearTimeout(timer);
            this.connected = (merged[bs+1] === 0);
            if(this.connected) this.ka = setInterval(()=>{ if(this.ws && this.ws.readyState===1) this.ws.send(new Uint8Array([0xC0,0])); }, 16000);
            done(this.connected);
          } else if(pt === 9 && rl >= 3){
            const id = (merged[bs]<<8) | merged[bs+1];
            this.waiting.get(id)?.(merged[bs+2] !== 0x80);
          } else if(pt === 3 && rl >= 2){
            const tl = (merged[bs]<<8)|merged[bs+1];
            let ps = bs + 2 + tl;
            if(ps <= end){
              const topic = TD.decode(merged.subarray(bs+2, bs+2+tl));
              if(((fl>>1)&3) > 0) ps += 2;
              const cb = this.subs.get(topic);
              if(cb && ps <= end) cb(merged.subarray(ps, end));
            }
          }
          o = end;
        }
        this.rx = o < merged.length ? merged.slice(o) : new Uint8Array(0);
      };
      this.ws.onerror = ()=>{ clearTimeout(timer); this.connected=false; done(false); };
      this.ws.onclose = ()=>{ clearTimeout(timer); this.connected=false; if(this.ka){clearInterval(this.ka);this.ka=null;} done(false); this.onLost?.(); };
    });
  }
  subscribe(topic, cb){
    this.subs.set(topic, cb);
    if(!this.ws || this.ws.readyState !== 1) return Promise.resolve(false);
    this.pid = (this.pid % 65000) + 1;
    const tb = TE.encode(topic);
    const body = [(this.pid>>8)&255, this.pid&255, (tb.length>>8)&255, tb.length&255, ...tb, 0];
    const id = this.pid;
    return new Promise(resolve => {
      const finish = ok => { clearTimeout(timer); this.waiting.delete(id); resolve(ok); };
      const timer = setTimeout(()=>finish(false), 3200);
      this.waiting.set(id,finish);
      this.ws.send(new Uint8Array([0x82, ...BrowserMqttWs.encLen(body.length), ...body]));
    });
  }
  publish(topic, u8){
    if(!this.ws || this.ws.readyState !== 1) return;
    const tb = TE.encode(topic), rl = 2 + tb.length + u8.length, rem = BrowserMqttWs.encLen(rl);
    const pkt = new Uint8Array(1 + rem.length + rl);
    let o = 0; pkt[o++] = 0x30; pkt.set(rem, o); o += rem.length;
    pkt[o++] = (tb.length>>8)&255; pkt[o++] = tb.length&255; pkt.set(tb, o); o += tb.length;
    pkt.set(u8, o); this.ws.send(pkt);
  }
  close(){
    this.cancelConnect?.();
    for(const finish of this.waiting.values()) finish(false);
    this.connected = false;
    if(this.ka){ clearInterval(this.ka); this.ka = null; }
    try{ if(this.ws) this.ws.close(); }catch(_){}
    this.ws = null;
  }
}

/* ============================================================================
 * 3. Session, Video Rendering, Mouse/Keyboard & Touch Engine State
 * ============================================================================ */
const IS_TOUCH_PRIMARY = matchMedia("(pointer: coarse)").matches || (navigator.maxTouchPoints > 1 && !matchMedia("(pointer: fine)").matches);
const S = {
  connMode: "cloud", // "cloud" | "lan"
  quality: "hd",
  targetFps: 60,
  touchpad: IS_TOUCH_PRIMARY,
  usingDesktopMouse: !IS_TOUCH_PRIMARY,
  sens: 1.4,
  dragLock: false,
  showTel: true,
  showKbBar: false,
  canControl: true,
  hostName: "",
  pathLabel: "",
  remoteW: 1920, remoteH: 1080,
  curX: 0.5, curY: 0.5,
  scale: 1.0, panX: 0, panY: 0,
  baseRect: {x:0,y:0,w:1,h:1},
  active: false, stopped: false,
  transport: null, cipher: null,
  pingTimer: null, metricTimer: null,
  rttMs: 0, fps: 0, kbps: 0,
  framesSec: 0, bytesSec: 0, lastMouseMs: 0,
  videoDecoder: null, useWebCodecs: false, wcErrCount: 0, waitingKey: true, lastSeq: 0,
  decodingJpeg: false, pendingJpeg: null,
  monitors: [], activeMonitor: 1,
  lockedMods: new Set(),
  heldPhysKeys: new Set(),
  lastConnParams: null,
  cancelDial: null,
  lastReceived: 0, lastPaint: 0, lastRefresh: 0,
  desktopPaused: false, desktopEpoch: -1, videoGeneration: 0,
  inputGeneration: 0, keyboardLocal: false,
  inputNotice: "", hostAdmin: null,
};

function $(id){ return document.getElementById(id); }
let toastTimer = null;
function renderInputNotice(){
  // Ordinary notifications take priority until their own timeout expires.
  if(toastTimer !== null) return;
  const el = $("toastBox");
  el.textContent = S.inputNotice;
  el.classList.toggle("show", !!S.inputNotice);
}
function showToast(msg){
  const el = $("toastBox"); el.textContent = msg; el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(()=>{ toastTimer = null; renderInputNotice(); }, 2500);
}
function clearInputNotice(){
  S.hostAdmin = null;
  if(!S.inputNotice) return;
  S.inputNotice = "";
  renderInputNotice();
}
function updateInputNotice(obj){
  if(!S.active || !S.canControl || S.desktopPaused ||
     (Number.isSafeInteger(obj.desktop_epoch) && obj.desktop_epoch < S.desktopEpoch)) return;
  const value = obj.input_status;
  if(typeof value !== "string" || !["", "ok", "rejected", "unavailable"].includes(value)) return;
  if(typeof obj.host_admin === "boolean") S.hostAdmin = obj.host_admin;
  let message = "";
  if(value === "unavailable") message = "输入不可用，请在被控电脑上检查键鼠状态";
  if(value === "rejected") message = S.hostAdmin === false
    ? "输入受限，请在被控电脑上确认权限" : "输入受限，请在被控电脑上检查当前窗口";
  if(message === S.inputNotice) return;
  S.inputNotice = message;
  renderInputNotice();
}
const _memStore = new Map();
function lsGet(k, def=""){
  try{ const v = localStorage.getItem(k); return v === null ? def : v; }catch(_){ return _memStore.has(k) ? _memStore.get(k) : def; }
}
function lsSet(k, v){
  _memStore.set(k, v);
  try{ localStorage.setItem(k, v); }catch(_){}
}

function getMobileId(){
  let id = lsGet("fr_web_cid", "");
  if(!id || id.length !== 9){
    id = "6" + String(Math.floor(10000000 + Math.random()*89999999));
    lsSet("fr_web_cid", id);
  }
  return id;
}
function normDevId(s){ return (s||"").replace(/\D/g, "").slice(0, 9); }
function fmtDevId(s){ const d=normDevId(s); return d.length===9 ? d.slice(0,3)+" "+d.slice(3,6)+" "+d.slice(6) : s; }

function loadSaved(){
  try{
    return JSON.parse(lsGet("fr_web_devs", "[]") || "[]").filter(
      d => (d.mode==="cloud" && /^\d{9}$/.test(d.target)) || (d.mode==="lan" && d.target)
    );
  }catch(_){ return []; }
}
function saveDevice(rec){
  const list = loadSaved().filter(x => !(x.mode === rec.mode && x.target === rec.target));
  list.unshift(rec);
  lsSet("fr_web_devs", JSON.stringify(list.slice(0, 12)));
  renderSaved();
}
function delDevice(idx){
  const list = loadSaved(); const [removed]=list.splice(idx, 1);
  if(removed?.target===lsGet("fr_last_device")) lsSet("fr_last_device","");
  lsSet("fr_web_devs", JSON.stringify(list));
  renderSaved();
}
function escapeHtml(s){ return String(s).replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function renderSaved(){
  const list = loadSaved(), card = $("savedCard"), box = $("savedList");
  if(!list.length){ card.classList.add("hidden"); return; }
  card.classList.remove("hidden"); box.innerHTML = "";
  list.forEach((d, idx)=>{
    const row = document.createElement("div"); row.className = "dev-item";
    row.innerHTML = `<div class="dev-info"><div class="dev-name">${escapeHtml(d.name||d.target)}</div><div class="dev-sub">${d.mode==="lan"?"局域网直连":"9位码跨网"} · ${escapeHtml(d.mode==="cloud"?fmtDevId(d.target):d.target)}</div></div>`;
    const b1 = document.createElement("button"); b1.type="button"; b1.className="btn-sm btn-go"; b1.textContent="连接";
    b1.onclick = ()=>{
      setConnMode(d.mode || "cloud");
      if(d.mode === "lan") $("inpLanHost").value = d.target;
      else $("inpDevId").value = fmtDevId(d.target);
      $("inpPass").focus();
      $("connectView").scrollTop = 0;
    };
    const b2 = document.createElement("button"); b2.type="button"; b2.className="btn-sm btn-del"; b2.textContent="移除";
    b2.onclick = ()=>delDevice(idx);
    row.append(b1, b2); box.appendChild(row);
  });
}

function setConnMode(mode){
  S.connMode = mode === "lan" ? "lan" : "cloud";
  $("tabCloud").classList.toggle("active", S.connMode === "cloud");
  $("tabLan").classList.toggle("active", S.connMode === "lan");
  $("cloudFields").classList.toggle("hidden", S.connMode !== "cloud");
  $("lanFields").classList.toggle("hidden", S.connMode !== "lan");
}
$("tabCloud").addEventListener("click", ()=>setConnMode("cloud"));
$("tabLan").addEventListener("click", ()=>setConnMode("lan"));
if(location.protocol === "https:" && location.hostname.endsWith("github.io")){
  // Browsers block ws:// LAN mixed-content from HTTPS GitHub Pages; hide LAN tab there to avoid confusion
  $("modeTabs").classList.add("hidden");
} else if(location.protocol === "http:" && location.host){
  // Served directly from Host's built-in LAN HTTP port! Auto-fill LAN host:port & device info!
  $("inpLanHost").value = location.host;
  fetch("/api/info").then(r=>r.ok?r.json():null).then(info=>{
    if(info && info.host_name){
      setConnMode("lan");
      if(info.device_id) $("inpDevId").value = fmtDevId(info.device_id);
      $("subVer").textContent = `局域网直连 · ${info.host_name} (${fmtDevId(info.device_id||"")})`;
    }
  }).catch(()=>{});
}

function toggleAdv(open=$("advBox").classList.contains("hidden")){
  $("advBox").classList.toggle("hidden",!open);
  $("advancedToggle").setAttribute("aria-expanded",String(open));
}
if(location.protocol==="https:" && document.querySelector('script[src="./remote.js"]')){
  $("checkNetwork").hidden=false;
}

document.querySelectorAll("#initQualityRow .qbtn").forEach(b=>{
  b.onclick = ()=>{
    S.quality = b.dataset.q;
    document.querySelectorAll("#initQualityRow .qbtn").forEach(x=>x.classList.toggle("active", x===b));
  };
});
(function initFn(){
  const r = $("fnRow");
  for(let i=1;i<=12;i++){
    const b = document.createElement("button"); b.type="button"; b.className="kbtn"; b.textContent="F"+i;
    b.onclick = ()=>tapKey("f"+i); r.appendChild(b);
  }
})();

// Permanent Nickname Persistence: pre-fill user's saved nickname (e.g. "小王", "阿辰"), leave clean placeholder if unset!
const savedNick = lsGet("fr_web_nick", "").trim();
if(savedNick) $("inpNick").value = savedNick;
$("inpNick").addEventListener("change", ()=>{
  const v = $("inpNick").value.trim();
  if(v) lsSet("fr_web_nick", v);
});
$("inpDevId").value = fmtDevId(lsGet("fr_last_device", ""));
$("inpLanHost").value = $("inpLanHost").value || lsGet("fr_last_lan", "");
$("installHint").hidden = window.navigator.standalone || matchMedia("(display-mode: standalone)").matches || !IS_TOUCH_PRIMARY;
renderSaved();

$("inpDevId").addEventListener("input", e => {
  const raw=e.target.value.replace(/\s/g,"");
  if(e.target.selectionStart === e.target.value.length && /^\d{9}$/.test(raw)) e.target.value=fmtDevId(raw);
});
$("inpOtp").addEventListener("input", e => { e.target.value = e.target.value.replace(/\D/g,"").slice(0,6); });
$("inpPass").addEventListener("keydown", e => { if(e.key==="Enter") startConnect(); });

function setOverlay(show, msg, allowRetry=false){
  $("statusOverlay").classList.toggle("hidden", !show);
  $("stMsg").textContent = msg || "";
  $("stSpin").classList.toggle("hidden", allowRetry);
  $("btnRetry").classList.toggle("hidden", !allowRetry);
}

/* ============================================================================
 * 4. Parallel 4-Route WSS Cloud Racing + Direct LAN WebSocket Transport
 * ============================================================================ */
const CLOUD_ROUTES = [
  {name:"OpenLuat", url:"wss://lbsmqtt.airm2m.com:8084/mqtt", data:"", delayMs:0},
  {name:"EMQX", url:"wss://broker.emqx.io:8084/mqtt", data:"", delayMs:0},
  {name:"HiveMQ", url:"wss://broker.hivemq.com:8884/mqtt", data:"hivemq", delayMs:420},
  {name:"Mosquitto", url:"wss://test.mosquitto.org:8081", data:"", delayMs:420}
];
let requestId = 0, phaseTimer = null, frameTimer = null, state = "idle";

async function identity(){
  if(!HAS_SUBTLE || !window.indexedDB) return null;
  const db = await new Promise((resolve,reject)=>{
    const req=indexedDB.open("freedom-remote",1);
    req.onupgradeneeded=()=>req.result.createObjectStore("identity");
    req.onsuccess=()=>resolve(req.result);
    req.onerror=()=>reject(req.error);
  });
  try{
    const old = await new Promise((resolve,reject)=>{
      const req=db.transaction("identity").objectStore("identity").get("device");
      req.onsuccess=()=>resolve(req.result);
      req.onerror=()=>reject(req.error);
    });
    if(old) return old;
    const keys = await crypto.subtle.generateKey({name:"Ed25519"},false,["sign","verify"]);
    return await new Promise((resolve,reject)=>{
      const tx = db.transaction("identity","readwrite"), table=tx.objectStore("identity");
      const req = table.get("device");
      let chosen;
      req.onsuccess=()=>{ chosen = req.result || keys; if(!req.result) table.add(chosen,"device"); };
      tx.oncomplete=()=>resolve(chosen);
      tx.onabort=()=>reject(tx.error);
    });
  } finally { db.close(); }
}

async function loginToken(cipher, nonce, client, otp){
  const data = {otp};
  const key = await identity().catch(()=>null);
  if(key && HAS_SUBTLE){
    try{
      const msg = TE.encode("FreedomRemote/client/v1\0"+nonce+"\0"+client);
      data.public = toBase64(await crypto.subtle.exportKey("raw",key.publicKey));
      data.signature = toBase64(await crypto.subtle.sign("Ed25519",key.privateKey,msg));
    }catch(_){}
  }
  return toBase64(await cipher.encryptRaw(TE.encode(JSON.stringify(data))));
}

async function dialSingleCloudRoute(p, route, token, abortObj){
  if(route.delayMs > 0){
    await new Promise(r=>setTimeout(r, route.delayMs));
    if(abortObj.done || token !== requestId) return null;
  }
  const th = teamTopicHash(p.secret,p.target);
  const sid = "mw"+toHex(randBytes(9));
  const root = "fr3/"+th+"/";
  const link = new BrowserMqttWs(route.url);
  const tx = new FramedChunker(), rx = new FramedChunker();
  const queue = [];
  let receive = null, ready = false, handedOff = false, resolveReady, timer, retry;
  const open = new Promise(resolve => {resolveReady=resolve;});
  const stopWaiting = ok => { clearTimeout(timer); clearTimeout(retry); resolveReady(ok); };
  const close = () => {
    handedOff = false;
    abortObj.pending.delete(close);
    stopWaiting(false);
    try{ if(ready && link.connected) link.publish(root+"c2h/"+sid,TE.encode("__FR_BYE__")); }catch(_){}
    link.close();
  };
  abortObj.pending.add(close);
  link.onLost = ()=>{
    stopWaiting(false);
    if(handedOff && token===requestId && !S.stopped) handleUnexpectedDrop();
  };
  const tc = makeTeamCipher(p.secret);
  try {
    if(!await link.connect(15000) || abortObj.done || token!==requestId){close();return null;}
    abortObj.reached++;
    const subs = await Promise.all([
      link.subscribe(root+"h2c/"+sid,raw=>{
        const frame=rx.feed(raw);
        if(!frame) return;
        const item = frame.isText ? {isText:true,text:TD.decode(frame.data)} : {isText:false,data:frame.data};
        if(receive) receive(item);
        else if(queue.length<24) queue.push(item);
      }),
      link.subscribe(root+"reply/"+sid,async raw=>{
        try{
          const obj=JSON.parse(TD.decode(await tc.decryptRaw(raw)));
          if(token!==requestId || obj.sid!==sid || obj.sig!=="cloud_ready" || !link.connected) return;
          ready=true; stopWaiting(true);
        }catch(_){}
      })
    ]);
    if(!subs.every(Boolean) || abortObj.done || token!==requestId){close();return null;}
    abortObj.subscribed++;
    setOverlay(true,"网络入口已连接，正在等待电脑响应…");
    const signal = {sig:"cloud_open",sid,dual:false,data_broker:route.data,web:true};
    const packet = await tc.encryptRaw(TE.encode(JSON.stringify(signal)));
    const again = await tc.encryptRaw(TE.encode(JSON.stringify({...signal,retry:true})));
    if(abortObj.done || token!==requestId){close();return null;}
    timer=setTimeout(()=>stopWaiting(false), 8500);
    retry=setTimeout(()=>{
      if(!ready && !abortObj.done && link.connected) {
        link.publish(root+"web",again);
        link.publish(root+"sig",again);
      }
    },1800);
    link.publish(root+"web",packet);
    if(!await open || abortObj.done || token!==requestId || !link.connected){close();return null;}
  }catch(_){close();return null;}
  handedOff = true;
  function send(text, data){
    for(const frame of tx.pack(text,data)) link.publish(root+"c2h/"+sid,frame);
  }
  return {
    label: route.name,
    sendText: s=>send(true,TE.encode(s)),
    sendBytes: bytes=>send(false,bytes),
    setHandlers: cb=>{receive=cb;while(queue.length) cb(queue.shift());},
    close
  };
}

async function raceCloudRoutes(p, token, abortObj){
  return new Promise(resolve => {
    let finished = 0, settled = false;
    const finish = tr => {
      if(settled){ tr?.close(); return; }
      settled = abortObj.done = true;
      if(tr) abortObj.pending.delete(tr.close);
      for(const close of abortObj.pending) close();
      resolve(tr);
    };
    S.cancelDial=()=>finish(null);
    CLOUD_ROUTES.forEach(route => {
      dialSingleCloudRoute(p, route, token, abortObj).catch(()=>null).then(tr => {
        finished++;
        if(tr || finished >= CLOUD_ROUTES.length) finish(tr);
      });
    });
  });
}

function dialLanWebSocket(p, token){
  return new Promise(resolve => {
    let rawAddr = p.lanAddr.trim().replace(/^ws:\/\//i,"").replace(/^http:\/\//i,"").replace(/\/.*$/,"");
    if(!rawAddr.includes(":")) rawAddr += ":19527";
    const url = "ws://" + rawAddr;
    let ws, settled = false, receive = null, handedOff = false;
    const queue = [];
    const finish = tr => { if(!settled){ settled=true; clearTimeout(tm); resolve(tr); } };
    S.cancelDial=()=>{ handedOff=false; try{ws?.close();}catch(_){} finish(null); };
    const tm = setTimeout(S.cancelDial, 4500);
    try{ ws = new WebSocket(url); }catch(_){ finish(null); return; }
    ws.binaryType = "arraybuffer";
    ws.onmessage = ev => {
      const item = typeof ev.data === "string" ? {isText:true, text:ev.data} : {isText:false, data:new Uint8Array(ev.data)};
      if(receive) receive(item); else if(queue.length < 32) queue.push(item);
    };
    ws.onopen = ()=>{
      if(token !== requestId){ try{ws.close();}catch(_){} finish(null); return; }
      handedOff = true;
      finish({
        label: "局域网直连",
        sendText: s => { if(ws.readyState===1) ws.send(s); },
        sendBytes: b => { if(ws.readyState===1) ws.send(b); },
        setHandlers: cb => { receive=cb; while(queue.length) cb(queue.shift()); },
        close: () => { handedOff=false; try{ws.close();}catch(_){} }
      });
    };
    ws.onerror = ()=>finish(null);
    ws.onclose = ()=>{
      finish(null);
      if(handedOff && token===requestId && !S.stopped) handleUnexpectedDrop();
    };
  });
}

function startConnect(){
  if(state!=="idle" && state!=="failed") return;
  const mode = S.connMode;
  const target = $("inpDevId").value.replace(/\s/g,"");
  const lanAddr = ($("inpLanHost")?.value || "").trim();
  const pass = $("inpPass").value.trim();
  const typedNick = $("inpNick").value.trim();
  const nick = typedNick || lsGet("fr_web_nick", "").trim() || ("网页控制 " + getMobileId().slice(-4));
  const otp = $("inpOtp").value.trim(), secret = $("inpSecret").value.trim() || "TEAM-2026-INTERNAL";
  if(mode === "cloud" && !/^\d{9}$/.test(target)){showToast("请填写完整的 9 位电脑识别码");return;}
  if(mode === "lan" && !lanAddr){showToast("请填写对方电脑局域网 IP（如 192.168.1.3:19527）");return;}
  if(!pass){showToast("请填写电脑上的连接密码");return;}
  if(otp && !/^\d{6}$/.test(otp)){showToast("请填写 6 位动态码");return;}
  if(typedNick) lsSet("fr_web_nick", typedNick);
  $("inpNick").value = nick;
  const p = {mode, target, lanAddr, pass, nick, secret, otp, remember:$("chkRemember").checked};
  // A manual retry is offered only before submitting any proof, never for OTP.
  S.lastConnParams = otp ? null : p;
  S.keyboardLocal=false;
  document.activeElement?.blur();
  $("inpPass").value = $("inpOtp").value = "";
  $("connectView").classList.add("hidden");
  $("controlView").classList.remove("hidden");
  initOrbPosition();
  resizeCanvas();
  $("canvasWrap").focus();
  connectSession(p);
}

function handleUnexpectedDrop(){
  if(S.stopped || state==="failed" || state==="idle") return;
  failSession(S.lastConnParams ? "连接在验证前中断，请检查网络后重试。" :
    "电脑连接已断开。请确认网络恢复后重新验证。", !!S.lastConnParams);
}

function retrySession(){
  if(state!=="failed") return;
  if(S.lastConnParams && S.lastConnParams.pass){
    connectSession(S.lastConnParams);
  } else {
    disconnectSession();
    $("inpPass").focus();
  }
}
function failSession(msg, canQuickRetry=false){
  cleanupSession(canQuickRetry && !!S.lastConnParams);
  state="failed";
  setOverlay(true,msg,true);
  $("btnRetry").textContent = S.lastConnParams?.pass ? "重试连接" : "重新填写";
}
function timeLimit(ms,msg,quick=false){
  clearTimeout(phaseTimer);
  phaseTimer=setTimeout(()=>failSession(msg,quick),ms);
}

async function connectSession(p){
  const token=++requestId;
  S.stopped=false;
  state="connecting";
  setOverlay(true,p.mode==="lan" ? "正在直连局域网电脑…" : "正在连接网络入口…");
  const routes={done:false,pending:new Set(),reached:0,subscribed:0};
  const tr = p.mode === "lan" ? await dialLanWebSocket(p, token) : await raceCloudRoutes(p, token, routes);
  if(token!==requestId){tr?.close();return;}
  S.cancelDial=null;
  if(!tr){
    const reason = p.mode==="lan" ? "局域网连接失败。请确认两端在同一网络，并核对电脑显示的地址与端口。" :
      !routes.reached ? "网络入口均未连通。请切换 Wi-Fi 或移动网络，再试一次。" :
      !routes.subscribed ? "已连通网络入口，但未能建立消息通道。请稍后重试或切换网络。" :
      "网络入口可用，电脑未响应。请核对识别码和团队暗号，确认电脑在线并已开启「允许接入」和「允许手机接入」。";
    failSession(reason, true);
    return;
  }
  S.transport=tr;
  S.pathLabel=tr.label;
  S.useWebCodecs=typeof window.VideoDecoder==="function" && typeof window.EncodedVideoChunk==="function";
  state="challenge";
  timeLimit(8500,"对方电脑未响应握手，请重试。", true);
  setOverlay(true,`已连通 ${tr.label}，正在验证密码…`);
  let hs=null;
  setTimeout(()=>{ if(token===requestId && state==="challenge") try{tr.sendText(JSON.stringify({type:"auth_hello"}));}catch(_){} }, 1200);

  const handle = async item=>{
    if(token!==requestId) return;
    if(S.active){
      if(!item.isText) await onEncryptedPacket(item.data);
      return;
    }
    if(!item.isText) return;
    let obj;
    try{obj=JSON.parse(item.text);}catch(_){return;}
    if(state==="challenge" && obj.type==="auth_challenge"){
      state="auth";
      if(obj.totp_required && !p.otp){
        disconnectSession();
        toggleAdv(true);
        $("inpPass").focus();
        showToast("电脑已开启两步验证，请填写连接密码和验证器中的动态码。");
        return;
      }
      const nonce=String(obj.nonce||""), client=getMobileId();
      if(!/^[0-9a-f]{32}$/i.test(nonce)) throw new Error("Bad challenge");
      S.lastConnParams=null;
      const proof=computeAuthProof(p.secret,p.pass,nonce);
      hs=new PacketCipher(deriveHandshakeKey(p.secret,p.pass,nonce));
      p.pass=p.secret="";
      const login_enc=await loginToken(hs,nonce,client,p.otp);
      p.otp="";
      if(token!==requestId) return;
      tr.sendText(JSON.stringify({
        type:"auth_response",proof,login_enc,client_name:p.nick,client_id:client,
        quality:S.quality,target_fps:S.targetFps,proto:2,turbo:false,clip_img:false,
        mobile:true,pixel_format:"yuv420p",web_jpeg:!S.useWebCodecs
      }));
      setOverlay(true,obj.consent_required ? "请等待对方在电脑上同意连接…" : "正在建立加密远程桌面…");
      timeLimit(35000,"等待电脑授权超时，请重新连接。", true);
    }else if(state==="auth" && obj.type==="auth_result"){
      if(!obj.ok){
        S.lastConnParams = null; // Fatal auth rejection: clear saved pass
        failSession(obj.reason||"连接密码不正确或对方拒绝了接入。", false);
        return;
      }
      const key=await hs.decryptRaw(b64ToU8(obj.room_key_enc));
      if(token!==requestId) return;
      if(key.length!==32) throw new Error("Bad key");
      S.cipher=new PacketCipher(key);
      hs=null;
      clearTimeout(phaseTimer);
      state="active";
      S.active=true; S.waitingKey=true; S.lastSeq=0;
      S.lastReceived=S.lastRefresh=S.lastPaint=performance.now();
      S.hostName=String(obj.host_name||(p.mode==="lan"?p.lanAddr:p.target));
      S.canControl=obj.can_control!==false;
      if(p.remember){
        if(p.mode==="lan"){
          lsSet("fr_last_lan", p.lanAddr);
          saveDevice({mode:"lan", target:p.lanAddr, name:S.hostName});
        } else {
          lsSet("fr_last_device",p.target);
          saveDevice({mode:"cloud",target:p.target,name:S.hostName});
        }
      }
      $("inpPass").value="";
      setOverlay(true,"正在载入远程画面…");
      $("telemetryPill").classList.toggle("hidden",!S.showTel);
      syncMenuUI();
      sendJson({type:"list_monitors"});
      requestNewFrame();
      S.pingTimer=setInterval(checkConnection,1000);
      S.metricTimer=setInterval(()=>{
        S.fps=S.framesSec;
        S.kbps=Math.round(S.bytesSec*8/1000);
        S.framesSec=0; S.bytesSec=0;
        updateTelemetryUI();
      },1000);
    }
  };
  let pending=Promise.resolve();
  tr.setHandlers(item=>{
    pending=pending.then(()=>handle(item)).catch(()=>{
      if(token===requestId) failSession("安全握手校验失败，请核对连接密码与团队暗号。", false);
    });
  });
}

function requestNewFrame(){
  if(!S.active || S.desktopPaused) return;
  const ticket = S.videoGeneration;
  S.waitingKey=true;
  S.lastRefresh=performance.now();
  clearTimeout(frameTimer);
  clearTimeout(phaseTimer);
  sendJson({type:"request_full_frame"});
  frameTimer=setTimeout(()=>{
    if(ticket!==S.videoGeneration || !S.active || S.desktopPaused || document.hidden) return;
    fallbackToWebJpeg();
    sendJson({type:"request_full_frame"});
    timeLimit(12000,"未收到可显示的画面，请检查电脑屏幕状态后重新连接。");
  },3800);
}

function clearFrames(){
  S.videoGeneration++;
  clearTimeout(frameTimer);
  clearTimeout(phaseTimer);
  if(S.videoDecoder){ try{S.videoDecoder.close();}catch(_){} S.videoDecoder=null; }
  S.pendingJpeg=null; S.decodingJpeg=false; S.wcErrCount=0;
  lastFrameSource?.close?.();
  lastFrameSource=null;
  S.waitingKey=true; S.lastSeq=0;
  redrawFrame();
}

function updateDesktopState(obj){
  if(typeof obj.desktop_paused!=="boolean") return;
  if(Number.isSafeInteger(obj.desktop_epoch)){
    if(obj.desktop_epoch<S.desktopEpoch) return;
    S.desktopEpoch=obj.desktop_epoch;
  }
  if(S.desktopPaused===obj.desktop_paused) return;
  S.desktopPaused=obj.desktop_paused;
  clearInputNotice();
  clearFrames();
  resetLocalControls();
  if(S.desktopPaused){
    setOverlay(true,"对方电脑正在锁屏或等待系统确认。请在对方本机完成操作，画面会自动恢复。");
    $("stSpin").classList.add("hidden");
  }else{
    setOverlay(true,"正在恢复电脑画面…");
    requestNewFrame();
  }
}

function checkConnection(){
  if(!S.active || document.hidden) return;
  const now=performance.now();
  if(now-S.lastReceived>15000){
    failSession("电脑已超过 15 秒没有响应。请检查两端网络后重新连接。");
    return;
  }
  sendJson({type:"ping",ts:now/1000,rtt:S.rttMs});
}

function firstFrame(){
  if(S.desktopPaused) return;
  S.lastPaint=performance.now();
  clearTimeout(phaseTimer); clearTimeout(frameTimer);
  if(state==="active" && !$("statusOverlay").classList.contains("hidden")){
    setOverlay(false,"");
    if(!S.keyboardLocal) $("canvasWrap").focus();
    if(!S.canControl) showToast("当前为仅观看模式");
  }
}

function cleanupSession(keepParams=false){
  requestId++;
  S.active=false;
  clearInputNotice();
  S.cancelDial?.(); S.cancelDial=null;
  if(!keepParams){ S.stopped=true; S.lastConnParams=null; }
  clearInterval(S.pingTimer); clearInterval(S.metricTimer);
  if(S.transport){ S.transport.close(); S.transport=null; }
  S.cipher=null; S.desktopPaused=false; S.desktopEpoch=-1;
  S.scale=1; S.panX=0; S.panY=0; S.curX=.5; S.curY=.5;
  S.framesSec=S.bytesSec=S.fps=S.rttMs=S.kbps=0;
  S.monitors=[]; S.hostName=""; S.pathLabel="";
  $("telemetryPill").classList.add("hidden");
  $("monSection").classList.add("hidden");
  $("monList").replaceChildren();
  resetLocalControls();
  clearFrames();
}

function disconnectSession(){
  cleanupSession(false);
  state="idle";
  if(document.fullscreenElement) document.exitFullscreen?.().catch(()=>{});
  closeMenu(); hideShortcutBar();
  $("controlView").classList.add("hidden");
  $("connectView").classList.remove("hidden");
  $("inpPass").value=""; $("inpOtp").value="";
}
window.addEventListener("pagehide",()=>{if(state!=="idle") disconnectSession();});
function resetLocalControls(){
  S.inputGeneration++;
  S.dragLock=false; S.heldPhysKeys.clear();
  for(const mod of S.lockedMods) $("mod_"+mod).classList.remove("on");
  S.lockedMods.clear();
  clearTimeout(longTimer); ptrs.clear(); downPos.clear();
  maxPtr=lastTapUp=0; dtDrag=false;
  $("menuBackdrop").classList.add("hidden");
  $("shortcutBar").classList.add("hidden"); S.showKbBar=false;
  ime.value=""; imeComposing=false; ime.blur();
}
function releaseFocus(){
  if(S.active) sendJson({type:"release_keys"});
  resetLocalControls();
  cw.blur();
}
function refreshForeground(){
  if(!S.active || document.hidden) return;
  S.lastReceived=performance.now();
  checkConnection();
  if(!S.desktopPaused){
    clearFrames();
    setOverlay(true,"正在刷新电脑画面…");
    requestNewFrame();
  }
}
document.addEventListener("visibilitychange",()=>{
  if(!S.active) return;
  if(document.hidden){
    releaseFocus();
    clearTimeout(phaseTimer); clearTimeout(frameTimer);
  }else refreshForeground();
});
window.addEventListener("online",refreshForeground);
window.addEventListener("offline",()=>{
  if(S.active){ releaseFocus(); showToast("当前网络已断开，正在等待网络恢复"); }
});

function canSendInput(){
  return S.active && S.canControl && !S.desktopPaused && !document.hidden &&
    $("statusOverlay").classList.contains("hidden");
}

async function sendJson(obj){
  if(!S.active || !S.cipher || !S.transport) return;
  const input=obj.type==="key" || obj.type==="type_text" || obj.type.startsWith("mouse_");
  if(input && !canSendInput()) return;
  const tr = S.transport;
  const generation=S.inputGeneration;
  try{
    const data = await S.cipher.encryptJson(obj);
    if(S.transport===tr && (!input || (generation===S.inputGeneration && canSendInput()))) tr.sendBytes(data);
  }catch(_){}
}
async function sendMouseMove(nx, ny, force=false){
  if(!canSendInput() || !S.cipher || !S.transport) return;
  const now = performance.now();
  if(!force && (now - S.lastMouseMs) < 10) return;
  S.lastMouseMs = now;
  const buf = new ArrayBuffer(8), dv = new DataView(buf);
  dv.setFloat32(0, Math.max(0, Math.min(1, nx)), false);
  dv.setFloat32(4, Math.max(0, Math.min(1, ny)), false);
  const tr = S.transport, generation=S.inputGeneration;
  try{ const data = await S.cipher.encryptPacket(7, new Uint8Array(buf)); if(S.transport===tr && generation===S.inputGeneration && canSendInput()) tr.sendBytes(data); }catch(_){}
}
function sendMouseBtn(btn, pressed){
  if(!S.active || !S.canControl) return;
  sendJson({type:"mouse_button", x:S.curX, y:S.curY, button:btn, pressed});
}
function scheduleInput(callback, delay){
  if(!canSendInput()) return;
  const generation=S.inputGeneration;
  setTimeout(()=>{ if(generation===S.inputGeneration && canSendInput()) callback(); },delay);
}
function sendClick(btn="left"){
  sendMouseBtn(btn, true); scheduleInput(()=>sendMouseBtn(btn, false), 20);
}
function sendDoubleClick(){
  sendClick("left"); scheduleInput(()=>sendClick("left"), 55);
}
function sendWheel(dx, dy){
  if(!S.active || !S.canControl) return;
  sendJson({type:"mouse_wheel", x:S.curX, y:S.curY, dx, dy});
}

/* ============================================================================
 * 5. Dual Video Renderer (Hardware WebCodecs H.264 + Fast JPEG Fallback)
 * ============================================================================ */
const canvas = $("screenCanvas"), ctx = canvas.getContext("2d", {alpha:false});
function resizeCanvas(){
  const dpr = Math.min(window.devicePixelRatio || 1, 2.5);
  canvas.width = Math.max(1, Math.floor(window.innerWidth * dpr));
  canvas.height = Math.max(1, Math.floor(window.innerHeight * dpr));
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  recomputeRect();
  redrawFrame();
}
window.addEventListener("resize", ()=>{ resizeCanvas(); initOrbPosition(); });
window.addEventListener("orientationchange", ()=>setTimeout(()=>{ resizeCanvas(); initOrbPosition(); }, 120));

function recomputeRect(){
  const ww = window.innerWidth, wh = window.innerHeight;
  const rw = Math.max(64, S.remoteW), rh = Math.max(64, S.remoteH);
  const sc = Math.min(ww / rw, wh / rh);
  const dw = rw * sc, dh = rh * sc;
  S.baseRect = {x:(ww - dw)*0.5, y:(wh - dh)*0.5, w:dw, h:dh};
  updateCursorEl();
}

let lastFrameSource = null;
function redrawFrame(){
  const ww = window.innerWidth, wh = window.innerHeight;
  ctx.save();
  ctx.fillStyle = "#0A0B0E";
  ctx.fillRect(0, 0, ww, wh);
  if(lastFrameSource){
    ctx.translate(ww*0.5 + S.panX, wh*0.5 + S.panY);
    ctx.scale(S.scale, S.scale);
    ctx.translate(-ww*0.5, -wh*0.5);
    ctx.drawImage(lastFrameSource, S.baseRect.x, S.baseRect.y, S.baseRect.w, S.baseRect.h);
  }
  ctx.restore();
  updateCursorEl();
}

function updateCursorEl(){
  const el = $("virtualCursor");
  if(S.usingDesktopMouse || !S.touchpad || !S.active){ el.style.display = "none"; return; }
  el.style.display = "block";
  const ww = window.innerWidth, wh = window.innerHeight;
  const bx = S.baseRect.x + S.curX * S.baseRect.w;
  const by = S.baseRect.y + S.curY * S.baseRect.h;
  const sx = ww*0.5 + (bx - ww*0.5)*S.scale + S.panX - 2;
  const sy = wh*0.5 + (by - wh*0.5)*S.scale + S.panY - 2;
  el.style.transform = `translate3d(${sx.toFixed(1)}px,${sy.toFixed(1)}px,0)`;
  $("cursorPath").setAttribute("fill", S.dragLock ? "#10B981" : "#141518");
}

function fallbackToWebJpeg(){
  if(!S.useWebCodecs) return;
  S.useWebCodecs = false;
  if(S.videoDecoder){ try{S.videoDecoder.close();}catch(_){} S.videoDecoder = null; }
  sendJson({type:"set_web_jpeg", enabled:true});
}
function ensureWebCodecsDecoder(){
  if(S.videoDecoder && S.videoDecoder.state !== "closed") return S.videoDecoder;
  const ticket = S.videoGeneration;
  S.videoDecoder = new VideoDecoder({
    output: (vf)=>{
      if(ticket!==S.videoGeneration || !S.useWebCodecs || S.desktopPaused){vf.close();return;}
      S.wcErrCount = 0;
      const old = lastFrameSource;
      lastFrameSource = vf;
      firstFrame();
      redrawFrame();
      if(old && old !== vf && typeof old.close === "function") try{old.close();}catch(_){}
      S.framesSec++;
    },
    error: ()=>{
      if(ticket!==S.videoGeneration || !S.useWebCodecs || S.desktopPaused) return;
      S.wcErrCount++;
      if(S.wcErrCount >= 2){ fallbackToWebJpeg(); return; }
      S.waitingKey = true; sendJson({type:"request_full_frame"});
    }
  });
  S.videoDecoder.configure({codec:"avc1.640028", optimizeForLatency:true});
  return S.videoDecoder;
}

function renderJpegBytes(jpgU8){
  if(S.decodingJpeg){ S.pendingJpeg = jpgU8; return; }
  S.decodingJpeg = true;
  const ticket=S.videoGeneration;
  const blob = new Blob([jpgU8], {type:"image/jpeg"});
  const next = ()=>{
    if(ticket!==S.videoGeneration) return;
    S.decodingJpeg = false;
    if(S.pendingJpeg){ const nxt = S.pendingJpeg; S.pendingJpeg = null; renderJpegBytes(nxt); }
  };
  const finish = (img)=>{
    if(ticket!==S.videoGeneration || S.desktopPaused){ img.close?.(); return; }
    const old = lastFrameSource;
    lastFrameSource = img;
    firstFrame();
    redrawFrame();
    if(old && old !== img && typeof old.close === "function") try{old.close();}catch(_){}
    S.framesSec++;
    next();
  };
  if(typeof createImageBitmap === "function"){
    createImageBitmap(blob).then(finish).catch(next);
  } else {
    const url = URL.createObjectURL(blob), im = new Image();
    im.onload = ()=>{ URL.revokeObjectURL(url); finish(im); };
    im.onerror = ()=>{ URL.revokeObjectURL(url); next(); };
    im.src = url;
  }
}

async function onEncryptedPacket(enc){
  const token=requestId;
  S.bytesSec += enc.length;
  let pkt; try{ pkt = await S.cipher.decryptPacket(enc); }catch(_){ return; }
  if(token!==requestId || !S.active) return;
  S.lastReceived=performance.now();
  const t = pkt.type, pl = pkt.payload;
  if(S.desktopPaused && t!==1) return;
  if(t === 2 && pl.length > 8){
    const dv = new DataView(pl.buffer, pl.byteOffset, 8);
    const ow = dv.getUint16(0, false), oh = dv.getUint16(2, false);
    if(ow > 0 && oh > 0 && (ow !== S.remoteW || oh !== S.remoteH)){ S.remoteW=ow; S.remoteH=oh; recomputeRect(); }
    renderJpegBytes(pl.subarray(8));
    sendJson({type:"frame_ack", seq:0, n:1, rtt:S.rttMs});
  } else if((t === 6 && pl.length > 13) || (t === 5 && pl.length > 9)){
    const dv = new DataView(pl.buffer, pl.byteOffset, t===6?13:9);
    const seq = t===6 ? dv.getUint32(0,false) : 0;
    const off = t===6 ? 4 : 0;
    const ow = dv.getUint16(off,false), oh = dv.getUint16(off+2,false), isKey = dv.getUint8(off+8) !== 0;
    const nal = pl.subarray(t===6?13:9);
    if(ow > 0 && oh > 0 && (ow !== S.remoteW || oh !== S.remoteH)){ S.remoteW=ow; S.remoteH=oh; recomputeRect(); }
    if(S.waitingKey && !isKey) return;
    if(!isKey && seq > 0 && S.lastSeq > 0 && seq !== S.lastSeq + 1){
      S.waitingKey = true; sendJson({type:"request_full_frame"}); return;
    }
    S.waitingKey = false; if(seq > 0) S.lastSeq = seq;
    if(S.useWebCodecs){
      try{
        const dec = ensureWebCodecsDecoder();
        dec.decode(new EncodedVideoChunk({type: isKey?"key":"delta", timestamp: performance.now()*1000, data: nal}));
      }catch(_){
        S.wcErrCount++;
        if(S.wcErrCount >= 2) fallbackToWebJpeg();
        else { S.waitingKey = true; sendJson({type:"request_full_frame"}); }
      }
    }
    if(seq > 0) sendJson({type:"frame_ack", seq, n:1, rtt:S.rttMs});
  } else if(t === 1){
    let obj; try{ obj = JSON.parse(TD.decode(pl)); }catch(_){ return; }
    if(obj.type === "pong" || obj.type === "host_diag"){
      const previousEpoch = S.desktopEpoch, wasPaused = S.desktopPaused;
      updateDesktopState(obj);
      if(previousEpoch >= 0 && S.desktopEpoch > previousEpoch + 1) clearInputNotice();
      if(wasPaused === S.desktopPaused) updateInputNotice(obj);
      if(obj.type === "host_diag") return;
      if(!S.desktopPaused && !document.hidden && lastFrameSource && obj.video_seq>S.lastSeq &&
         S.lastReceived-S.lastPaint>4000 && S.lastReceived-S.lastRefresh>5000){
        setOverlay(true,"正在恢复电脑画面…");
        clearFrames();
        requestNewFrame();
      }
      const ms = Math.max(1, Math.round((performance.now()/1000 - (obj.ts||0))*1000));
      if(ms < 9000) S.rttMs = S.rttMs ? Math.round(S.rttMs*0.65 + ms*0.35) : ms;
    } else if(obj.type === "permission"){
      S.canControl = !!obj.can_control;
      if(!S.canControl){ clearInputNotice(); releaseFocus(); }
      showToast(S.canControl ? "已获得操控权限" : "当前为仅观看模式");
    } else if(obj.type === "desktop_state" && typeof obj.desktop_paused === "boolean"){
      updateDesktopState(obj);
    } else if(obj.type === "monitors_list" && Array.isArray(obj.monitors)){
      S.monitors = obj.monitors; S.activeMonitor = obj.active || 1; renderMonitors();
    } else if(obj.type === "toast" && obj.code === "input_status"){
      // Compatibility text for older viewers duplicates the structured status.
      updateInputNotice(obj);
    } else if(obj.type === "toast" && obj.text){
      showToast(obj.text);
    } else if(obj.type === "kicked"){
      failSession(obj.reason || "对方已结束本次远程连接");
    }
  }
}

function updateTelemetryUI(){
  const hostPrefix = S.hostName ? `${S.hostName} · ` : "";
  $("telText").textContent = `${hostPrefix}${S.fps} FPS · ${S.rttMs||"--"}ms`;
  $("telDot").style.background = S.rttMs <= 65 ? "#10B981" : (S.rttMs <= 140 ? "#F59E0B" : "#EF4444");
  $("menuMeta").textContent = `${S.pathLabel} · ${S.fps} FPS · ${S.rttMs}ms · ${S.kbps}kbps`;
}

/* ============================================================================
 * 6. Unified Desktop Mouse/Wheel + Touch Gesture Engine
 * ============================================================================ */
const ptrs = new Map(), downPos = new Map();
let maxPtr = 0, gestStart = 0, lastTapUp = 0, lastTapX = 0, lastTapY = 0;
let moved = false, longFired = false, dtDrag = false, longTimer = null;
let initDist = 1, initScale = 1, lastMidX = 0, lastMidY = 0, whX = 0, whY = 0;

function screenToNorm(cx, cy){
  const ww = window.innerWidth, wh = window.innerHeight;
  const ox = ww*0.5 + (cx - ww*0.5 - S.panX) / S.scale;
  const oy = wh*0.5 + (cy - wh*0.5 - S.panY) / S.scale;
  return [
    Math.max(0, Math.min(1, (ox - S.baseRect.x) / Math.max(1, S.baseRect.w))),
    Math.max(0, Math.min(1, (oy - S.baseRect.y) / Math.max(1, S.baseRect.h)))
  ];
}
function clampPan(){
  if(S.scale <= 1.02){ S.scale = 1; S.panX = 0; S.panY = 0; return; }
  const mx = window.innerWidth * (S.scale - 1) * 0.55;
  const my = window.innerHeight * (S.scale - 1) * 0.55;
  S.panX = Math.max(-mx, Math.min(mx, S.panX));
  S.panY = Math.max(-my, Math.min(my, S.panY));
}
function mapMouseBtn(b){ return b === 2 ? "right" : (b === 1 ? "middle" : "left"); }

const cw = $("canvasWrap");
cw.addEventListener("contextmenu", e => { e.preventDefault(); });

// Native PC / Laptop Trackpad & Mouse Wheel scrolling!
cw.addEventListener("wheel", e => {
  if(!S.active || !S.canControl) return;
  e.preventDefault();
  [S.curX, S.curY] = screenToNorm(e.clientX, e.clientY);
  const stepY = e.deltaY === 0 ? 0 : Math.round(-e.deltaY * (e.deltaMode === 1 ? 40 : 1.1));
  const stepX = e.deltaX === 0 ? 0 : Math.round(e.deltaX * (e.deltaMode === 1 ? 40 : 1.1));
  if(stepX || stepY) sendWheel(stepX, stepY);
}, {passive: false});

cw.addEventListener("pointerdown", (e)=>{
  S.keyboardLocal=false;
  cw.focus();
  if(e.pointerType === "mouse"){
    e.preventDefault();
    S.usingDesktopMouse = true; updateCursorEl();
    cw.setPointerCapture(e.pointerId);
    [S.curX, S.curY] = screenToNorm(e.clientX, e.clientY);
    sendMouseMove(S.curX, S.curY, true);
    sendMouseBtn(mapMouseBtn(e.button), true);
    return;
  }
  S.usingDesktopMouse = false;
  cw.setPointerCapture(e.pointerId);
  ptrs.set(e.pointerId, {x:e.clientX, y:e.clientY});
  downPos.set(e.pointerId, {x:e.clientX, y:e.clientY});
  if(ptrs.size > maxPtr) maxPtr = ptrs.size;

  if(ptrs.size === 1){
    gestStart = performance.now(); moved = false; longFired = false; dtDrag = false;
    const dt = gestStart - lastTapUp, dist = Math.hypot(e.clientX - lastTapX, e.clientY - lastTapY);
    if(dt < 270 && dist < 48){
      dtDrag = true;
      if(!S.touchpad){ [S.curX, S.curY] = screenToNorm(e.clientX, e.clientY); sendMouseMove(S.curX, S.curY, true); }
      sendMouseBtn("left", true);
    } else {
      clearTimeout(longTimer);
      longTimer = setTimeout(()=>{
        if(ptrs.size === 1 && !moved && !dtDrag){
          longFired = true;
          if(navigator.vibrate) navigator.vibrate(25);
          if(!S.touchpad){ [S.curX, S.curY] = screenToNorm(e.clientX, e.clientY); sendMouseMove(S.curX, S.curY, true); }
          sendClick("right"); showToast("右键单击");
        }
      }, 420);
    }
  } else if(ptrs.size === 2){
    clearTimeout(longTimer);
    if(dtDrag){ dtDrag = false; sendMouseBtn("left", false); }
    const [a, b] = [...ptrs.values()];
    initDist = Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));
    initScale = S.scale; lastMidX = (a.x+b.x)*0.5; lastMidY = (a.y+b.y)*0.5;
    whX = 0; whY = 0;
  }
});

cw.addEventListener("pointermove", (e)=>{
  if(e.pointerType === "mouse"){
    S.usingDesktopMouse = true;
    [S.curX, S.curY] = screenToNorm(e.clientX, e.clientY);
    sendMouseMove(S.curX, S.curY);
    return;
  }
  const prev = ptrs.get(e.pointerId); if(!prev) return;
  const st = downPos.get(e.pointerId) || prev;
  if(Math.hypot(e.clientX - st.x, e.clientY - st.y) > 9){ moved = true; clearTimeout(longTimer); }
  const dx = e.clientX - prev.x, dy = e.clientY - prev.y;
  ptrs.set(e.pointerId, {x:e.clientX, y:e.clientY});

  if(ptrs.size === 1 && !longFired){
    if(S.touchpad){
      S.curX = Math.max(0, Math.min(1, S.curX + (dx * S.sens) / Math.max(1, S.baseRect.w)));
      S.curY = Math.max(0, Math.min(1, S.curY + (dy * S.sens) / Math.max(1, S.baseRect.h)));
      updateCursorEl(); sendMouseMove(S.curX, S.curY);
    } else if(S.scale > 1.05 && !dtDrag && !S.dragLock){
      S.panX += dx; S.panY += dy; clampPan(); redrawFrame();
    } else {
      [S.curX, S.curY] = screenToNorm(e.clientX, e.clientY);
      sendMouseMove(S.curX, S.curY);
    }
  } else if(ptrs.size === 2){
    const [a, b] = [...ptrs.values()];
    const curD = Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));
    const mx = (a.x+b.x)*0.5, my = (a.y+b.y)*0.5;
    const mdx = mx - lastMidX, mdy = my - lastMidY;
    lastMidX = mx; lastMidY = my;
    const ratio = curD / initDist;
    if(Math.abs(ratio - 1) > 0.09 && !S.dragLock){
      S.scale = Math.max(1, Math.min(4.5, initScale * ratio));
      S.panX += mdx; S.panY += mdy; clampPan(); redrawFrame();
    } else {
      whX += mdx * S.sens; whY += mdy * S.sens;
      let sx = 0, sy = 0;
      if(Math.abs(whY) >= 14){ sy = Math.trunc(whY/14) * 120; whY %= 14; }
      if(Math.abs(whX) >= 14){ sx = Math.trunc(whX/14) * 120; whX %= 14; }
      if(sx || sy) sendWheel(sx, sy);
    }
  }
});

function onPtrEnd(e){
  if(e.pointerType === "mouse"){
    [S.curX, S.curY] = screenToNorm(e.clientX, e.clientY);
    sendMouseBtn(mapMouseBtn(e.button), false);
    return;
  }
  ptrs.delete(e.pointerId); downPos.delete(e.pointerId); clearTimeout(longTimer);
  if(dtDrag && ptrs.size === 0){ dtDrag = false; sendMouseBtn("left", false); maxPtr = 0; return; }
  if(ptrs.size === 0){
    const el = performance.now() - gestStart;
    if(!moved && !longFired && el < 320){
      if(maxPtr === 2){
        if(navigator.vibrate) navigator.vibrate(25);
        sendClick("right"); showToast("双指右键");
      } else if(maxPtr === 1){
        if(!S.touchpad){ [S.curX, S.curY] = screenToNorm(e.clientX, e.clientY); sendMouseMove(S.curX, S.curY, true); }
        const now = performance.now();
        if(now - lastTapUp < 270 && Math.hypot(e.clientX - lastTapX, e.clientY - lastTapY) < 48){
          lastTapUp = 0; sendDoubleClick();
        } else {
          lastTapUp = now; lastTapX = e.clientX; lastTapY = e.clientY; sendClick("left");
        }
      }
    }
    maxPtr = 0;
  }
}
cw.addEventListener("pointerup", onPtrEnd);
cw.addEventListener("pointercancel", ()=>{
  // A browser gesture or system interruption must never synthesize a click.
  if(S.active && S.canControl) sendJson({type:"release_keys"});
  resetLocalControls();
});

/* ============================================================================
 * 7. Physical Desktop Keyboard + Mobile IME + Shortcut Toolbar + HUD
 * ============================================================================ */
const KEY_MAP = {
  Enter:"enter", Backspace:"backspace", Tab:"tab", Escape:"esc", " ":"space",
  Delete:"delete", Insert:"insert", ArrowLeft:"left", ArrowRight:"right",
  ArrowUp:"up", ArrowDown:"down", Home:"home", End:"end", PageUp:"page_up", PageDown:"page_down",
  Control:"ctrl", Alt:"alt", Shift:"shift", Meta:"cmd", CapsLock:"caps_lock",
  F1:"f1", F2:"f2", F3:"f3", F4:"f4", F5:"f5", F6:"f6", F7:"f7", F8:"f8", F9:"f9", F10:"f10", F11:"f11"
};
const CODE_MAP = {
  Minus:"-", Equal:"=", BracketLeft:"[", BracketRight:"]", Backslash:"\\",
  Semicolon:";", Quote:"'", Comma:",", Period:".", Slash:"/", Backquote:"`"
};
function mapBrowserKey(e){
  if(KEY_MAP[e.key]) return KEY_MAP[e.key];
  if(e.code && /^Key[A-Z]$/.test(e.code)) return e.code.slice(3).toLowerCase();
  if(e.code && /^Digit[0-9]$/.test(e.code)) return e.code.slice(5);
  if(e.code && CODE_MAP[e.code]) return CODE_MAP[e.code];
  if(e.key && e.key.length === 1) return e.key.toLowerCase();
  return "";
}

window.addEventListener("keydown", (e)=>{
  if(!S.active) return;
  if(e.key === "F12"){
    e.preventDefault();
    if(document.fullscreenElement) document.exitFullscreen?.().catch(()=>{});
    S.keyboardLocal=true;
    releaseFocus();
    showToast("键盘已返回本机。点击远程画面可继续操作。");
    return;
  }
  if(!canSendInput() || S.keyboardLocal || document.activeElement!==cw || e.isComposing) return;
  const k = mapBrowserKey(e);
  if(!k) return;
  e.preventDefault();
  if(e.repeat && (k === "ctrl" || k === "alt" || k === "shift" || k === "cmd")) return;
  S.heldPhysKeys.add(k);
  sendJson({type:"key", key:k, pressed:true});
});

window.addEventListener("keyup", (e)=>{
  if(!canSendInput() || S.keyboardLocal) return;
  const k = mapBrowserKey(e);
  if(!k || !S.heldPhysKeys.has(k)) return;
  e.preventDefault();
  S.heldPhysKeys.delete(k);
  sendJson({type:"key", key:k, pressed:false});
});
window.addEventListener("blur", ()=>{
  if(S.active && (S.heldPhysKeys.size || S.lockedMods.size || S.dragLock || dtDrag)) releaseFocus();
});

const ime = $("imeInput");
let imeComposing = false;
ime.addEventListener("compositionstart", ()=>{ imeComposing = true; });
ime.addEventListener("compositionend", ()=>{ imeComposing = false; flushIme(); });
ime.addEventListener("input", ()=>{ if(!imeComposing) flushIme(); });
ime.addEventListener("keydown", (e)=>{
  if(e.key === "Backspace" && !ime.value){ e.preventDefault(); tapKey("backspace"); }
  else if(e.key === "Enter"){ e.preventDefault(); tapKey("enter"); }
});
function flushIme(){
  const v = ime.value;
  if(v){ sendJson({type:"type_text", text:v}); ime.value = ""; }
}
function toggleKeyboard(){
  S.showKbBar = true; $("shortcutBar").classList.remove("hidden"); syncMenuUI();
  if(document.activeElement === ime) { ime.blur(); cw.focus(); }
  else { ime.value = ""; ime.focus(); }
}
function toggleShortcutBar(){
  S.showKbBar = !S.showKbBar;
  $("shortcutBar").classList.toggle("hidden", !S.showKbBar);
  syncMenuUI();
}
function hideShortcutBar(){
  S.showKbBar = false; $("shortcutBar").classList.add("hidden"); ime.blur(); cw.focus(); syncMenuUI();
}
function toggleFnRow(){ $("fnRow").classList.toggle("hidden"); }

function toggleMod(m){
  if(!canSendInput()) return;
  const el = $("mod_" + m);
  if(S.lockedMods.has(m)){ S.lockedMods.delete(m); el.classList.remove("on"); sendJson({type:"key", key:m, pressed:false}); }
  else { S.lockedMods.add(m); el.classList.add("on"); sendJson({type:"key", key:m, pressed:true}); }
}
function tapKey(k){
  if(!canSendInput()) return;
  sendJson({type:"key", key:k, pressed:true});
  scheduleInput(()=>{
    sendJson({type:"key", key:k, pressed:false});
    if(S.lockedMods.size){
      for(const m of S.lockedMods){ $("mod_"+m).classList.remove("on"); sendJson({type:"key", key:m, pressed:false}); }
      S.lockedMods.clear();
    }
  }, 24);
}
function sendCombo(keys){
  if(!canSendInput()) return;
  keys.forEach((k, i)=>scheduleInput(()=>sendJson({type:"key", key:k, pressed:true}), i*16));
  const rev = [...keys].reverse();
  rev.forEach((k, i)=>scheduleInput(()=>sendJson({type:"key", key:k, pressed:false}), keys.length*16 + 24 + i*16));
}

// Top HUD Quick Buttons
$("hudKbBtn").addEventListener("click", ()=>toggleShortcutBar());
$("hudFsBtn").addEventListener("click", ()=>toggleFullscreen());
$("hudMenuBtn").addEventListener("click", ()=>openMenu());
$("hudExitBtn").addEventListener("click", ()=>disconnectSession());
$("btnTaskMgr").addEventListener("click", ()=>sendCombo(["ctrl","shift","esc"]));

// Draggable Auto-Docking Floating Orb
const orb = $("floatOrb");
let orbX = -1, orbY = 100, orbDrag = false, orbMoved = false, orbSX = 0, orbSY = 0, orbDimTimer = null;
function initOrbPosition(){
  const w = window.innerWidth, h = window.innerHeight;
  if(orbX < 0) orbX = w - 58;
  orbX = Math.max(8, Math.min(w - 54, orbX));
  orbY = Math.max(54, Math.min(h - 90, orbY));
  orb.style.left = orbX + "px"; orb.style.top = orbY + "px";
}
function armOrbDim(){
  clearTimeout(orbDimTimer); orb.classList.remove("dim");
  orbDimTimer = setTimeout(()=>{
    orb.classList.add("dim");
    const right = (orbX + 23) >= window.innerWidth * 0.5;
    orbX = right ? (window.innerWidth - 54) : 8;
    orb.style.left = orbX + "px";
  }, 2800);
}
orb.addEventListener("pointerdown", (e)=>{
  e.stopPropagation(); orb.setPointerCapture(e.pointerId);
  orbDrag = true; orbMoved = false; orbSX = e.clientX - orbX; orbSY = e.clientY - orbY; armOrbDim();
});
orb.addEventListener("pointermove", (e)=>{
  if(!orbDrag) return;
  const nx = e.clientX - orbSX, ny = e.clientY - orbSY;
  if(Math.hypot(nx - orbX, ny - orbY) > 6) orbMoved = true;
  orbX = Math.max(4, Math.min(window.innerWidth - 50, nx));
  orbY = Math.max(48, Math.min(window.innerHeight - 64, ny));
  orb.style.left = orbX + "px"; orb.style.top = orbY + "px";
});
orb.addEventListener("pointerup", ()=>{
  if(!orbDrag) return; orbDrag = false;
  if(!orbMoved) return;
  const right = (orbX + 23) >= window.innerWidth * 0.5;
  orbX = right ? (window.innerWidth - 52) : 6;
  orb.style.left = orbX + "px"; armOrbDim();
});
orb.addEventListener("click", event=>{ if(!orbMoved || event.detail===0) openMenu(); });
orb.addEventListener("pointercancel", ()=>{ orbDrag=false; });

if(!document.documentElement.requestFullscreen){
  $("hudFsBtn").classList.add("hidden");
  document.querySelectorAll(".chip").forEach(btn=>{ if(btn.textContent==="全屏切换") btn.hidden=true; });
}

function openMenu(){ syncMenuUI(); sendJson({type:"list_monitors"}); $("menuBackdrop").classList.remove("hidden"); }
function closeMenu(){ $("menuBackdrop").classList.add("hidden"); armOrbDim(); cw.focus(); }
function syncMenuUI(){
  $("menuHost").textContent = S.hostName || "远程电脑";
  updateTelemetryUI();
  $("chMode").textContent = S.touchpad ? "触控模式：触控板" : "触控模式：触屏直点";
  $("chDrag").textContent = S.dragLock ? "拖拽锁定：开" : "拖拽锁定：关";
  $("chDrag").classList.toggle("on", S.dragLock);
  $("chKbBar").classList.toggle("on", S.showKbBar);
  $("chTel").textContent = S.showTel ? "顶部状态栏：显" : "顶部状态栏：隐";
  $("chTel").classList.toggle("on", S.showTel);
  $("sensRow").classList.toggle("hidden", !S.touchpad);
  document.querySelectorAll("#menuQualGrid .qbtn").forEach(b=>b.classList.toggle("active", b.dataset.q === S.quality));
  document.querySelectorAll("#menuFpsGrid .qbtn").forEach(b=>b.classList.toggle("active", Number(b.dataset.f) === S.targetFps));
}
function toggleTouchMode(){ S.touchpad = !S.touchpad; S.usingDesktopMouse = false; updateCursorEl(); syncMenuUI(); }
function toggleDragLock(){ S.dragLock = !S.dragLock; sendMouseBtn("left", S.dragLock); updateCursorEl(); syncMenuUI(); }
function setSens(v){ S.sens = Number(v); $("lblSens").textContent = S.sens.toFixed(1) + "x"; }
function resetZoom(){ S.scale = 1; S.panX = 0; S.panY = 0; redrawFrame(); }
function toggleTelemetry(){ S.showTel = !S.showTel; $("telemetryPill").classList.toggle("hidden", !S.showTel); syncMenuUI(); }
function toggleFullscreen(){
  if(!document.fullscreenElement) document.documentElement.requestFullscreen?.().catch(()=>{});
  else document.exitFullscreen?.().catch(()=>{});
}
function changeQuality(q){ S.quality = q; S.waitingKey = true; sendJson({type:"set_quality", quality:q}); syncMenuUI(); }
function changeFps(f){ S.targetFps = f; sendJson({type:"set_fps", fps:f}); syncMenuUI(); }
function renderMonitors(){
  const sec = $("monSection"), box = $("monList");
  if(S.monitors.length <= 1){ sec.classList.add("hidden"); return; }
  sec.classList.remove("hidden"); box.innerHTML = "";
  S.monitors.forEach(m=>{
    const b = document.createElement("button"); b.type="button";
    b.className = "chip" + (m.index === S.activeMonitor ? " on" : "");
    b.textContent = `${m.name} (${m.width}×${m.height})`;
    b.onclick = ()=>{ S.waitingKey = true; sendJson({type:"switch_monitor", index:m.index}); };
    box.appendChild(b);
  });
}

document.querySelector("[data-action=action0]").addEventListener("click", ()=>toggleAdv());
document.querySelector("[data-action=action1]").addEventListener("click", ()=>startConnect());
document.querySelector("[data-action=action2]").addEventListener("click", ()=>toggleKeyboard());
document.querySelector("[data-action=action3]").addEventListener("click", ()=>toggleMod("ctrl"));
document.querySelector("[data-action=action4]").addEventListener("click", ()=>toggleMod("alt"));
document.querySelector("[data-action=action5]").addEventListener("click", ()=>toggleMod("shift"));
document.querySelector("[data-action=action6]").addEventListener("click", ()=>toggleMod("cmd"));
document.querySelector("[data-action=action7]").addEventListener("click", ()=>sendCombo(["ctrl","c"]));
document.querySelector("[data-action=action8]").addEventListener("click", ()=>sendCombo(["ctrl","v"]));
document.querySelector("[data-action=action9]").addEventListener("click", ()=>sendCombo(["ctrl","z"]));
document.querySelector("[data-action=action10]").addEventListener("click", ()=>sendCombo(["alt","tab"]));
document.querySelector("[data-action=action11]").addEventListener("click", ()=>sendCombo(["cmd","d"]));
document.querySelector("[data-action=action12]").addEventListener("click", ()=>sendCombo(["ctrl","alt","delete"]));
document.querySelector("[data-action=action13]").addEventListener("click", ()=>toggleFnRow());
document.querySelector("[data-action=action14]").addEventListener("click", ()=>hideShortcutBar());
document.querySelector("[data-action=action15]").addEventListener("click", ()=>tapKey("esc"));
document.querySelector("[data-action=action16]").addEventListener("click", ()=>tapKey("tab"));
document.querySelector("[data-action=action17]").addEventListener("click", ()=>tapKey("enter"));
document.querySelector("[data-action=action18]").addEventListener("click", ()=>tapKey("backspace"));
document.querySelector("[data-action=action19]").addEventListener("click", ()=>tapKey("delete"));
document.querySelector("[data-action=action20]").addEventListener("click", ()=>tapKey("left"));
document.querySelector("[data-action=action21]").addEventListener("click", ()=>tapKey("up"));
document.querySelector("[data-action=action22]").addEventListener("click", ()=>tapKey("down"));
document.querySelector("[data-action=action23]").addEventListener("click", ()=>tapKey("right"));
document.querySelector("[data-action=action24]").addEventListener("click", ()=>tapKey("home"));
document.querySelector("[data-action=action25]").addEventListener("click", ()=>tapKey("end"));
document.querySelector("[data-action=action26]").addEventListener("click", ()=>tapKey("page_up"));
document.querySelector("[data-action=action27]").addEventListener("click", ()=>tapKey("page_down"));
document.querySelector("[data-action=action28]").addEventListener("click", ()=>disconnectSession());
document.querySelector("[data-action=action29]").addEventListener("click", ()=>retrySession());
document.querySelector("[data-action=action30]").addEventListener("click", function(ev){ if(ev.target===this) closeMenu(); });
document.querySelector("[data-action=action31]").addEventListener("click", ()=>disconnectSession());
document.querySelector("[data-action=action32]").addEventListener("click", ()=>toggleTouchMode());
document.querySelector("[data-action=action33]").addEventListener("click", ()=>toggleDragLock());
document.querySelector("[data-action=action34]").addEventListener("click", ()=>{ closeMenu(); toggleKeyboard(); });
document.querySelector("[data-action=action35]").addEventListener("click", ()=>toggleShortcutBar());
document.querySelector("[data-action=action36]").addEventListener("click", ()=>{ resetZoom(); closeMenu(); });
document.querySelector("[data-action=action37]").addEventListener("click", ()=>{ toggleFullscreen(); closeMenu(); });
document.querySelector("[data-action=action38]").addEventListener("click", ()=>toggleTelemetry());
document.querySelector("[data-action=action39]").addEventListener("input", function(){ setSens(this.value); });
document.querySelector("[data-action=action40]").addEventListener("click", ()=>changeQuality("smooth"));
document.querySelector("[data-action=action41]").addEventListener("click", ()=>changeQuality("standard"));
document.querySelector("[data-action=action42]").addEventListener("click", ()=>changeQuality("hd"));
document.querySelector("[data-action=action43]").addEventListener("click", ()=>changeQuality("lossless"));
document.querySelector("[data-action=action44]").addEventListener("click", ()=>changeFps(30));
document.querySelector("[data-action=action45]").addEventListener("click", ()=>changeFps(60));
document.querySelector("[data-action=action46]").addEventListener("click", ()=>changeFps(90));
document.querySelector("[data-action=action47]").addEventListener("click", ()=>changeFps(120));
document.querySelector("[data-action=action48]").addEventListener("click", ()=>changeFps(0));
if("serviceWorker" in navigator && location.protocol.startsWith("http")) navigator.serviceWorker.register("./sw.js").catch(()=>{});
