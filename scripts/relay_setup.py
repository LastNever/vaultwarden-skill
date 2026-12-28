#!/usr/bin/env python3
"""End-to-end encrypted credential relay for headless/agent environments.

Problem: an agent running on a remote/headless machine cannot offer the user
an interactive terminal, and the master password must never travel through
chat logs or a plaintext web form.

Design:
  1. `begin`  generates a one-time RSA-2048 keypair locally. The private key
     stays on this machine (0600, short expiry). It emits a single static
     HTML page with the public key embedded. The page makes no network
     requests (CSP default-src 'none').
  2. The user opens the page on their own device, types the master password
     (and optional personal API key), and the page encrypts it locally with
     RSA-OAEP/SHA-256 via WebCrypto, producing a ciphertext blob.
  3. The user pastes the blob back through any channel (chat is fine: it is
     ciphertext bound to a one-time session id with a short expiry).
  4. `complete` decrypts locally, verifies session + expiry, feeds the
     secrets to `vault.py setup --non-interactive` via environment only,
     then wipes the pending private key.

Zero third-party dependencies: RSA key generation and OAEP decoding are
implemented with the standard library (hashlib/secrets).
"""
import argparse
import base64
import hashlib
import hmac as hmac_mod
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

BLOB_PREFIX = "VWRELAY2."
SESSION_TTL_SECONDS = 15 * 60


def config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "vaultwarden-skill"


def pending_path() -> Path:
    return config_dir() / "relay_pending.json"


# ---------- RSA key generation (Miller-Rabin) ----------
def _is_probable_prime(n: int, rounds: int = 16) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(n):
            return n


def gen_keypair(bits: int = 2048):
    e = 65537
    while True:
        p, q = _gen_prime(bits // 2), _gen_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e == 0:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = pow(e, -1, phi)
        return n, e, d


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def public_jwk(n: int, e: int) -> dict:
    return {
        "kty": "RSA",
        "n": _b64u(n.to_bytes((n.bit_length() + 7) // 8, "big")),
        "e": _b64u(e.to_bytes((e.bit_length() + 7) // 8, "big")),
        "alg": "RSA-OAEP-256",
        "ext": True,
    }


def fingerprint(n: int) -> str:
    digest = hashlib.sha256(n.to_bytes((n.bit_length() + 7) // 8, "big")).hexdigest()
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))


# ---------- RSA-OAEP decode (SHA-256, MGF1-SHA256, empty label) ----------
def _mgf1(seed: bytes, length: int) -> bytes:
    out, counter = b"", 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def oaep_decrypt(ciphertext: bytes, n: int, d: int) -> bytes:
    k = (n.bit_length() + 7) // 8
    hlen = 32
    if len(ciphertext) != k or k < 2 * hlen + 2:
        raise ValueError("invalid ciphertext length")
    m = pow(int.from_bytes(ciphertext, "big"), d, n).to_bytes(k, "big")
    if m[0] != 0:
        raise ValueError("OAEP decode failed")
    masked_seed, masked_db = m[1:1 + hlen], m[1 + hlen:]
    seed = bytes(a ^ b for a, b in zip(masked_seed, _mgf1(masked_db, hlen)))
    db = bytes(a ^ b for a, b in zip(masked_db, _mgf1(seed, k - hlen - 1)))
    if db[:hlen] != hashlib.sha256(b"").digest():
        raise ValueError("OAEP label hash mismatch")
    rest = db[hlen:]
    idx = rest.find(b"\x01")
    if idx < 0 or rest[:idx].strip(b"\x00"):
        raise ValueError("OAEP padding malformed")
    return rest[idx + 1:]



def _chacha20_block(key: bytes, nonce: bytes, counter: int) -> bytes:
    def rotl(v, c):
        return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF
    def qr(x, a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 7)
    consts = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state = consts + [int.from_bytes(key[i:i+4], "little") for i in range(0, 32, 4)] \
        + [counter] + [int.from_bytes(nonce[i:i+4], "little") for i in range(0, 12, 4)]
    work = state[:]
    for _ in range(10):
        qr(work, 0, 4, 8, 12); qr(work, 1, 5, 9, 13)
        qr(work, 2, 6, 10, 14); qr(work, 3, 7, 11, 15)
        qr(work, 0, 5, 10, 15); qr(work, 1, 6, 11, 12)
        qr(work, 2, 7, 8, 13); qr(work, 3, 4, 9, 14)
    return b"".join(((work[i] + state[i]) & 0xFFFFFFFF).to_bytes(4, "little") for i in range(16))


def chacha20_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for offset in range(0, len(data), 64):
        stream = _chacha20_block(key, nonce, offset // 64)
        chunk = data[offset:offset + 64]
        out.extend(a ^ b for a, b in zip(chunk, stream))
    return bytes(out)

# ---------- HTML page ----------
PAGE_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'">
<title>Vaultwarden Skill 安全输入</title>
<style>
:root{color-scheme:light dark}
body{font-family:system-ui,sans-serif;max-width:520px;margin:40px auto;padding:0 16px;background:#fff;color:#111}
label{display:block;margin:14px 0 4px;font-weight:600}
input,textarea{width:100%;padding:10px;box-sizing:border-box;background:#fff;color:#111;border:1px solid #999;border-radius:6px}
button{margin-top:18px;padding:12px 20px;width:100%;background:#111;color:#fff;border:0;border-radius:8px;font-size:16px}
small{color:#555;word-break:break-all}
@media (prefers-color-scheme:dark){
 body{background:#121212;color:#f2f2f2}
 input,textarea{background:#1e1e1e;color:#f2f2f2;border-color:#555}
 button{background:#f2f2f2;color:#111}
 small{color:#aaa}
}
</style>
</head><body>
<h2>Vaultwarden 主密码安全输入</h2>
<p>此页面完全离线运行，不发送任何网络请求。密码在本机浏览器内加密后生成密文，
把密文粘贴回聊天即可。会话 15 分钟内有效。</p>
<p><small>服务器：__SERVER__<br>邮箱：__EMAIL__<br>公钥指纹：__FINGERPRINT__</small></p>
<label>主密码</label><input id="pw" type="password" autocomplete="current-password">
<label>Personal API Key client_id（可选）</label><input id="cid" autocomplete="off">
<label>Personal API Key client_secret（可选）</label><input id="csecret" type="password" autocomplete="off">
<button id="go">加密生成密文</button>
<label>密文（复制全部内容发回聊天）</label><textarea id="out" rows="6" readonly></textarea>
<script>
const JWK = __JWK__;
const SESSION = "__SESSION__";
// Pure-JS SHA-256 + RSA-OAEP: WebCrypto is unavailable in non-secure
// contexts (e.g. a local .html file opened on Android), so the page must
// not depend on WebCrypto.
function sha256(bytes){
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const bitLen=bytes.length*8;
  const msg=Array.from(bytes); msg.push(0x80);
  while(msg.length%64!==56) msg.push(0);
  for(let i=7;i>=0;i--) msg.push(Math.floor(bitLen/Math.pow(2,i*8))&0xff);
  const rotr=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let off=0;off<msg.length;off+=64){
    const w=new Array(64);
    for(let i=0;i<16;i++) w[i]=(msg[off+i*4]<<24)|(msg[off+i*4+1]<<16)|(msg[off+i*4+2]<<8)|msg[off+i*4+3];
    for(let i=16;i<64;i++){
      const s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>>3);
      const s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>>10);
      w[i]=(w[i-16]+s0+w[i-7]+s1)|0;
    }
    let [a,b,c,d,e,f,g,hh]=h;
    for(let i=0;i<64;i++){
      const S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
      const ch=(e&f)^(~e&g);
      const t1=(hh+S1+ch+K[i]+w[i])|0;
      const S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
      const maj=(a&b)^(a&c)^(b&c);
      const t2=(S0+maj)|0;
      hh=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;
    }
    h=[(h[0]+a)|0,(h[1]+b)|0,(h[2]+c)|0,(h[3]+d)|0,(h[4]+e)|0,(h[5]+f)|0,(h[6]+g)|0,(h[7]+hh)|0];
  }
  const out=new Uint8Array(32);
  h.forEach((v,i)=>{out[i*4]=v>>>24;out[i*4+1]=v>>>16;out[i*4+2]=v>>>8;out[i*4+3]=v;});
  return out;
}
function mgf1(seed,len){
  const out=new Uint8Array(len); let done=0,counter=0;
  while(done<len){
    const block=new Uint8Array(seed.length+4);
    block.set(seed); block[seed.length+3]=counter&0xff;
    block[seed.length+2]=(counter>>8)&0xff;
    const hash=sha256(block);
    out.set(hash.subarray(0,Math.min(32,len-done)),done);
    done+=32; counter++;
  }
  return out;
}
function b64uToBytes(s){
  s=s.replace(/-/g,"+").replace(/_/g,"/");
  while(s.length%4) s+="=";
  const bin=atob(s); const out=new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++) out[i]=bin.charCodeAt(i);
  return out;
}
function bytesToBigInt(bytes){
  let n=0n; for(const b of bytes) n=(n<<8n)|BigInt(b); return n;
}
function modpow(base,exp,mod){
  let result=1n; base%=mod;
  while(exp>0n){ if(exp&1n) result=result*base%mod; base=base*base%mod; exp>>=1n; }
  return result;
}
function rsaOaepEncrypt(message){
  const nBytes=b64uToBytes(JWK.n), eBytes=b64uToBytes(JWK.e);
  const n=bytesToBigInt(nBytes), e=bytesToBigInt(eBytes);
  const k=nBytes.length, hlen=32;
  if(message.length>k-2*hlen-2) throw new Error("内容太长");
  const db=new Uint8Array(k-hlen-1);
  db.set(sha256(new Uint8Array(0)),0);
  db[k-hlen-2-message.length]=1;
  db.set(message,k-hlen-1-message.length);
  const seed=new Uint8Array(hlen);
  crypto.getRandomValues(seed);
  const dbMask=mgf1(seed,k-hlen-1);
  const maskedDb=db.map((b,i)=>b^dbMask[i]);
  const seedMask=mgf1(maskedDb,hlen);
  const maskedSeed=seed.map((b,i)=>b^seedMask[i]);
  const em=new Uint8Array(k);
  em.set(maskedSeed,1); em.set(maskedDb,1+hlen);
  let ct=modpow(bytesToBigInt(em),e,n);
  const out=new Uint8Array(k);
  for(let i=k-1;i>=0;i--){ out[i]=Number(ct&0xffn); ct>>=8n; }
  return out;
}

function concat(a,b){const o=new Uint8Array(a.length+b.length);o.set(a);o.set(b,a.length);return o;}
function hmacSha256(key,data){
  let k=key.length>64?sha256(key):key;
  const ipad=new Uint8Array(64).fill(0x36), opad=new Uint8Array(64).fill(0x5c);
  k.forEach((b,i)=>{ipad[i]^=b;opad[i]^=b;});
  return sha256(concat(opad,sha256(concat(ipad,data))));
}
function chacha20Xor(key,nonce,data){
  const rotl=(v,c)=>((v<<c)|(v>>>(32-c)))>>>0;
  const qr=(x,a,b,c,d)=>{
    x[a]=(x[a]+x[b])>>>0; x[d]=rotl(x[d]^x[a],16);
    x[c]=(x[c]+x[d])>>>0; x[b]=rotl(x[b]^x[c],12);
    x[a]=(x[a]+x[b])>>>0; x[d]=rotl(x[d]^x[a],8);
    x[c]=(x[c]+x[d])>>>0; x[b]=rotl(x[b]^x[c],7);
  };
  const le=(bytes,off)=>bytes[off]|(bytes[off+1]<<8)|(bytes[off+2]<<16)|(bytes[off+3]<<24);
  const out=new Uint8Array(data.length);
  for(let offset=0;offset<data.length;offset+=64){
    const state=[0x61707865,0x3320646e,0x79622d32,0x6b206574];
    for(let i=0;i<8;i++) state.push(le(key,i*4));
    state.push(offset/64);
    for(let i=0;i<3;i++) state.push(le(nonce,i*4));
    const work=state.slice();
    for(let r=0;r<10;r++){
      qr(work,0,4,8,12);qr(work,1,5,9,13);qr(work,2,6,10,14);qr(work,3,7,11,15);
      qr(work,0,5,10,15);qr(work,1,6,11,12);qr(work,2,7,8,13);qr(work,3,4,9,14);
    }
    for(let i=0;i<16;i++){
      const word=(work[i]+state[i])>>>0;
      for(let j=0;j<4;j++){
        const idx=offset+i*4+j;
        if(idx<data.length) out[idx]=data[idx]^((word>>>(j*8))&0xff);
      }
    }
  }
  return out;
}
function b64(bytes){let s="";bytes.forEach(b=>s+=String.fromCharCode(b));return btoa(s);}
document.getElementById("go").onclick = () => {
  const out=document.getElementById("out");
  try{
    const password=document.getElementById("pw").value;
    if(!password){ out.value="错误：请输入主密码"; return; }
    const payload=JSON.stringify({
      session:SESSION, ts:Math.floor(Date.now()/1000), password:password,
      client_id:document.getElementById("cid").value.trim(),
      client_secret:document.getElementById("csecret").value.trim()
    });
    const key=new Uint8Array(32); crypto.getRandomValues(key);
    const nonce=new Uint8Array(12); crypto.getRandomValues(nonce);
    const ct=chacha20Xor(key,nonce,new TextEncoder().encode(payload));
    const mac=hmacSha256(key,concat(nonce,ct));
    const wrapped=rsaOaepEncrypt(key);
    out.value="VWRELAY2."+[wrapped,nonce,ct,mac].map(b64).join(".");
    document.getElementById("pw").value="";
    document.getElementById("csecret").value="";
  }catch(err){
    out.value="错误："+(err&&err.message?err.message:String(err));
  }
};
</script></body></html>
"""


def cmd_begin(args) -> int:
    n, e, d = gen_keypair()
    session = secrets.token_hex(16)
    pending = {
        "session": session,
        "created": int(time.time()),
        "expires": int(time.time()) + SESSION_TTL_SECONDS,
        "server_url": args.server_url,
        "email": args.email,
        "profile": args.profile or "default",
        "n": str(n), "e": e, "d": str(d),
    }
    path = pending_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(pending))
    os.chmod(path, 0o600)

    page = (PAGE_TEMPLATE
            .replace("__JWK__", json.dumps(public_jwk(n, e)))
            .replace("__SESSION__", session)
            .replace("__SERVER__", args.server_url)
            .replace("__EMAIL__", args.email)
            .replace("__FINGERPRINT__", fingerprint(n)))
    page_path = Path(args.page_out).expanduser()
    page_path.parent.mkdir(parents=True, exist_ok=True)
    page_path.write_text(page, encoding="utf-8")
    print(json.dumps({
        "ok": True,
        "page": str(page_path),
        "page_sha256": hashlib.sha256(page.encode()).hexdigest(),
        "fingerprint": fingerprint(n),
        "expires_in_seconds": SESSION_TTL_SECONDS,
    }, ensure_ascii=False))
    return 0


def cmd_complete(args) -> int:
    path = pending_path()
    if not path.exists():
        print(json.dumps({"ok": False, "error": "no pending relay session; run begin first"}))
        return 1
    pending = json.loads(path.read_text())
    if time.time() > pending["expires"]:
        path.unlink()
        print(json.dumps({"ok": False, "error": "relay session expired; run begin again"}))
        return 1

    blob = Path(args.blob_file).read_text().strip() if args.blob_file else sys.stdin.read().strip()
    if not blob.startswith(BLOB_PREFIX):
        print(json.dumps({"ok": False, "error": "blob must start with VWRELAY2."}))
        return 1
    parts = blob[len(BLOB_PREFIX):].split(".")
    if len(parts) != 4:
        print(json.dumps({"ok": False, "error": "malformed blob"}))
        return 1
    wrapped_key, nonce, ciphertext, mac = (base64.b64decode(x) for x in parts)
    key = oaep_decrypt(wrapped_key, int(pending["n"]), int(pending["d"]))
    expected = hmac_mod.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac_mod.compare_digest(expected, mac):
        print(json.dumps({"ok": False, "error": "MAC verification failed"}))
        return 1
    plaintext = chacha20_xor(key, nonce, ciphertext)
    payload = json.loads(plaintext.decode())
    if payload.get("session") != pending["session"]:
        print(json.dumps({"ok": False, "error": "session mismatch"}))
        return 1
    if not payload.get("password"):
        print(json.dumps({"ok": False, "error": "empty password in payload"}))
        return 1

    env = dict(os.environ)
    env["VW_MASTER_PASSWORD"] = payload["password"]
    if payload.get("client_id"):
        env["VW_CLIENT_ID"] = payload["client_id"]
    if payload.get("client_secret"):
        env["VW_CLIENT_SECRET"] = payload["client_secret"]

    vault_py = Path(__file__).with_name("vault.py")
    cmd = [sys.executable, str(vault_py), "--profile", pending["profile"],
           "setup", "--non-interactive",
           "--server-url", pending["server_url"], "--email", pending["email"]]
    result = subprocess.run(cmd, env=env, capture_output=True, text=True)
    # Wipe one-time private key regardless of outcome.
    path.unlink(missing_ok=True)
    sys.stdout.write(result.stdout)
    if result.returncode != 0:
        sys.stderr.write(result.stderr[-2000:])
    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("begin")
    b.add_argument("--server-url", required=True)
    b.add_argument("--email", required=True)
    b.add_argument("--profile", default="default")
    b.add_argument("--page-out", default="~/vaultwarden-relay.html")
    b.set_defaults(func=cmd_begin)
    c = sub.add_parser("complete")
    c.add_argument("--blob-file", help="file containing the VWRELAY2 blob; stdin if omitted")
    c.set_defaults(func=cmd_complete)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
