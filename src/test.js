const {MD5,uuidV4,uuidV7,formatUuid}=require('./core.js');const nc=require('crypto');const assert=require('assert');
const vec={'':'d41d8cd98f00b204e9800998ecf8427e','a':'0cc175b9c0f1b6a831c399e269772661','abc':'900150983cd24fb0d6963f7d28e17f72','message digest':'f96b697d7cb7938d525a2f31aaf161d0','12345678901234567890123456789012345678901234567890123456789012345678901234567890':'57edf4a22be3c955ac49da2e2107b67a'};
for(const[k,v]of Object.entries(vec))assert.equal(new MD5().update(Buffer.from(k)).hex(),v,k);
// random lengths, random chunking vs node
for(let t=0;t<300;t++){const n=Math.floor(Math.random()*5000);const d=nc.randomBytes(n);const m=new MD5();let i=0;while(i<n){const c=Math.floor(Math.random()*200)+1;m.update(d.subarray(i,i+c));i+=c;}assert.equal(m.hex(),nc.createHash('md5').update(d).digest('hex'),'len '+n);}
const big=nc.randomBytes(20*1024*1024);let t0=Date.now();const h=new MD5().update(big).hex();console.log('20MB md5 ms',Date.now()-t0, h===nc.createHash('md5').update(big).digest('hex'));
const re4=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,re7=/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const a=Array.from({length:100000},uuidV4);assert(a.every(u=>re4.test(u)));assert.equal(new Set(a).size,a.length);
const b=Array.from({length:100000},()=>uuidV7());assert(b.every(u=>re7.test(u)),'v7 format');assert.equal(new Set(b).size,b.length);
for(let i=1;i<b.length;i++)assert(b[i-1]<b[i],'v7 order at '+i);
const ms=parseInt(b[0].replace(/-/g,'').slice(0,12),16);assert(Math.abs(ms-Date.now())<5000,'v7 timestamp');
assert.equal(formatUuid('0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b',{upper:true,hyphens:false,braces:true}),'{0190A1B2C3D47E5F8A9B0C1D2E3F4A5B}');
console.log('all tests passed');

/* ---- encode / jwt / time ---- */
{
const {CODECS,b64ToBytes,decodeJwt,parseTime,fmtDuration,relative,decodeEntities}=require('./core.js');
const samples=['','a','hello world','héllo — 你好 👋','a+b/c=d?&x=1 %','<p class="x">Tom & "Jerry"\'s</p>'];
for(const s of samples)for(const k of Object.keys(CODECS)){const e=CODECS[k].enc(s);const d=CODECS[k].dec(e);assert.equal(d.text,s,`${k} round trip: ${s}`);assert(!d.binary);}
assert.equal(CODECS.base64.enc('héllo'),Buffer.from('héllo').toString('base64'));
assert.equal(CODECS.base64url.enc('??>>'),Buffer.from('??>>').toString('base64url'));
assert.equal(CODECS.base64.dec('aGVsbG8').text,'hello','unpadded');
assert.equal(CODECS.base64.dec('aGVs\nbG8=').text,'hello','whitespace');
assert.deepEqual(CODECS.base64.dec('/w==') ,{text:'ff',binary:true});
assert.equal(CODECS.hex.dec('0x68 0x69').text,'hi');assert.equal(CODECS.hex.dec('68:69').text,'hi');
assert.throws(()=>CODECS.hex.dec('abc'),/even/);assert.throws(()=>CODECS.base64.dec('a$b'),/Base64/);assert.throws(()=>CODECS.url.dec('%zz'),/URL/);
assert.equal(decodeEntities('&lt;a&gt; &#169; &#x1F44B; &copy; &bogus;'),'<a> © 👋 © &bogus;');
// JWT (jwt.io sample)
const tok='eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const j=decodeJwt('Bearer '+tok);assert.equal(j.header.alg,'HS256');assert.equal(j.payload.name,'John Doe');assert.equal(j.payload.iat,1516239022);assert.equal(j.signatureBytes,32);
assert.throws(()=>decodeJwt('a.b'),/three parts/);assert.throws(()=>decodeJwt('a.b.c.d.e'),/JWE/);assert.throws(()=>decodeJwt('e30.bm90IGpzb24.x'),/not JSON/);
// time
const iso=ms=>new Date(ms).toISOString();
assert.equal(iso(parseTime('1516239022').ms),'2018-01-18T01:30:22.000Z');
assert.equal(iso(parseTime('1516239022123').ms),'2018-01-18T01:30:22.123Z');
assert.equal(iso(parseTime('1516239022123456').ms),'2018-01-18T01:30:22.123Z');
assert.equal(iso(parseTime('1516239022123456789').ms),'2018-01-18T01:30:22.123Z');
assert.equal(iso(parseTime('1516239022','ms').ms),'1970-01-18T13:10:39.022Z');
assert.equal(iso(parseTime('2026-11-30T14:05:00Z').ms),'2026-11-30T14:05:00.000Z');
assert.equal(iso(parseTime('2026-11-30T14:05:00-08:00').ms),'2026-11-30T22:05:00.000Z');
assert(/local/.test(parseTime('2026-11-30 14:05').how));
const {v7state}=require('./core.js');v7state.ms=-1;const v7=uuidV7(Date.UTC(2026,10,30,12));assert.equal(iso(parseTime(v7).ms),'2026-11-30T12:00:00.000Z');
assert.equal(iso(parseTime('c232ab00-9414-11ec-b3c8-9f6bdeced846').ms),'2022-02-22T19:22:22.000Z'); // RFC 9562 v1 example
assert.throws(()=>parseTime(uuidV4()),/v4 UUID/);assert.throws(()=>parseTime('garbage'),/Could not read/);
assert.equal(parseTime('now',undefined,42).ms,42);
assert.equal(fmtDuration(90061001),'1d 1h 1m 1.001s');assert.equal(fmtDuration(-3600000),'−1h');assert.equal(fmtDuration(0),'0s');
assert.equal(relative(Date.now()-2*864e5),'2 days ago');assert.equal(relative(Date.now()+3*36e5+1000),'in 3 hours');
console.log('encode/jwt/time tests passed');
}
