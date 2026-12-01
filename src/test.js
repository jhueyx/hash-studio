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

/* ---- keys / numbers ---- */
{
const m=require('./core.js');const {randInt,genPassword,genPassphrase,genKey,entropyBits,strength,crackTime,parseNumber,numberViews,formatBytes}=m;
// randInt is uniform: chi-square over 6 buckets
const n=60000,c=[0,0,0,0,0,0];for(let i=0;i<n;i++)c[randInt(6)]++;const chi=c.reduce((s,x)=>s+(x-n/6)**2/(n/6),0);assert(chi<25,'randInt uniform, chi='+chi);
for(let i=0;i<2000;i++){const p=genPassword({length:12,lower:true,upper:true,digits:true,symbols:true});assert.equal(p.length,12);assert(/[a-z]/.test(p)&&/[A-Z]/.test(p)&&/\d/.test(p)&&/[!#$%&*+\-=?@^_~]/.test(p),'every set: '+p);}
for(let i=0;i<500;i++)assert(!/[Il1O0o]/.test(genPassword({length:40,lower:true,upper:true,digits:true,noAmbiguous:true})));
assert.throws(()=>genPassword({length:12}),/at least one/);assert.throws(()=>genPassword({length:2,lower:true,upper:true,digits:true}),/at least 3/);
const words=require('fs').readFileSync(__dirname+'/words.txt','utf8').split(' ');assert.equal(words.length,4096);assert.equal(new Set(words).size,4096);assert(words.every(w=>/^[a-z]{3,8}$/.test(w)));
const pp=genPassphrase({words:5,separator:'-',capitalize:true,number:true},words);assert.equal(pp.split('-').length,5);assert(/\d/.test(pp));assert(pp.split('-').every(w=>/^[A-Z]/.test(w)));
assert(/^sk_[0-9a-f]{64}$/.test(genKey({bytes:32,format:'hex',prefix:'sk_'})));
assert(/^[A-Za-z0-9_-]{43}$/.test(genKey({bytes:32,format:'base64url'})));
assert(/^[A-Za-z0-9]{43}$/.test(genKey({bytes:32,format:'alnum'})));
assert.equal(entropyBits('passphrase',{words:6}),72);assert.equal(Math.round(entropyBits('password',{length:16,lower:true,upper:true,digits:true})),95);assert.equal(entropyBits('key',{bytes:32}),256);
assert.equal(strength(40),'Weak');assert.equal(strength(72),'Strong');assert.equal(crackTime(10),'under a second');assert(/billion years|universe/.test(crackTime(128)));
const P=(s,r)=>parseNumber(s,r);
assert.equal(P('255').value,255n);assert.equal(P('0xff').value,255n);assert.equal(P('ff').value,255n);assert.equal(P('0b1111_1111').value,255n);assert.equal(P('0o377').value,255n);
assert.equal(P('11','2').value,3n);assert.equal(P('-42').value,-42n);assert.equal(P('1,000,000').value,1000000n);
assert.equal(P('123456789012345678901234567890').value,123456789012345678901234567890n);
assert.throws(()=>P('0xfg'),/hex/);assert.throws(()=>P('102','2'),/binary/);assert.throws(()=>P('0xff','2'),/prefix/);
const v=numberViews(255n);assert.equal(v.decimal,'255');assert.equal(v.hex,'0xff');assert.equal(v.binary,'0b1111 1111');assert.equal(v.octal,'0o377');assert.equal(v.bits,'8 bits (1 byte)');
assert.equal(numberViews(65535n).hex,'0xffff');assert.equal(numberViews(1234567n).decimal,'1,234,567');assert.equal(numberViews(0x12345n).hex,'0x1 2345');
assert.equal(numberViews(-1n).twos,"8-bit two's complement: 0xff");assert.equal(numberViews(-129n).twos,"16-bit two's complement: 0xff7f");
assert.equal(formatBytes(500n),'500 bytes');assert.equal(formatBytes(1500000n),'1.50 MB · 1.43 MiB');assert.equal(formatBytes(1073741824n),'1.07 GB · 1.00 GiB');
console.log('keys/numbers tests passed');
}
