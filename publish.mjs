// Canale Windows. Solo Node e gh standard, nessuna dipendenza scaricata dal rilascio.
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import assert from 'node:assert/strict';

const repo = 'DevvoLazza/Velide-Releases';
const checkOnly = process.argv[2] === '--check';
const config = JSON.parse(readFileSync(new URL('./channel.json', import.meta.url)));
const publicKey = hex => {
  assert.match(hex, /^[0-9a-f]{128}$/);
  const bytes = Buffer.from(hex, 'hex');
  const key = createPublicKey({ format: 'jwk', key: {
    kty:'EC', crv:'P-256', x:bytes.subarray(0,32).toString('base64url'), y:bytes.subarray(32).toString('base64url')
  }});
  return {key, dsaEncoding:'ieee-p1363'};
};
function gh(...args) {
  const { VELIDE_TIMESTAMP: ignored, ...env } = process.env;
  return execFileSync('gh',args,{env,encoding:'utf8',timeout:45000,maxBuffer:2**20});
}
const api = (path,...args) => JSON.parse(gh('api','repos/'+repo+'/'+path,...args));
function validate(s) {
  assert.match(s.signature,/^[0-9a-f]{128}$/);
  assert(verify('sha256',Buffer.from(s.payload),publicKey(config.key),Buffer.from(s.signature,'hex')));
  const r = JSON.parse(s.payload);
  assert.equal(r.app,'it.velide.portable');
  assert.equal(r.target,'windows-x64-v1');
  assert.match(r.version,/^[1-9]\d{0,4}(?:\.(?:0|[1-9]\d{0,4})){2}$/);
  assert(r.version.split('.').every(x=>Number(x)<=65535));
  assert.equal(r.files.length,4);
  return r;
}
const names = ['Velide.exe','WebView2Loader.dll','LICENSE.txt','THIRD-PARTY.txt'];
const now = Math.floor(Date.now()/1000);
const info = checkOnly ? null : api('releases/latest');
const incoming = checkOnly ? readFileSync(process.argv[3]+'/release.json','utf8') :
  gh('release','download',info.tag_name,'-R',repo,'-p','release.json','-O','-');
const {payload,signature} = JSON.parse(incoming);
const r = validate({payload,signature});
assert(Number.isSafeInteger(r.issued) && Number.isSafeInteger(r.expires));
assert(r.issued<=now+300 && r.expires>now+86400 && r.expires-r.issued<=366*86400);
if (now+30*86400>=r.expires) console.warn('::warning::Rinnova la firma offline di Velide entro 30 giorni.');
if (info) {
  assert.equal(info.tag_name,'v'+r.version);
  assert(info.immutable && !info.draft && !info.prerelease);
}
for (const [i,name] of names.entries()){
  const file = r.version+'-'+name;
  const item = r.files[i];
  assert.match(item.sha256,/^[a-f0-9]{64}$/);
  if (checkOnly) {
    const bytes=readFileSync(process.argv[3]+'/'+file);
    assert.equal(bytes.length,item.size);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),item.sha256);
  } else {
    const asset=info.assets.find(a=>a.name===file);
    assert.equal(asset.size,item.size);
    assert.equal(asset.digest,'sha256:'+item.sha256);
  }
}
assert.notEqual(config.key,config.clock);
const message=Buffer.from('Velide.Windows.Freshness.1\n'+signature+'\n'+now);
const proof=sign('sha256',message,{key:process.env.VELIDE_TIMESTAMP,dsaEncoding:'ieee-p1363'});
assert(verify('sha256',message,publicKey(config.clock),proof));
const latest={payload,signature,stamp:{issued:now,signature:proof.toString('hex')}};
if (checkOnly) {
  console.log('Firme e file verificati',r.version);
} else {
  assert.equal(process.env.GITHUB_REPOSITORY,repo);
  const list=api('contents?ref=main');
  const old=list.find(entry=>entry.name==='latest.json');
  if (old) {
    const data=api('contents/latest.json?ref=main');
    assert.equal(old.sha,data.sha);
    const last=JSON.parse(Buffer.from(data.content,'base64'));
    const prev=validate(last);
    assert(r.issued>=prev.issued && now>=last.stamp.issued);
    const numeric=v=>v.split('.').reduce((n,x)=>n*65536+Number(x),0);
    assert(numeric(r.version)>=numeric(prev.version));
    if(r.version===prev.version)assert.equal(signature,last.signature);
  }
  const content=Buffer.from(JSON.stringify(latest)+'\n').toString('base64');
  const args=['-X','PUT','-f','branch=main','-f','message=Verifica Velide '+r.version,'-f','content='+content];
  if(old)args.push('-f','sha='+old.sha);
  api('contents/latest.json',...args);
  assert.equal(api('contents/latest.json?ref=main').content.replace(/\s/g,''),content);
  console.log('Canale aggiornato',r.version);
}
