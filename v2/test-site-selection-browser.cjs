'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {isSavedRoute, validateConfig, exactWire, gateFor, responseRows} = require('./site-selection-browser.cjs');
const config = (mode='show') => ({selected:['9007199254751200','9007199254751203'],decoy:'9007199254751201',
  mode,schema:'abcdefghijk',username:'fixture',password:'only-test',title:'site',button:'change',
  confirm:{enable:true,title:'question',content:'details'}});
const endpoint='https://127.0.0.1:18443/api/schoolSites:update';
function req(c, change={}) {
  const filter=JSON.stringify({$and:[{id:{$in:c.selected}}]});
  const url=change.url ?? endpoint+'?'+new URLSearchParams({filter});
  const headers={'x-data-source':'main','x-role':'root','content-type':'application/json','authorization':'Bearer stub',...change.headers};
  return {url:()=>url,method:()=>change.method || 'POST',redirectedFrom:()=>change.parent || null,
    resourceType:()=>change.kind || 'fetch', headers:()=>headers,postData:()=>change.body ?? JSON.stringify({published:c.mode!=='hide'})};
}
test('stock wire shape, exact IDs and literal body; selection order irrelevant',() => {
  const c=config(); validateConfig(c); const good=req(c);
  assert.ok(exactWire(c,good,'stub'));
  assert.ok(exactWire(c,req({...c,selected:[...c.selected].reverse()}),'stub'));
  const f=JSON.stringify({$and:[{id:{$in:c.selected}}]}), u=x=>endpoint+'?'+new URLSearchParams({filter:x});
  for (const bad of [
    {url:u(f)+'&filter='+encodeURIComponent(f)},{url:u(f)+'&forceUpdate=true'},
    {url:u(f.replace('"'+c.selected[0]+'"',c.selected[0]))},{url:u(f.replace(c.selected[0],c.decoy))},
    {url:u(f.replace(c.selected[0],c.selected[1]))},{url:u(f.replace('{"$and":','{"$and":[],"$and":'))},
    {url:u(f).replace('127.0.0.1','example.invalid')},{parent:{}},{method:'GET'},
    {headers:{'x-data-source':'other'}},{headers:{authorization:'Bearer other'}},
    {body:'{"published":true,"published":true}'},{body:'{"published":1}'},{body:'{"published":true,"code":"extra"}'},
  ]) assert.equal(exactWire(c,req(c,bad),'stub'),false);
});
test('abort, never repair, early, duplicate, external and unexpected mutations',()=>{
  for (const mode of ['show','hide','cancel']) {
    const c=config(mode), early=gateFor(c); early.auth='stub';
    assert.equal(early.pass(req(c)),false); assert.equal(early.attempts,1);
    early.armed=true; assert.equal(early.pass(req(c)),false); assert.equal(early.admitted,null);
    const g=gateFor(c); g.auth='stub'; g.armed=true; const first=req(c);
    assert.equal(g.pass(first),mode!=='cancel'); assert.equal(g.armed,false);
    if(mode!=='cancel') { assert.ok(g.verifyWrite(first,first.headers())); assert.equal(g.admitted,first); }
    assert.equal(g.pass(req(c)),false);
  }
  const c=config(), racing=gateFor(c), first=req(c), second=req(c);
  racing.auth='stub'; racing.armed=true;
  assert.ok(racing.pass(first)); assert.equal(racing.pass(second),false);
  assert.equal(racing.verifyWrite(first,first.headers()),false); assert.equal(racing.admitted,null);
  for(const [method,url] of [['GET','https://outside.invalid/static/asset.js'],['GET',endpoint.replace(':update',':destroy')],
    ['POST',endpoint.replace('schoolSites:update','flowSurfaces:applyBlueprint')],['GET','https://127.0.0.1:18443/_otkrytie/updates'],
    ['POST',endpoint.replace('schoolSites:update','auth:signIn')],['POST',endpoint.replace('schoolSites:update','roles:check')]])
    assert.equal(gateFor(config()).pass(req(config(),{method,url})),false);
});
test('two unique string-ID acknowledgements and strict boolean, without envelope spill',()=>{
  const c=config(), data=c.selected.map(id=>({id,published:true}));
  responseRows(Buffer.from(JSON.stringify({data})),c);
  for (const bad of [{data:[data[0],data[0]]},{data:[data[0],{id:c.decoy,published:true}]},
    {data:[data[0],{id:Number(data[1].id),published:true}]},{data:[data[0],{...data[1],published:1}]},
    {data,errors:[]},{data:[]}]) assert.throws(()=>responseRows(Buffer.from(JSON.stringify(bad)),c));
});

test('only the exact persisted modern page, not a fallback or a different tab, is admitted',()=>{
  const schema='abcdefghijk', saved='https://127.0.0.1:18443/v/admin/'+schema;
  assert.equal(isSavedRoute(saved,schema),true);
  for(const other of [saved+'/',saved+'?tab=abc',saved+'#tab', saved+'/tab/abcdefghijl',
    saved.replace(schema,'abcdefghijl'),saved.replace('/v/admin','/admin'),saved.replace('127.0.0.1','localhost'),
    saved.replace('18443','18444'),saved.replace('https:','http:'),saved.replace('/'+schema,''),
    saved.replace('127.0.0.1','name@127.0.0.1')]) assert.equal(isSavedRoute(other,schema),false);
  assert.equal(isSavedRoute('https://127.0.0.1:18443/v/admin/..','..'),false);
});

test('denied application routes stay blocked; diagnostics expose only fixed categories',()=>{
  const c=config(), origin='https://127.0.0.1:18443';
  const cases = [
    ['/v/signin/', 'modern-signin-slash/document/redirect', 'document'],
    ['/signin', 'legacy-signin/document/redirect', 'document'],
    ['/v/index.html', 'modern-index/document/redirect', 'document'],
    ['/v/manifest.json', 'modern-manifest/manifest/redirect', 'manifest'],
    ['/dist/2.2.53/v/assets/fake-private-hash.js', 'versioned-modern-static/script/redirect', 'script'],
    ['/dist/2.2.53/static/plugins/fake-private-module.js', 'versioned-plugin-static/script/redirect', 'script'],
    ['/v/admin/fake-private-schema', 'other-modern-admin/other/redirect', 'fake-private-kind'],
    ['/fake-private-path', 'unclassified/other/redirect', 'fake-private-kind'],
  ];
  for (const [path, category, kind] of cases) {
    const gate=gateFor(c);
    const denied=req(c,{method:'GET',url:origin+path+'?secret=fake-private-secret#fake-private-fragment',kind,parent:{}});
    assert.equal(gate.pass(denied), false);
    assert.equal(gate.fault, 'unexpected application path: '+category);
    assert.ok(('Stock site browser: stock login page (' + gate.fault + '); no retry').length < 130);
    assert.equal(gate.pass(req(c,{method:'GET',url:origin+'/v/signin'})),false);
    assert.equal(gate.fault, 'unexpected application path: '+category);
  }
  const outside=gateFor(c);
  assert.equal(outside.pass(req(c,{method:'GET',url:'https://outside.invalid/v/manifest.json',kind:'manifest'})),false);
  assert.equal(outside.fault,'outside fixture');
  const good=gateFor(c);
  assert.equal(good.pass(req(c,{method:'GET',url:origin+'/v/signin'})),true);
  assert.equal(good.pass(req(c,{method:'GET',url:origin+'/v/admin/'+c.schema})),true);
  assert.equal(good.pass(req(c,{method:'GET',url:origin+'/v/global.css',kind:'stylesheet'})),true);
});

test('recognize the exact stock missing-AMD-dependency path without permitting it',()=>{
  const c=config(), origin='https://127.0.0.1:18443';
  for(const [path,marker] of [
    ['/v/admin/@nocobase/plugin-ai/client-v2.js','disabled-ai-amd-fallback'],
    ['/v/admin/@nocobase/plugin-ai/client-v2.js.map','other-modern-admin'],
    ['/v/admin/@nocobase/plugin-mcp-server/client-v2.js','other-modern-admin'],
  ]) {
    const gate=gateFor(c);
    assert.equal(gate.pass(req(c,{method:'GET',url:origin+path,kind:'script'})),false);
    assert.equal(gate.fault,'unexpected application path: '+marker+'/script');
    assert.equal(gate.logins,0);
    assert.equal(gate.attempts,0);
  }
});
