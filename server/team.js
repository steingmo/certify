const https = require('node:https');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { DatabaseSync } = require('node:sqlite');
const state = require('./state');
const delivery = require('./delivery');
const enrollment = require('./enrollment');
const sha = value => crypto.createHash('sha256').update(value).digest('hex');
const members = () => state.read('members.json');
const addresses = () => [...new Set(['127.0.0.1',...Object.values(os.networkInterfaces()).flat()
  .filter(n=>n.family==='IPv4' && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(n.address)).map(n=>n.address)])];

function ledger(auto, work) {
  const db = new DatabaseSync(path.join(auto.DATA_DIR,'deployments.sqlite'));
  try {
    db.exec('PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, digest TEXT NOT NULL)');
    return work(db);
  } finally { db.close(); }
}
function record(auto, row) {
  ledger(auto,db=>{
    db.exec('BEGIN IMMEDIATE');
    const previous = db.prepare('SELECT digest FROM events ORDER BY seq DESC LIMIT 1').get()?.digest || '';
    const data = JSON.stringify({at:new Date().toISOString(), actor:process.argv.includes('--renew')?'Scheduler':'Desktop', ...row, previous});
    db.prepare('INSERT INTO events(payload,digest) VALUES(?,?)').run(data,sha(data));
    db.exec('COMMIT');
  });
}
function events(auto, file) {
  return ledger(auto,db=>{
    if (!file) return db.prepare('SELECT payload,digest FROM events ORDER BY seq DESC LIMIT 100').all()
      .map(row=>({...JSON.parse(row.payload),digest:row.digest}));
    let previous = '';
    const lines = [];
    for (const row of db.prepare('SELECT payload,digest FROM events ORDER BY seq').iterate()) {
      const data=JSON.parse(row.payload);
      if (data.previous!==previous || sha(row.payload)!==row.digest) throw new Error('Audit integrity check failed. Preserve the database for review.');
      lines.push(JSON.stringify({...data,digest:row.digest}));
      previous = row.digest;
    }
    fs.writeFileSync(file,lines.join('\n')+'\n',{flag:'wx',mode:0o600});
    return {message:'Verified and exported '+lines.length+' events.'};
  });
}

// The confirmation covers the exact file version and destination configuration.
function snapshot(auto,c,d) {
  return sha(JSON.stringify([c.id,auto.certificateInfo(c)?.fingerprint,d.id,d.kind,d.host,d.target,d.endpoint,d.profileId]));
}
function inventory(auto) {
  return auto.listCertificates().filter(c=>!c.revoked && c.env!=='staging').flatMap(c=>auto.destinations(c).map(d=>{
    const current = auto.certificateInfo(c)?.fingerprint;
    const status = d.error?'Failed':!current?'Missing':d.verified===current?'Verified':d.fingerprint===current?'Deployed':d.lastRun?'Out of date':'Not deployed';
    return {id:snapshot(auto,c,d),certificate:c.id,destination:d.id,domain:c.domains[0],host:d.host || 'Local',target:d.target,
      kind:d.kind,endpoint:d.endpoint || '',status};
  }));
}
async function batch(auto, ids, mode, log) {
  if (!['check','deploy','verify'].includes(mode) || !Array.isArray(ids) || !ids.length || new Set(ids).size!==ids.length)
    throw new Error('Choose destinations and an operation.');
  const all = inventory(auto);
  const rows = ids.map(id=>all.find(r=>r.id===id));
  if (rows.some(r=>!r || (mode==='verify' && !r.endpoint))) throw new Error('Refresh the selection and check TLS addresses.');
  const errors=[];
  for (const row of rows) {
    const label=row.domain+' → '+row.host+' · '+row.target;
    log(label);
    try {
      const cert=auto.listCertificates().find(c=>c.id===row.certificate);
      if (!cert) throw new Error('Certificate no longer available.');
      await auto.locked(cert,async c=>{
        const d=auto.destinations(c).find(x=>x.id===row.destination);
        if (!d || c.revoked || c.env==='staging' || snapshot(auto,c,d)!==row.id) throw new Error('Files or settings changed. Review again.');
        if (mode==='check') {
          await delivery.preflight(c,{...d,destinationId:d.id},auto);
          auto.record(c.id,'Connection test',null,{},label);
        } else await auto.rollout(c,[d.id],{verify:mode==='verify',log});
      });
    } catch(err) {
      errors.push(label+' — '+auto.friendlyError(err));
      if (mode==='check') state.audit('Connection test',row.domain,auto.friendlyError(err),label);
    }
  }
  if (errors.length) throw new Error(errors.join('\n'));
  return {message:'Completed '+rows.length+' destinations.'};
}

function member(input) {
  return state.transaction(()=>{
    const list = members();
    if (input.remove) {
      const old = list.find(m=>m.id===input.id);
      if (!old) throw new Error('Member not found.');
      state.write('members.json',list.filter(m=>m.id!==input.id));
      state.audit('Revoked dashboard access',old.name);
      return {ok:true};
    }
    const name=String(input.name || '').trim();
    if (!name || name.length>80 || list.some(m=>m.name.toLowerCase()===name.toLowerCase()) || !['Viewer','Operator'].includes(input.role))
      throw new Error('Choose a role and a unique member name.');
    const token=crypto.randomBytes(32).toString('base64url');
    const row={name,role:input.role,id:crypto.randomUUID(),hash:sha(token),expires:new Date(Date.now()+30*86400000).toISOString()};
    state.write('members.json',[...list,row]);
    state.audit('Granted dashboard access',name,null,input.role);
    return {token};
  });
}

const page = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Certify · Server health</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f2f6f9;color:#162f42;font:16px system-ui}
header{background:#10283e;color:white;padding:24px 6%;display:flex;align-items:center;gap:16px;flex-wrap:wrap}
b{color:#81e7ce;font-size:21px}main{max-width:1050px;margin:auto;padding:30px 5%}
input,button{border:1px solid #9ab1bd;padding:10px 14px;border-radius:8px;font:inherit;max-width:100%}
button{background:#006d63;color:white;cursor:pointer;border-color:transparent}button:disabled{opacity:.6}
article,form{background:white;border:1px solid #d8e1e7;border-radius:14px;padding:18px;margin-bottom:12px;overflow-wrap:anywhere}
h2{font-size:18px;margin:0 0 10px}small{display:block;color:#516478;margin:7px 0}p{line-height:1.5}
</style><header><b>Certify</b> Server health <span id="identity"></span></header>
<main><form><h2>Team access</h2><input autocomplete="off" type="password" required placeholder="Access token" aria-label="Access token"> <button>Sign in</button></form>
<div id="controls" hidden><button id="refresh">Refresh</button> <button id="logout">Sign out</button></div>
<p role="status"></p><div id="list"></div></main><script src="/dashboard.js"></script></html>`;

function client() {
  const $=s=>document.querySelector(s);
  let token='';
  const status=$('[role=status]');
  const clear=()=>{token='';$('#identity').textContent='';$('#list').replaceChildren();$('form').hidden=false;$('#controls').hidden=true;status.textContent='';};
  function add(parent,tag,text) {
    const element=document.createElement(tag);
    element.textContent=text;
    parent.append(element);
    return element;
  }
  async function load(id='') {
    const active=token;
    status.textContent=id?'Checking live TLS…':'Refreshing…';
    try {
      const response=await fetch(id?'/verify/'+id:'/inventory',{method:id?'POST':'GET',headers:{Authorization:'Bearer '+active},redirect:'error'});
      if (token!==active) return;
      if (response.status===401) {clear();status.textContent='Invalid or expired access token.';return;}
      if (!response.ok) throw new Error();
      const result=await response.json();
      if (token!==active) return;
      $('form').hidden=true;
      $('#controls').hidden=false;
      $('#identity').textContent=result.name+' · '+result.role;
      status.textContent=result.message || result.certs.length+' certificates · '+new Date().toLocaleString();
      $('#list').replaceChildren();
      for (const c of result.certs) {
        const card=add($('#list'),'article','');
        add(card,'h2',c.domain);
        add(card,'small',c.expires?'Expires '+new Date(c.expires).toLocaleDateString():'Files missing');
        for (const d of c.servers) {
          const row=add(card,'p',d.host+' · '+d.kind+' · '+d.status+' ');
          if (result.role==='Operator' && d.endpoint) add(row,'button','Check TLS').onclick=()=>load(d.id);
        }
      }
    } catch {if (active===token) status.textContent='Could not refresh. Check the connection or try again shortly.';}
  }
  $('form').onsubmit=e=>{e.preventDefault();token=$('input').value.trim();$('input').value='';load();};
  $('#refresh').onclick=()=>load();
  $('#logout').onclick=clear;
  window.addEventListener('pagehide',clear);
}

let server, url='';
function handler(auto, authority, active) {
  let busy=false,last=0;
  return async (req,res)=>{
    const send=(status,data,type='application/json')=>{
      res.writeHead(status,{'Content-Type':type+'; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
        'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"});
      res.end(typeof data==='string'?data:JSON.stringify(data));
    };
    try {
      if (!active()) return send(503,{});
      if (req.headers.host!==authority || (req.headers.origin && req.headers.origin!=='https://'+authority)) return send(403,{});
      if (req.method==='GET' && req.url==='/') return send(200,page,'text/html');
      if (req.method==='GET' && req.url==='/dashboard.js') return send(200,'('+client.toString()+')()','text/javascript');
      const token=/^Bearer ([\w-]{43})$/.exec(req.headers.authorization || '')?.[1];
      const user=token && members().find(m=>m.hash===sha(token) && Date.parse(m.expires)>Date.now());
      if (!user) return send(401,{});
      const rows=inventory(auto);
      let message='';
      if (req.method==='POST' && /^\/verify\/[a-f0-9]{64}$/.test(req.url)) {
        if (user.role!=='Operator') return send(403,{});
        const row=rows.find(r=>r.id===req.url.slice(8) && r.endpoint);
        if (!row) return send(404,{});
        if (busy || Date.now()-last<2000) return send(429,{});
        busy=true;last=Date.now();
        try {
          const c=auto.listCertificates().find(c=>c.id===row.certificate);
          const fingerprint=auto.certificateInfo(c)?.fingerprint;
          if (!fingerprint) throw new Error();
          await delivery.monitor(row.endpoint,fingerprint);
          message=row.host.split('@').pop()+' · Verified live';
        } catch {message=row.host.split('@').pop()+' · TLS verification failed';}
        finally {busy=false;}
        record(auto,{actor:user.name,memberId:user.id,action:'Remote TLS check',domain:row.domain,host:row.host,target:row.target,result:message});
      } else if (req.method!=='GET' || req.url!=='/inventory') return send(404,{});
      if (!active() || !members().some(m=>m.id===user.id && Date.parse(m.expires)>Date.now())) return send(401,{});
      const certs=auto.listCertificates().filter(c=>!c.revoked && c.env!=='staging').map(c=>({
        domain:c.domains[0],expires:auto.certificateInfo(c)?.notAfter,
        servers:rows.filter(r=>r.certificate===c.id).map(r=>({id:r.id,kind:r.kind,host:r.host.split('@').pop(),status:r.status,endpoint:!!r.endpoint}))
      }));
      send(200,{certs,message,name:user.name,role:user.role});
    } catch { send(500,{}); }
  };
}

async function share(auto,input) {
  if (input.stop) {
    if (server) {server.close();server.closeAllConnections();}
    server=null;url='';
    state.audit('Stopped team dashboard');
    return {ok:true};
  }
  if (server) throw new Error('Stop the dashboard before changing its address.');
  const {address,hostname,id}=input;
  const port=Number(input.port);
  if (!addresses().includes(address) || !Number.isInteger(port) || port<1024 || port>65535 ||
      !/^[a-z0-9][a-z0-9.-]*$/i.test(hostname)) throw new Error('Choose a local address, DNS name and port from 1024 to 65535.');
  const c=auto.listCertificates().find(c=>c.id===id && !c.revoked && c.env!=='staging');
  if (!c) throw new Error('Choose an active certificate.');
  const cert=fs.readFileSync(path.join(auto.directory(c),'fullchain.pem'));
  const leaf=new crypto.X509Certificate(cert);
  if (leaf.fingerprint256!==auto.certificateInfo(c)?.fingerprint) throw new Error('Certificate files disagree. Check the local certificate.');
  if (!leaf.checkHost(hostname) || Date.parse(leaf.validFrom)>Date.now() || Date.parse(leaf.validTo)<=Date.now())
    throw new Error('Choose a current certificate matching the dashboard DNS name.');
  const authority=hostname.toLowerCase()+':'+port;
  const active=()=>{
    const current=auto.listCertificates().find(item=>item.id===id);
    return current && !current.revoked && current.env!=='staging' && Date.parse(leaf.validTo)>Date.now()
      && auto.certificateInfo(current)?.fingerprint===leaf.fingerprint256;
  };
  const listener=https.createServer({cert,key:fs.readFileSync(path.join(auto.directory(c),'privkey.pem')),minVersion:'TLSv1.2'},handler(auto,authority,active));
  listener.maxConnections=32;
  listener.requestTimeout=15000;
  await new Promise((resolve,reject)=>{
    listener.once('error',reject);
    listener.listen(port,address,resolve);
  });
  server=listener;
  url='https://'+authority;
  state.audit('Started team dashboard',hostname,null,address);
  return {url};
}
function summary(auto) {
  return {members:members().map(({hash,...m})=>m),url,addresses:addresses(),pending:enrollment.pending(),rows:inventory(auto)};
}
function register(app,auto,startJob) {
  app.post('/api/team/member',(req,res)=>res.json(member(req.body)));
  app.post('/api/team/share',async(req,res)=>res.json(await state.exclusive('sharing',()=>share(auto,req.body))));
  app.post('/api/team/enroll',async(req,res)=>res.json(await state.exclusive('enrollment',()=>enrollment.enroll(auto,req.body))));
  app.get('/api/team/events',(req,res)=>res.json({events:events(auto)}));
  app.post('/api/team/export',(req,res)=>res.json(events(auto,req.body.file)));
  app.post('/api/team/batch',(req,res)=>res.json({jobId:startJob(log=>batch(auto,req.body.ids,req.body.mode,log))}));
}
module.exports={register,summary,record,events,member,share,handler,batch,inventory};
