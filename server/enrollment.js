// The CA receives a PKCS#10 request. Its private key stays on this computer.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const state = require('./state');
const winrm = require('./winrm');
const { atomic } = require('./files');
const pending = () => state.read('enrollment.json');

const requestScript = String.raw`
$ErrorActionPreference = 'Stop'
$data = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd())) | ConvertFrom-Json
$request = New-Object -ComObject CertificateAuthority.Request
$config = $env:COMPUTERNAME + '\' + $data.ca
if ($data.requestId) {
  $status = $request.RetrievePending([int]$data.requestId, $config)
} else {
  $status = $request.Submit(257, $data.csr, ('CertificateTemplate:' + $data.template), $config)
}
$response = @{ status=$status; requestId=$request.GetRequestId() }
if ($status -eq 3) {
  $response.leaf = $request.GetCertificate(1)
  $response.chain = $request.GetCertificate(257)
}
$response | ConvertTo-Json -Compress
`;

function chain(result, names, key) {
  const forge = require('node-forge');
  const leaf = new crypto.X509Certificate(Buffer.from(result.leaf,'base64'));
  if (!leaf.checkPrivateKey(crypto.createPrivateKey(key))) throw new Error('The CA returned a different public key.');
  const sans = (leaf.subjectAltName || '').toLowerCase().split(', ').filter(n=>n.startsWith('dns:')).map(n=>n.slice(4));
  if (!names.every(n=>sans.includes(n)) || leaf.ca || Date.parse(leaf.validTo)<=Date.now() || Date.parse(leaf.validFrom)>Date.now())
    throw new Error('Check the AD CS template. The certificate must be current and include all requested DNS names.');
  const pem = '-----BEGIN PKCS7-----\n' + result.chain.trim() + '\n-----END PKCS7-----';
  const issuers = forge.pkcs7.messageFromPem(pem).certificates.map(c=>new crypto.X509Certificate(forge.pki.certificateToPem(c)));
  const ordered = [leaf];
  for (let i=0;i<issuers.length;i++) {
    const child=ordered.at(-1);
    const issuer=issuers.find(c=>c.ca && !ordered.includes(c) && child.checkIssued(c) && child.verify(c.publicKey));
    if (!issuer) break;
    ordered.push(issuer);
    if (issuer.subject === issuer.issuer) break;
  }
  return ordered.join('\n');
}

async function enroll(auto, input) {
  const existing = input.id && pending().find(p=>p.id===input.id);
  if (input.id && !existing) throw new Error('Refresh pending requests.');
  const names = existing?.names || [...new Set(String(input.domains || '').toLowerCase().split(/[\s,]+/).filter(Boolean))];
  const { host,ca,template } = existing || input;
  if (!names.length || names.some(n=> !/^(\*\.)?([a-z0-9-]+\.)+[a-z0-9-]+$/.test(n))) throw new Error('Enter DNS names separated by commas.');
  validTarget({host,ca,template});
  const id = existing?.id || crypto.randomUUID();
  const folder = path.join(auto.DATA_DIR,'adcs',id);
  const keyPath = path.join(folder,'pending.key');
  const forget = () => {
    state.write('enrollment.json',pending().filter(p=>p.id!==id));
    fs.rmSync(keyPath,{force:true});
  };
  if (input.discard && existing) {
    forget();
    state.audit('Discarded local AD CS request',names[0]);
    return {message:'Local request removed. CA status is unchanged.'};
  }
  if (!input.user || !input.password) throw new Error('Enter your Windows account and password.');
  let key, csr;
  if (existing) key = fs.readFileSync(keyPath);
  else {
    const acme = require('acme-client');
    const pair = await acme.crypto.createCsr({commonName:names[0],altNames:names},await acme.crypto.createPrivateRsaKey(2048));
    key = pair[0];
    csr = pair[1].toString().replace(/-----[^-]+-----|\s/g,'');
  }
  const result = await submit(host,{user:input.user,password:input.password},{ca,template,csr,requestId:existing?.requestId});
  const detail = ca+' · '+template+' · #'+result.requestId;
  if (!existing) {
    fs.mkdirSync(folder,{mode:0o700,recursive:true});
    atomic(keyPath,key);
    state.write('enrollment.json',[...pending(),{id,host,ca,template,names,requestId:result.requestId,autoRenew:input.autoRenew===true}]);
  }
  if (result.status===5) {
    state.audit('Pending AD CS approval',names[0],null,detail);
    return {message:'Awaiting CA approval for request #'+result.requestId+'. Retrieve it here after approval.'};
  }
  const full = chain(result,names,key);
  auto.writeCertFiles(folder,names,key,full);
  const renewing = input.autoRenew === true || (existing?.autoRenew === true && input.autoRenew !== false);
  const cert = auto.addCertificate({folder,domains:names,env:'imported',ca:'adcs',autoRenew:false,adcs:{host,ca,template}});
  forget();
  if (renewing) configure(auto,cert,{host,ca,template,user:input.user,password:input.password,autoRenew:true});
  auto.record(cert.id,'Issued by Microsoft AD CS',null,{},detail);
  return { message:'Added '+names[0]+' to Certificates.'+(renewing?' Automatic renewal is on.':'')+' Review destinations before deployment.' };
}

/** Submits a new CSR, or retrieves a pending request, through certreq's COM API on the CA host. */
async function submit(host, login, {ca,template,csr,requestId}) {
  const response = await winrm.runPowerShell(host,login,requestScript,
    Buffer.from(JSON.stringify({ca,template,csr,requestId})).toString('base64'));
  const result = JSON.parse(response.stdout.trim());
  if (![3,5].includes(result.status) || !Number.isSafeInteger(result.requestId) || result.requestId<=0)
    throw new Error('AD CS did not issue this request. Check template permissions and CA disposition.');
  if (requestId && result.requestId!==requestId) throw new Error('The CA returned a different request. Check the CA and request ID.');
  return result;
}

const loginAccount = id => 'adcs-' + id;
function validTarget({host,ca,template}) {
  if (!/^[a-z0-9.-]+(:\d+)?$/i.test(host||'') || !/^[\w .()-]{1,128}$/.test(ca||'') || !/^[\w.-]{1,128}$/.test(template||''))
    throw new Error('Enter the WinRM host, CA common name and template short name.');
}

/**
 * Saves or turns off automatic renewal for an AD CS certificate. The Windows
 * login goes to the Keychain / DPAPI store, never certificates.json.
 */
function configure(auto, cert, input) {
  if (cert.ca !== 'adcs' || cert.revoked) throw new Error('Automatic AD CS renewal applies to certificates issued by AD CS.');
  if (input.autoRenew === false) {
    auto.keychainDelete(loginAccount(cert.id));
    auto.record(cert.id,'Turned off AD CS renewal',null,{autoRenew:false,adcsPending:null,renewRetry:null});
    auto.syncScheduler();
    return;
  }
  const target = {host:String(input.host||'').trim(),ca:String(input.ca||'').trim(),template:String(input.template||'').trim()};
  validTarget(target);
  const stored = auto.keychainGet(loginAccount(cert.id));
  const changedHost = cert.adcs?.host && cert.adcs.host !== target.host;
  if (input.user && input.password) auto.keychainSet(loginAccount(cert.id),{user:input.user,password:input.password});
  else if (!stored || changedHost) throw new Error('Enter the Windows account and password for automatic renewal.');
  auto.record(cert.id,'Saved AD CS renewal',null,{adcs:target,autoRenew:true},target.ca+' · '+target.template);
  auto.syncScheduler();
}

/**
 * Renews an AD CS certificate with a new key. A request that needs manager
 * approval stays pending; later runs retrieve it with the same local key.
 */
async function renew(auto, cert, log = () => {}) {
  const target = cert.adcs;
  if (!target) throw new Error('Save the CA host, CA name and template for this certificate first.');
  validTarget(target);
  const login = auto.keychainGet(loginAccount(cert.id));
  if (!login?.user || !login?.password) throw new Error('The Windows login for AD CS renewal is missing. Save it again under Automation.');
  const folder = path.join(auto.DATA_DIR,'adcs','renew-'+cert.id);
  const keyPath = path.join(folder,'pending.key');
  const waiting = cert.adcsPending?.requestId && fs.existsSync(keyPath);
  let key, csr;
  if (waiting) {
    key = fs.readFileSync(keyPath);
    log('Checking AD CS request #'+cert.adcsPending.requestId+'…');
  } else {
    const acme = require('acme-client');
    const pair = await acme.crypto.createCsr({commonName:cert.domains[0],altNames:cert.domains},await acme.crypto.createPrivateRsaKey(2048));
    key = pair[0];
    csr = pair[1].toString().replace(/-----[^-]+-----|\s/g,'');
    log('Submitting a renewal request to '+target.ca+'…');
  }
  const result = await submit(target.host,login,{...target,csr,requestId:waiting?cert.adcsPending.requestId:undefined});
  const detail = target.ca+' · '+target.template+' · #'+result.requestId;
  if (result.status===5) {
    if (!waiting) {
      fs.mkdirSync(folder,{mode:0o700,recursive:true});
      atomic(keyPath,key);
      auto.updateCertificate(cert.id,{adcsPending:{requestId:result.requestId,at:new Date().toISOString()}});
    }
    return { pending:true, detail, message:'Renewal awaits CA approval (request #'+result.requestId+'). Certify checks again daily.' };
  }
  const issued = auto.writeCertFiles(cert.folder,cert.domains,key,chain(result,cert.domains,key));
  fs.rmSync(folder,{recursive:true,force:true});
  auto.updateCertificate(cert.id,{adcsPending:null});
  log('Issued by AD CS — valid until '+new Date(issued.notAfter).toDateString()+'.');
  return issued;
}

module.exports={pending,enroll,chain,configure,renew,submit};
