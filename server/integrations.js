const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const winrm = require('./winrm');
const specs = require('./destinations.json');
const has = kind => Object.hasOwn(specs,kind);
const needsLogin = kind => has(kind) && !!specs[kind].secret;
const samples = Object.fromEntries(Object.entries(specs).map(([kind,s])=>[kind,s.example]));
const guid = '[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}';
const awsArn = new RegExp('^arn:(aws|aws-us-gov|aws-cn):acm:([a-z0-9-]+):[0-9]{12}:certificate/'+guid+'$');
const cli = ['kubernetes','acm','appgateway'];
const httpsKinds = ['cpanel','rest','vcenter'];
const windowsKinds = ['exchange','rdgateway'];
const safePath = p => /^\/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*\/)*[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(p);
const dns = name => /^(?:[A-Za-z0-9][A-Za-z0-9-]*\.)+[a-zA-Z0-9-]+$/.test(name);

function validate({kind, host, target}) {
  if (!has(kind) || typeof host!=='string' || typeof target!=='string' || !host || !target ||
      /[\x00-\x1f\x7f]/.test(host+target)) throw new Error('Enter the connection and target.');
  const spec=specs[kind];
  const bad = () => {throw new Error('Check '+spec.name+' settings. Expected '+spec.hint+' and '+spec.example+'.');};
  if (spec.choices && !spec.choices.includes(target)) bad();
  if (httpsKinds.includes(kind) || windowsKinds.includes(kind)) {
    const [name,port='443']=host.split(':');
    if (!/^[a-z0-9][a-z0-9.-]*(?::[1-9][0-9]{0,4})?$/i.test(host) || +port>65535) bad();
    if (kind==='vcenter' && !dns(name)) bad();
    if (kind==='cpanel' && !dns(target)) bad();
    if (kind==='rest' && !safePath(target)) bad();
  } else if (kind==='acm') {
    if (!/^[a-z0-9_][\w.-]*$/i.test(host) || !awsArn.test(target)) bad();
  } else if (kind==='appgateway') {
    if (!new RegExp('^'+guid+'/[a-z0-9_().-]+/[a-z0-9_][a-z0-9_.-]*$','i').test(host) || !/^[a-z0-9_][\w.-]*$/i.test(target)) bad();
  } else if (kind==='kubernetes') {
    if (!/^[a-zA-Z0-9_][\w.:@/-]*$/.test(host) || !/^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9.-]*$/.test(target)) bad();
  } else {
    if (!/^(?:[\w.]+@)?[a-z0-9][a-z0-9.-]*$/i.test(host)) bad();
    if (kind==='haproxy' && !(safePath(target) && target.endsWith('.pem'))) bad();
    if (kind==='traefik' && !(safePath(target) && /^\/.+\/[^/]+\.ya?ml$/.test(target))) bad();
    if (kind==='docker' && !(/^[a-z0-9][\w.-]*:\/[^:]+$/i.test(target) && safePath(target.split(':')[1]))) bad();
    if (kind==='plesk' && !(dns(target.split('/')[0]) && /^[^/]+\/[a-z0-9_][a-z0-9_. -]*$/i.test(target))) bad();
    if (kind==='tomcat') tomcatTarget(target,bad);
  }
}

// Do not echo device error bodies. They may include the uploaded key.
async function call(url, method, headers, body, accepted=[200]) {
  const response = await fetch(url,{method,headers,body,redirect:'error',signal:AbortSignal.timeout(90000)});
  if (!accepted.includes(response.status)) {
    await response.body?.cancel();
    throw new Error('HTTP '+response.status+'. Check the resource, login and permissions. Verify live TLS before retrying.');
  }
  return response;
}
async function readJSON(response) {
  try { return await response.json(); }
  catch { throw new Error('The service returned an invalid JSON response. Check the API address.'); }
}

async function web({kind,host,target},login,f) {
  const base='https://'+host;
  if (kind==='vcenter') {
    const auth='Basic '+Buffer.from(login.user+':'+login.password).toString('base64');
    const session=await readJSON(await call(base+'/api/session','POST',{Authorization:auth},undefined,[200,201]));
    if (typeof session!=='string' || !session) throw new Error('No vCenter session returned.');
    const headers={'vmware-api-session-id':session,'Content-Type':'application/json'};
    try {
      const endpoint=base+'/api/vcenter/certificate-management/vcenter/tls';
      if (!f) await call(endpoint,'GET',headers);
      else await call(endpoint,'PUT',headers,JSON.stringify({cert:f.full,key:f.key}),[204]);
    } finally { await call(base+'/api/session','DELETE',headers,undefined,[200,204]).catch(()=>{}); }
  } else if (kind==='cpanel') {
    if (!/^[a-z0-9_-]+$/i.test(login.user)) throw new Error('Enter the cPanel account name.');
    const url=base+(host.includes(':')?'':':2083')+'/execute/SSL/';
    const headers={Authorization:'cpanel '+login.user+':'+login.password};
    const form=f ? new URLSearchParams({domain:target,cert:f.cert,key:f.key,...(f.chain && {cabundle:f.chain})}) : undefined;
    const response=await call(url+(f?'install_ssl':'installed_hosts'),f?'POST':'GET',headers,form);
    const data=await readJSON(response);
    if (data.result?.status!==1) throw new Error('cPanel could not complete the SSL request. Check domain ownership and token permissions.');
  } else {
    const headers={Authorization:'Bearer '+login.password,'Content-Type':'application/json'};
    const body=f?JSON.stringify({certificate:f.cert,chain:f.chain,fullchain:f.full,privateKey:f.key}):undefined;
    const response=await call(base+target,f?'PUT':'GET',headers,body,[200,204]);
    if (response.status===200) {
      const data=await readJSON(response);
      if (data?.success===false || data?.ok===false || data?.error || (f && data?.success!==true && data?.ok!==true)) throw new Error('The REST endpoint reported a failure.');
    }
  }
}

const exchangeScript = String.raw`
$ErrorActionPreference='Stop'
Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
if (!$data.pfx) { Get-ExchangeCertificate | Out-Null; exit 0 }
$password = ConvertTo-SecureString $data.password -AsPlainText -Force
$cert = Import-ExchangeCertificate -FileData ([Convert]::FromBase64String($data.pfx)) -Password $password
if (!$cert.Thumbprint) { throw 'Certificate import failed' }
Enable-ExchangeCertificate -Thumbprint $cert.Thumbprint -Services $data.services -Force -Confirm:$false
`;
const gatewayScript = String.raw`
$ErrorActionPreference='Stop'
Import-Module RemoteDesktop
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
if (!$data.pfx) { Get-RDCertificate -Role RDGateway | Out-Null; exit 0 }
$file = [IO.Path]::GetTempFileName()
try {
  [IO.File]::WriteAllBytes($file, [Convert]::FromBase64String($data.pfx))
  $password = ConvertTo-SecureString $data.password -AsPlainText -Force
  Set-RDCertificate -Role RDGateway -ImportPath $file -Password $password -Force
} finally { Remove-Item -LiteralPath $file -Force }
`;
function pfx(auto,f) {
  const password=crypto.randomBytes(32).toString('hex');
  return {password,pfx:auto.buildPfx(f.key,f.full,password,'Certify').toString('base64')};
}

async function commandLine({kind,host,target},f,auto,execute) {
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'certify-deploy-'));
  const file=(name,content)=>{
    const output=path.join(tmp,name);
    fs.writeFileSync(output,content,{flag:'wx',mode:0o600});
    return output;
  };
  try {
    if (kind==='acm') {
      const options=['--profile',host,'--region',awsArn.exec(target)[2],'--certificate-arn',target,'--no-cli-pager'];
      const type=await execute('aws',['acm','describe-certificate',...options,'--query','Certificate.Type','--output','text'],'',true);
      if (type!=='IMPORTED') throw new Error('Only imported ACM certificates can be replaced.');
      if (f) await execute('aws',['acm','import-certificate',...options,'--certificate','fileb://'+file('cert.pem',f.cert),
        '--private-key','fileb://'+file('key.pem',f.key),...(f.chain?['--certificate-chain','fileb://'+file('chain.pem',f.chain)]:[])]);
    } else if (kind==='kubernetes') {
      const [namespace,name]=target.split('/');
      const opts=['--context',host,'--namespace',namespace];
      const type=await execute('kubectl',[...opts,'get','secret',name,'-o','jsonpath={.type}'],'',true);
      if (type!=='kubernetes.io/tls') throw new Error('Select an existing kubernetes.io/tls Secret.');
      if (f) {
        const patch=[{op:'test',path:'/type',value:type},
          {op:'add',path:'/data/tls.crt',value:Buffer.from(f.full).toString('base64')},
          {op:'add',path:'/data/tls.key',value:Buffer.from(f.key).toString('base64')}];
        await execute('kubectl',[...opts,'patch','secret',name,'--type=json','--patch-file',file('patch.json',JSON.stringify(patch))]);
      }
    } else {
      const [subscription,group,gateway]=host.split('/');
      const opts=['--subscription',subscription,'--resource-group',group,'--gateway-name',gateway,'--name',target,'--only-show-errors'];
      // Invoke Azure CLI's bundled Python directly on Windows instead of interpolating into cmd.exe.
      const python=process.platform==='win32' && [process.env.ProgramFiles,process.env['ProgramFiles(x86)'],process.env.LOCALAPPDATA]
        .filter(Boolean).map(p=>path.join(p,'Microsoft SDKs','Azure','CLI2','python.exe')).find(p=>fs.existsSync(p));
      const az=(verb,extra,read=false)=>execute(python || 'az',[...(python?['-IBm','azure.cli']:[]),
        'network','application-gateway','ssl-cert',verb,...opts,...extra],'',read);
      const current=JSON.parse(await az('show',['--query','{name:name,vault:keyVaultSecretId}','-o','json'],true));
      if (current.name!==target || current.vault) throw new Error('Select an uploaded SSL certificate without a Key Vault reference.');
      if (f) {
        const bundle=pfx(auto,f);
        await az('update',['--cert-file',file('bundle.pfx',Buffer.from(bundle.pfx,'base64')),
          '--cert-password','@'+file('password',bundle.password),'-o','none']);
      }
    }
  } finally { fs.rmSync(tmp,{recursive:true,force:true}); }
}

/**
 * Tomcat target: "<home>/conf/<keystore>[#alias]". The Tomcat home is the
 * parent of conf, so bin/shutdown.sh and bin/startup.sh sit next to it.
 */
function tomcatTarget(target,bad=()=>{throw new Error('Check the Tomcat keystore path.');}) {
  const [store,alias='tomcat',...rest]=target.split('#');
  const match=/^(\/.+)\/conf\/[^/]+\.(jks|keystore|p12|pfx)$/i.exec(store);
  if (rest.length || !safePath(store) || !match || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(alias)) bad();
  return {store,alias,home:match[1],type:/\.(p12|pfx)$/i.test(store)?'PKCS12':'JKS'};
}

// Runs over SSH as the login user. Root needs nothing else; any other user
// needs passwordless sudo for exactly: cat <store>, tee <store>,
// <home>/bin/shutdown.sh and <home>/bin/startup.sh. keytool runs unprivileged
// on private copies in a temporary folder. Secrets arrive on stdin.
function tomcatScript({store,alias,home,type},deploy,fingerprint='') {
  const quoted=home.replace(/\./g,'\\.').replace(/^\//,'');
  return `set -eu
umask 077
store='${store}'
home='${home}'
alias='${alias}'
type='${type}'
if test "$(id -u)" = 0; then SUDO=; else SUDO='sudo -n'; fi
fail() { echo "$1" >&2; exit 1; }
command -v keytool >/dev/null || fail 'keytool was not found on the server PATH'
test -x "$home/bin/startup.sh" && test -x "$home/bin/shutdown.sh" || fail 'Tomcat bin/startup.sh and bin/shutdown.sh were not found'
if test -n "$SUDO"; then
  for c in "cat $store" "tee $store" "$home/bin/shutdown.sh" "$home/bin/startup.sh"; do
    sudo -n -l $c >/dev/null 2>&1 || fail "sudo is not allowed without a password for: $c"
  done
fi
tmp=$(mktemp -d /tmp/certify.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
IFS= read -r data
printf %s "$data" | base64 -d > "$tmp/storepass"
$SUDO cat "$store" > "$tmp/original" || fail 'The keystore could not be read'
keytool -list -keystore "$tmp/original" -storetype "$type" -storepass:file "$tmp/storepass" -alias "$alias" >/dev/null 2>&1 ||
  fail "The keystore password was incorrect or alias $alias does not exist"
${deploy ? `IFS= read -r data
printf %s "$data" | base64 -d > "$tmp/srcpass"
IFS= read -r data
printf %s "$data" | base64 -d > "$tmp/p12"
cp "$tmp/original" "$tmp/next"
keytool -importkeystore -noprompt -srcalias "$alias" -destalias "$alias" -srckeystore "$tmp/p12" -srcstoretype PKCS12 \
  -srcstorepass:file "$tmp/srcpass" -destkeystore "$tmp/next" -deststoretype "$type" \
  -deststorepass:file "$tmp/storepass" -destkeypass:file "$tmp/storepass" >/dev/null 2>&1 || fail 'keytool could not import the certificate'
keytool -exportcert -alias "$alias" -keystore "$tmp/next" -storetype "$type" -storepass:file "$tmp/storepass" > "$tmp/leaf" 2>/dev/null
test "$(sha256sum "$tmp/leaf" | cut -d' ' -f1)" = '${fingerprint}' || fail 'The updated keystore does not contain the new certificate'
${deploy === 'rehearse' ? 'exit 0' : ''}
running() { pgrep -f 'catalina[.]base=/*${quoted}( |$)' >/dev/null 2>&1; }
restart() {
  $SUDO "$home/bin/shutdown.sh" </dev/null >/dev/null 2>&1 || true
  i=0; while running; do i=$((i+1)); test $i -le 60 || return 2; sleep 1; done
  $SUDO "$home/bin/startup.sh" </dev/null >/dev/null 2>&1 || return 3
  i=0; until running; do i=$((i+1)); test $i -le 30 || return 3; sleep 1; done
}
rollback() {
  trap - EXIT HUP INT TERM
  set +e
  if $SUDO tee "$store" < "$tmp/original" >/dev/null; then
    if restart; then echo 'Previous files restored' >&2; else echo 'Rollback needs attention' >&2; fi
  else echo 'Rollback needs attention' >&2; fi
  rm -rf "$tmp"
  exit 1
}
trap rollback EXIT HUP INT TERM
$SUDO tee "$store" < "$tmp/next" >/dev/null
set +e
restart
code=$?
set -e
test $code = 2 && fail 'Tomcat did not stop within 60 seconds'
test $code = 0 || fail 'Tomcat did not start'
trap - EXIT HUP INT TERM
rm -rf "$tmp"` : ''}`;
}

async function tomcat(dest,login,f,ssh,auto) {
  const t=tomcatTarget(dest.target);
  const input=[login.password];
  let fingerprint='';
  if (f) {
    const pass=crypto.randomBytes(24).toString('hex');
    // buildPfx uses 3DES/SHA1, which keytool from old Java 8 releases can read.
    input.push(pass,auto.buildPfx(f.key,f.full,pass,t.alias));
    fingerprint=new crypto.X509Certificate(f.cert).fingerprint256.replaceAll(':','').toLowerCase();
  }
  await ssh(dest.host,tomcatScript(t,dest.rehearsal && f ? 'rehearse' : !!f,fingerprint),input.map(v=>Buffer.from(v).toString('base64')).join('\n')+'\n');
}

// Paths are validated before interpolation. Payloads use SSH stdin, never arguments.
function plan({kind,target}) {
  if (kind==='proxmox') return {
    check:'command -v pvenode >/dev/null; pvenode cert info >/dev/null',
    install:'pvenode cert set "$tmp/full" "$tmp/key" --force --restart'
  };
  if (kind==='plesk') {
    const [domain,name]=target.split('/');
    return {
      check:`command -v plesk >/dev/null; plesk bin certificate --list -domain ${domain} >/dev/null`,
      install:`set -- plesk bin certificate --update '${name}' -domain ${domain} -cert-file "$tmp/cert" -key-file "$tmp/key"
if test -s "$tmp/chain"; then set -- "$@" -cacert-file "$tmp/chain"; fi
"$@"`
    };
  }
  if (kind==='traefik') {
    const folder=path.posix.dirname(target);
    const data=target+'.certify';
    return {
      check:`test -w '${folder}'; test ! -L '${target}'; test ! -L '${data}'
if test -e '${target}'; then grep -qx '# Managed by Certify' '${target}'; fi`,
      install:`mkdir -p '${data}'
next=$(mktemp -d '${data}/version.XXXXXXXX')
cp "$tmp/full" "$next/fullchain.pem"
cp "$tmp/key" "$next/privkey.pem"
printf '# Managed by Certify\\ntls:\\n  certificates:\\n    - certFile: "%s/fullchain.pem"\\n      keyFile: "%s/privkey.pem"\\n' "$next" "$next" > "$next/config"
mv "$next/config" '${target}'`
    };
  }
  if (kind==='haproxy') return {
    check:'command -v haproxy >/dev/null; test -f /etc/haproxy/haproxy.cfg',
    files:[[target,'combined']],
    activate:'sudo -n haproxy -c -f /etc/haproxy/haproxy.cfg && sudo -n systemctl reload haproxy'
  };
  if (kind==='docker') {
    const [name,dir]=target.split(':');
    return {
      check:`docker inspect --type container --format '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' ${name} | grep -Fx '${dir}' >/dev/null`,
      files:[[dir+'/fullchain.pem','full'],[dir+'/privkey.pem','key']],
      activate:`docker container restart ${name} >/dev/null`
    };
  }
  if (kind==='qnap') return {
    check:'for s in Qthttpd thttpd stunnel; do test -x "/etc/init.d/$s.sh"; done',
    files:[['/etc/stunnel/stunnel.pem','qts'],['/etc/stunnel/uca.pem','chain']],
    activate:'/etc/init.d/Qthttpd.sh restart && /etc/init.d/thttpd.sh restart && /etc/init.d/stunnel.sh restart'
  };
  throw new Error('Unknown SSH destination.');
}

async function remote(dest,f,ssh) {
  const task=plan(dest);
  const files=task.files || [];
  const script=['set -eu','umask 077', task.check];
  for (const [p] of files) script.push(`test -f '${p}'; test ! -L '${p}'; test -w '${path.posix.dirname(p)}'`);
  if (!f) return ssh(dest.host,script.join('\n'));
  if (dest.kind==='qnap' && !f.chain) throw new Error('QTS needs the intermediate certificate chain.');
  script.push(`tmp=$(mktemp -d /tmp/certify.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
for part in cert chain full key; do
  IFS= read -r data
  printf %s "$data" | base64 -d > "$tmp/$part"
done
cat "$tmp/full" "$tmp/key" > "$tmp/combined"
cat "$tmp/cert" "$tmp/key" > "$tmp/qts"`);
  if (task.install) script.push(task.install);
  else {
    // Stage on the destination filesystem, preserving file ownership and permissions.
    const dir=path.posix.dirname(files[0][0]);
    script.push(`stage=$(mktemp -d '${dir}/.certify.XXXXXXXX')
trap 'rm -rf "$tmp" "$stage"' EXIT`);
    for (const [p,source] of files) {
      script.push(`cp -p '${p}' "$stage/old-${source}"
cp -p '${p}' "$stage/new-${source}"
cat "$tmp/${source}" > "$stage/new-${source}"`);
      if (['key','combined','qts'].includes(source)) script.push(`chmod o-rwx "$stage/new-${source}"`);
    }
    script.push('rollback() {','trap - EXIT HUP INT TERM','set +e','failed=0');
    for (const [p,source] of files) script.push(`mv -f "$stage/old-${source}" '${p}' || failed=1`);
    script.push(`if test "$failed" = 0; then
  ${task.activate} || failed=1
fi
if test "$failed" = 0; then echo 'Previous files restored' >&2; rm -rf "$stage"; else echo 'Rollback needs attention' >&2; fi
rm -rf "$tmp"
exit 1
}
trap rollback EXIT HUP INT TERM`);
    for (const [p,source] of files) script.push(`mv -f "$stage/new-${source}" '${p}'`);
    script.push('('+task.activate+') || exit 1','trap - EXIT HUP INT TERM','rm -rf "$tmp" "$stage"');
  }
  const input=[f.cert,f.chain,f.full,f.key].map(v=>Buffer.from(v).toString('base64')).join('\n')+'\n';
  await ssh(dest.host,script.join('\n'),input);
}

async function send(dest,login,files,ssh,auto,execute) {
  validate(dest);
  const {kind,host,target}=dest;
  if (needsLogin(kind) && (!login?.password || (specs[kind].user && !login.user) || /[\r\n]/.test(login.password+login.user)))
    throw new Error('Check saved credentials for '+specs[kind].name+'.');
  let f=null;
  if (files) {
    const parts=require('acme-client').crypto.splitPemChain(files.full);
    const normalize=values=>values.map(p=>p.trim()+'\n').join('');
    f={cert:normalize(parts.slice(0,1)),chain:normalize(parts.slice(1)),full:normalize(parts),key:files.key.trim()+'\n'};
  }
  if (windowsKinds.includes(kind)) {
    const input={services:target,...(f?pfx(auto,f):{})};
    await winrm.runPowerShell(host,login,kind==='exchange'?exchangeScript:gatewayScript,JSON.stringify(input));
  } else if (httpsKinds.includes(kind)) await web(dest,login,f);
  else if (cli.includes(kind)) await commandLine(dest,f,auto,execute);
  else if (kind==='tomcat') await tomcat(dest,login,f,ssh,auto);
  else await remote(dest,f,ssh);
}

module.exports={has,needsLogin,samples,validate,send,tomcatTarget,tomcatScript};
