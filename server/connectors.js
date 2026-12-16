const crypto = require('node:crypto');

const kinds = ['cloudflare','fortigate','pfsense','unifi'];
const isConnector = kind => kinds.includes(kind);
const samples = { cloudflare:'0'.repeat(32), fortigate:'example', pfsense:'example', unifi:'/var/lib/unifi/keystore' };
function validate({ kind, host, target }) {
  if (typeof host !== 'string' || typeof target !== 'string' || !host || !target) throw new Error('Enter the server and certificate target.');
  if (kind === 'cloudflare') {
    if (![host,target].every(v => /^[a-f0-9]{32}$/i.test(v))) throw new Error('Enter a Cloudflare zone ID and custom certificate ID (32 hex digits each).');
  } else if (kind === 'unifi') {
    if (!/^(?:[\w.]+@)?[a-z0-9][a-z0-9.-]*$/i.test(host) || !/^\/(?:[\w.-]+\/)+keystore$/.test(target) || target.includes('..'))
      throw new Error('Enter an SSH login and an absolute path ending in /keystore.');
  } else {
    if (!/^[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?$/i.test(host) || Number(host.split(':')[1]) > 65535)
      throw new Error('Enter a device hostname and optional HTTPS port.');
    if (!/^[a-z0-9_-][a-z0-9_.-]{0,78}$/i.test(target))
      throw new Error('Use letters, numbers, dots, underscores or hyphens in the target.');
  }
}

async function request(url, headers, method='GET', body) {
  const response = await fetch(url,{ method, redirect:'error', signal:AbortSignal.timeout(45000),
    headers:{...headers,'Content-Type':'application/json'}, body:body && JSON.stringify(body) });
  const result = await response.json().catch(()=>null);
  if (!response.ok || !result || result.success === false || result.status === 'error' || result.code >= 400)
    throw new Error('Device API declined the request (HTTP ' + response.status + '). Check the target, permissions and certificate format.');
  return result;
}

// Only a preconfigured host and validated path appear on the command line.
// Transfer secrets over stdin and let keytool read them from private files.
async function unifi({host,target}, password, files, ssh, auto) {
  const check = 'set -eu; command -v keytool >/dev/null; test -f ' + target +
    '; test ! -L ' + target + '; test -w ' + target + '; systemctl is-active --quiet unifi';
  if (!files) return ssh(host,check);
  const pass = crypto.randomBytes(24).toString('hex');
  const pfx = auto.buildPfx(files.key, files.full, pass, 'unifi');
  const command = check + '\n' + `
umask 077
store=${target}
tmp=$(mktemp -d "$(dirname "$store")/.certify.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
for f in destpass srcpass p12; do
  IFS= read -r data
  printf %s "$data" | base64 -d > "$tmp/$f"
done
cp -p "$store" "$tmp/original"
cp -p "$store" "$tmp/next"
keytool -importkeystore -noprompt -srcalias unifi -destalias unifi -srckeystore "$tmp/p12" -srcstoretype PKCS12 -srcstorepass:file "$tmp/srcpass" -destkeystore "$tmp/next" -deststorepass:file "$tmp/destpass" -destkeypass:file "$tmp/destpass"
keytool -exportcert -alias unifi -keystore "$tmp/next" -storepass:file "$tmp/destpass" > "$tmp/leaf"
test "$(sha256sum "$tmp/leaf" | cut -d' ' -f1)" = "${new crypto.X509Certificate(files.cert).fingerprint256.replaceAll(':','').toLowerCase()}"
mv "$tmp/next" "$store"
if ! sudo -n systemctl restart unifi; then
  mv "$tmp/original" "$store"
  sudo -n systemctl restart unifi || true
  exit 1
fi`;
  return ssh(host,command,[password,pass,pfx].map(x=>Buffer.from(x).toString('base64')).join('\n')+'\n');
}

async function send(dest, login, files, ssh, auto) {
  validate(dest);
  const {kind,host,target} = dest;
  if (!login?.password || /[\r\n]/.test(login.password)) throw new Error('Save the API token or keystore password first.');
  if (kind === 'unifi') return unifi(dest,login.password,files,ssh,auto);
  const auth = { Authorization:'Bearer '+login.password };
  if (kind === 'cloudflare') {
    const url = 'https://api.cloudflare.com/client/v4/zones/'+host+'/custom_certificates/'+target;
    const result = files ? await request(url,auth,'PATCH',{certificate:files.full,private_key:files.key}) : await request(url,auth);
    if (!result.success || result.result?.id !== target) throw new Error('Cloudflare did not confirm the selected certificate.');
  } else if (kind === 'fortigate') {
    const base = 'https://'+host+'/api/v2/';
    const result = files ? await request(base+'monitor/vpn-certificate/local/import?scope=global',auth,'POST',{
      certname:target, type:'regular', scope:'global',
      file_content:Buffer.from(files.cert).toString('base64'), key_file_content:Buffer.from(files.key).toString('base64')
    }) : await request(base+'monitor/system/status',auth);
    if (result.status !== 'success') throw new Error('FortiGate did not confirm the operation. Existing objects are never deleted.');
  } else if (kind === 'pfsense') {
    const base = 'https://'+host+'/api/v2/system/certificate';
    const headers = {'X-API-Key': login.password};
    const list = await request(base+'s?limit=0',headers);
    const rows = list.data?.filter(r=>r.refid===target);
    if (rows?.length !== 1 || !Number.isInteger(rows[0].id) || rows[0].type !== 'server')
      throw new Error('Select an existing pfSense server certificate by reference ID.');
    if (files) {
      const result = await request(base,headers,'PATCH',{id:rows[0].id,crt:files.cert,prv:files.key});
      if (result.data?.refid !== target) throw new Error('pfSense did not confirm the selected certificate.');
    }
  } else throw new Error('Unsupported destination.');
}
module.exports = { isConnector, samples, validate, send };
