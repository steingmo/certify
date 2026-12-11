// Pure Node.js WinRM (WS-Management) client over HTTPS (default port 5986).
// Supports both NTLMv2 (Windows default with Negotiate/NTLM) and Basic auth
// over TLS, with zero external dependencies.
const https = require('node:https');
const crypto = require('node:crypto');

/* ------------------------------------------------------------------- MD4 */
// OpenSSL 3 in Node 22+ omits MD4; NTLMv2 requires MD4(UTF-16LE(password)).
function md4(buf) {
  const bitLen = buf.length * 8;
  const padLen = ((56 - ((buf.length + 1) % 64)) + 64) % 64;
  const msg = Buffer.alloc(buf.length + 1 + padLen + 8);
  buf.copy(msg);
  msg[buf.length] = 0x80;
  msg.writeUInt32LE(bitLen >>> 0, msg.length - 8);
  msg.writeUInt32LE(Math.floor(bitLen / 0x100000000), msg.length - 4);

  let a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
  const rotl = (x, s) => ((x << s) | (x >>> (32 - s))) >>> 0;
  const x = new Uint32Array(16);

  for (let i = 0; i < msg.length; i += 64) {
    for (let j = 0; j < 16; j++) x[j] = msg.readUInt32LE(i + j * 4);
    const aa = a, bb = b, cc = c, dd = d;

    const r1 = [0, 3, 1, 7, 2, 11, 3, 19, 4, 3, 5, 7, 6, 11, 7, 19, 8, 3, 9, 7, 10, 11, 11, 19, 12, 3, 13, 7, 14, 11, 15, 19];
    for (let k = 0; k < 32; k += 2) {
      const f = ((b & c) | (~b & d)) >>> 0;
      const t = rotl((a + f + x[r1[k]]) >>> 0, r1[k + 1]);
      a = d; d = c; c = b; b = t;
    }
    const r2 = [0, 3, 4, 5, 8, 9, 12, 13, 1, 3, 5, 5, 9, 9, 13, 13, 2, 3, 6, 5, 10, 9, 14, 13, 3, 3, 7, 5, 11, 9, 15, 13];
    for (let k = 0; k < 32; k += 2) {
      const g = ((b & c) | (b & d) | (c & d)) >>> 0;
      const t = rotl((a + g + x[r2[k]] + 0x5a827999) >>> 0, r2[k + 1]);
      a = d; d = c; c = b; b = t;
    }
    const r3 = [0, 3, 8, 9, 4, 11, 12, 15, 2, 3, 10, 9, 6, 11, 14, 15, 1, 3, 9, 9, 5, 11, 13, 15, 3, 3, 11, 9, 7, 11, 15, 15];
    for (let k = 0; k < 32; k += 2) {
      const h = (b ^ c ^ d) >>> 0;
      const t = rotl((a + h + x[r3[k]] + 0x6ed9eba1) >>> 0, r3[k + 1]);
      a = d; d = c; c = b; b = t;
    }

    a = (a + aa) >>> 0; b = (b + bb) >>> 0; c = (c + cc) >>> 0; d = (d + dd) >>> 0;
  }
  const out = Buffer.alloc(16);
  out.writeUInt32LE(a, 0); out.writeUInt32LE(b, 4); out.writeUInt32LE(c, 8); out.writeUInt32LE(d, 12);
  return out;
}

/* ---------------------------------------------------------------- NTLMv2 */
const NTLM_SIG = Buffer.from('NTLMSSP\0', 'ascii');
const NTLM_FLAGS = 0x00000001 | 0x00000200 | 0x00008000 | 0x00080000; // UNICODE | NTLM | ALWAYS_SIGN | EXTENDED_SESSIONSECURITY

function ntlmType1() {
  const buf = Buffer.alloc(32);
  NTLM_SIG.copy(buf, 0);
  buf.writeUInt32LE(1, 8);
  buf.writeUInt32LE(NTLM_FLAGS, 12);
  return buf.toString('base64');
}

function ntlmType3(type2Base64, username, password) {
  const type2 = Buffer.from(type2Base64, 'base64');
  if (type2.length < 32 || !type2.subarray(0, 8).equals(NTLM_SIG) || type2.readUInt32LE(8) !== 2) {
    throw new Error('Invalid NTLM challenge from Windows Server.');
  }
  const serverChallenge = type2.subarray(24, 32);
  let targetInfo = Buffer.alloc(0);
  if (type2.length >= 48) {
    const tiLen = type2.readUInt16LE(40);
    const tiOff = type2.readUInt32LE(44);
    if (tiLen > 0 && tiOff + tiLen <= type2.length) targetInfo = type2.subarray(tiOff, tiOff + tiLen);
  }

  let domain = '';
  let user = username;
  if (username.includes('\\')) {
    [domain, user] = username.split('\\', 2);
  }

  const ntHash = md4(Buffer.from(password, 'utf16le'));
  const ntlmV2Hash = crypto.createHmac('md5', ntHash)
    .update(Buffer.from(user.toUpperCase() + domain.toUpperCase(), 'utf16le'))
    .digest();

  const clientChallenge = crypto.randomBytes(8);
  // Windows FILETIME: 100-ns intervals since 1601-01-01
  const filetime = (BigInt(Date.now()) + 11644473600000n) * 10000n;
  const blob = Buffer.alloc(28 + targetInfo.length + 4);
  blob.writeUInt32LE(0x00000101, 0); // RespType=1, HiRespType=1
  blob.writeBigUInt64LE(filetime, 8);
  clientChallenge.copy(blob, 16);
  targetInfo.copy(blob, 28);

  const ntProofStr = crypto.createHmac('md5', ntlmV2Hash)
    .update(Buffer.concat([serverChallenge, blob]))
    .digest();
  const ntResponse = Buffer.concat([ntProofStr, blob]);
  const lmResponse = Buffer.alloc(24);

  const domainBuf = Buffer.from(domain, 'utf16le');
  const userBuf = Buffer.from(user, 'utf16le');
  const hostBuf = Buffer.from('CERTIFY', 'utf16le');

  let offset = 64;
  const secBuf = (b) => {
    const entry = { len: b.length, off: offset, buf: b };
    offset += b.length;
    return entry;
  };
  const lm = secBuf(lmResponse);
  const nt = secBuf(ntResponse);
  const dom = secBuf(domainBuf);
  const usr = secBuf(userBuf);
  const hst = secBuf(hostBuf);

  const msg = Buffer.alloc(offset);
  NTLM_SIG.copy(msg, 0);
  msg.writeUInt32LE(3, 8);
  const writeDesc = (pos, entry) => {
    msg.writeUInt16LE(entry.len, pos);
    msg.writeUInt16LE(entry.len, pos + 2);
    msg.writeUInt32LE(entry.off, pos + 4);
    entry.buf.copy(msg, entry.off);
  };
  writeDesc(12, lm);
  writeDesc(20, nt);
  writeDesc(28, dom);
  writeDesc(36, usr);
  writeDesc(44, hst);
  msg.writeUInt32LE(NTLM_FLAGS, 60);
  return msg.toString('base64');
}

/* ----------------------------------------------------------- WS-Management */
const NS = [
  'xmlns:s="http://www.w3.org/2003/05/soap-envelope"',
  'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"',
  'xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"',
  'xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"',
].join(' ');

const xmlEscape = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function envelope(action, body, shellId = null, extraHeaders = '') {
  const selector = shellId ? `<wsman:SelectorSet><wsman:Selector Name="ShellId">${xmlEscape(shellId)}</wsman:Selector></wsman:SelectorSet>` : '';
  return `<?xml version="1.0" encoding="UTF-8"?>` +
    `<s:Envelope ${NS}><s:Header>` +
    `<wsa:To>http://windows-host:5986/wsman</wsa:To>` +
    `<wsman:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</wsman:ResourceURI>` +
    `<wsa:ReplyTo><wsa:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>` +
    `<wsman:MaxEnvelopeSize s:mustUnderstand="true">153600</wsman:MaxEnvelopeSize>` +
    `<wsa:MessageID>uuid:${crypto.randomUUID()}</wsa:MessageID>` +
    `<wsman:Locale xml:lang="en-US" s:mustUnderstand="false"/>` +
    `<wsman:OperationTimeout>PT30S</wsman:OperationTimeout>` +
    `<wsa:Action s:mustUnderstand="true">${action}</wsa:Action>` +
    selector + extraHeaders +
    `</s:Header><s:Body>${body}</s:Body></s:Envelope>`;
}

function parseHost(host) {
  const [hostname, portStr = '5986'] = host.split(':');
  const port = Number(portStr);
  if (!hostname || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Enter a valid WinRM host or host:port.');
  }
  return { hostname, port };
}

function createClient(host, login, options = {}) {
  if (!login?.user || !login.password) throw new Error('Save WinRM credentials first.');
  const { hostname, port } = parseHost(host);
  const agent = new https.Agent({ keepAlive: true, maxSockets: 1, ...(options.agentOptions || {}) });
  let authMode = null; // 'basic' | 'ntlm'

  function rawPost(body, authHeader) {
    return new Promise((resolve, reject) => {
      const data = Buffer.from(body, 'utf8');
      const headers = {
        'Content-Type': 'application/soap+xml;charset=UTF-8',
        'Content-Length': data.length,
        Connection: 'keep-alive',
      };
      if (authHeader) headers.Authorization = authHeader;
      const req = https.request({ hostname, port, path: '/wsman', method: 'POST', headers, agent, timeout: 45000 }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
      });
      req.on('timeout', () => req.destroy(new Error('WinRM request timed out.')));
      req.on('error', (err) => {
        if (/SELF_SIGNED|UNABLE_TO_VERIFY|CERT_HAS_EXPIRED|ERR_TLS_CERT_ALTNAME_INVALID/i.test(err.code || err.message)) {
          return reject(new Error('WinRM HTTPS certificate is not trusted on this Mac. Trust the server CA or certificate in Keychain Access.'));
        }
        reject(new Error('WinRM connection failed: ' + err.message));
      });
      req.end(data);
    });
  }

  async function post(xml) {
    const basic = 'Basic ' + Buffer.from(`${login.user}:${login.password}`, 'utf8').toString('base64');

    if (authMode === 'basic') {
      const resp = await rawPost(xml, basic);
      if (resp.status === 401) throw new Error('WinRM authentication failed. Check username and password.');
      return resp;
    }

    // If already authenticated on this keep-alive TLS socket via NTLM, try sending directly.
    let resp = await rawPost(xml, authMode === 'ntlm' ? null : null);
    if (resp.status !== 401) return resp;

    const www = [].concat(resp.headers['www-authenticate'] || []).join(', ');
    if (/\b(NTLM|Negotiate)\b/i.test(www)) {
      const scheme = /\bNTLM\b/i.test(www) ? 'NTLM' : 'Negotiate';
      const step1 = await rawPost('', `${scheme} ${ntlmType1()}`);
      const challengeHeader = [].concat(step1.headers['www-authenticate'] || []).find((h) => /\b(NTLM|Negotiate)\s+[A-Za-z0-9+/=]+/i.test(h));
      const match = challengeHeader && challengeHeader.match(/\b(?:NTLM|Negotiate)\s+([A-Za-z0-9+/=]+)/i);
      if (match) {
        const type3 = ntlmType3(match[1], login.user, login.password);
        const step2 = await rawPost(xml, `${scheme} ${type3}`);
        if (step2.status !== 401) {
          authMode = 'ntlm';
          return step2;
        }
      }
    }

    if (/\bBasic\b/i.test(www)) {
      const basicResp = await rawPost(xml, basic);
      if (basicResp.status !== 401) {
        authMode = 'basic';
        return basicResp;
      }
    }

    throw new Error('WinRM authentication failed. Check username, password and WinRM HTTPS auth settings.');
  }

  return { post, close: () => agent.destroy() };
}

function extractTag(xml, localName) {
  const re = new RegExp(`<(?:[a-z0-9_-]+:)?${localName}\\b[^>]*>([\\s\\S]*?)<\\/(?:[a-z0-9_-]+:)?${localName}>`, 'i');
  const m = xml.match(re);
  return m ? m[1].trim() : null;
}

function extractStreams(xml, name) {
  const re = new RegExp(`<(?:[a-z0-9_-]+:)?Stream\\b[^>]*Name="${name}"[^>]*>([\\s\\S]*?)<\\/(?:[a-z0-9_-]+:)?Stream>`, 'gi');
  const parts = [];
  let m;
  while ((m = re.exec(xml))) {
    if (m[1].trim()) parts.push(Buffer.from(m[1].trim(), 'base64'));
  }
  return Buffer.concat(parts).toString('utf8');
}

async function runPowerShell(host, login, script, stdin = '', options = {}) {
  const client = createClient(host, login, options);
  let shellId = null;
  try {
    const createResp = await client.post(envelope(
      'http://schemas.xmlsoap.org/ws/2004/09/transfer/Create',
      '<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>',
      null,
      '<wsman:OptionSet><wsman:Option Name="WINRS_NOPROFILE">TRUE</wsman:Option><wsman:Option Name="WINRS_CODEPAGE">65001</wsman:Option></wsman:OptionSet>'
    ));
    if (createResp.status >= 400) throw new Error('WinRM failed to open shell (HTTP ' + createResp.status + ').');
    shellId = extractTag(createResp.body, 'ShellId') ||
      (createResp.body.match(/Name="ShellId"[^>]*>([^<]+)</i) || [])[1];
    if (!shellId) throw new Error('WinRM did not return a shell ID.');

    const encoded = Buffer.from(script, 'utf16le').toString('base64');
    const cmdResp = await client.post(envelope(
      'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command',
      `<rsp:CommandLine><rsp:Command>powershell.exe</rsp:Command><rsp:Arguments>-NoProfile -NonInteractive -EncodedCommand ${encoded}</rsp:Arguments></rsp:CommandLine>`,
      shellId
    ));
    if (cmdResp.status >= 400) throw new Error('WinRM failed to start PowerShell (HTTP ' + cmdResp.status + ').');
    const commandId = extractTag(cmdResp.body, 'CommandId');
    if (!commandId) throw new Error('WinRM did not return a command ID.');

    if (stdin) {
      const buf = Buffer.from(stdin, 'utf8');
      const chunkSize = 24 * 1024;
      for (let off = 0; off < buf.length; off += chunkSize) {
        const chunk = buf.subarray(off, off + chunkSize).toString('base64');
        const end = off + chunkSize >= buf.length ? ' End="true"' : '';
        const sendResp = await client.post(envelope(
          'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send',
          `<rsp:Send><rsp:Stream Name="stdin" CommandId="${xmlEscape(commandId)}"${end}>${chunk}</rsp:Stream></rsp:Send>`,
          shellId
        ));
        if (sendResp.status >= 400) throw new Error('WinRM failed to send input (HTTP ' + sendResp.status + ').');
      }
    }

    let stdout = '';
    let stderr = '';
    let exitCode = null;
    for (let i = 0; i < 60; i++) {
      const recvResp = await client.post(envelope(
        'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive',
        `<rsp:Receive><rsp:DesiredStream CommandId="${xmlEscape(commandId)}">stdout stderr</rsp:DesiredStream></rsp:Receive>`,
        shellId
      ));
      if (recvResp.status >= 400) {
        if (/2150858793|OperationTimeout/i.test(recvResp.body)) continue;
        throw new Error('WinRM receive failed (HTTP ' + recvResp.status + ').');
      }
      stdout += extractStreams(recvResp.body, 'stdout');
      stderr += extractStreams(recvResp.body, 'stderr');
      const code = extractTag(recvResp.body, 'ExitCode');
      if (code !== null) exitCode = Number(code);
      if (/CommandState[^>]*State="[^"]*\/Done"/i.test(recvResp.body)) break;
    }

    if (exitCode !== 0) {
      const detail = stderr.replace(/\s+/g, ' ').trim().slice(0, 240);
      throw new Error('Windows PowerShell failed' + (detail ? ': ' + detail : '. Check permissions and target configuration.'));
    }
    return { stdout, stderr, exitCode };
  } finally {
    if (shellId) {
      await client.post(envelope('http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete', '', shellId)).catch(() => {});
    }
    client.close();
  }
}

module.exports = { runPowerShell, md4, ntlmType1, ntlmType3, parseHost };
