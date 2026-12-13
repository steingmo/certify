// electron-builder filters node_modules out of extraResources. The child
// process runs outside app.asar and needs its own production dependency tree.
const fs = require('node:fs');
const path = require('node:path');

module.exports = async ({ appOutDir }) => {
  const src = path.join(__dirname, '..', 'server', 'node_modules');
  const dest = path.join(appOutDir, 'resources', 'server', 'node_modules');
  await fs.promises.cp(src, dest, {
    recursive: true,
    filter: file => path.basename(file) !== '.bin',
  });
  for (const name of Object.keys(require('../server/package.json').dependencies)) {
    await fs.promises.access(path.join(dest, name, 'package.json'));
  }
};
