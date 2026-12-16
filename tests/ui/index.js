// Node 24 reads `node --test tests/ui/` as a single module, so this file pulls in every
// *.test.mjs beside it; running the files by glob works too.
const fs = require('node:fs');
(async () => {
  for (const f of fs.readdirSync(__dirname).filter((n) => n.endsWith('.test.mjs')).sort()) await import('./' + f);
})();
