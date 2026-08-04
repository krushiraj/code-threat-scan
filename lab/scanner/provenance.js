#!/usr/bin/env node
// Reads npm registry metadata JSON on stdin, prints a one-line verdict for one
// dependency. Used by scan.sh. Robust to the control characters npm embeds in
// README/description fields (which break naive shell round-tripping).
let raw = '';
process.stdin.on('data', d => (raw += d));
process.stdin.on('end', () => {
  if (!raw || /"Not found"/.test(raw)) { console.log('MISSING'); return; }
  let m;
  try { m = JSON.parse(raw); }
  catch (e) { console.log('UNPARSEABLE'); return; }
  const created = (m.time && m.time.created) || '?';
  const nver = Object.keys(m.versions || {}).length;
  const home = m.homepage || '';
  const repo = (m.repository && (m.repository.url || m.repository)) || '';
  console.log(`OK\t${created}\t${nver}\t${home}\t${repo}`);
});
