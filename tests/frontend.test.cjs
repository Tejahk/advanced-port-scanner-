// Dependency-free JavaScript regression checks using Node's built-in VM.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const html = fs.readFileSync('frontend.html', 'utf8');
const source = html.split('<script>')[1].split('</script>')[0];
const nodes = new Map();
function node(id) {
  if (!nodes.has(id)) nodes.set(id, {
    style: {}, children: [], textContent:'', innerHTML:'', disabled:false,
    appendChild() {}, removeChild() {}, click() {}, remove() {}
  });
  return nodes.get(id);
}
let downloaded = '';
const sandbox = {
  console, assert, Date,
  document: { getElementById: node, createElement: () => node('created'), body: node('body') },
  setInterval() {}, clearInterval() {}, setTimeout() {},
  fetch: async () => ({ok:true}), AbortSignal,
  Blob: class { constructor(parts) { downloaded = parts.join(''); } },
  URL: {createObjectURL() { return 'blob:test'; }, revokeObjectURL() {}},
  downloaded: () => downloaded
};
vm.createContext(sandbox);
vm.runInContext(source + String.raw`
const payload = '<img src=x onerror="alert(1)">';
const fixture = {ip:'127.0.0.1', display_host:payload, hostname:payload, status:'up',
  mac:payload, latency:1, scan_time:1, open_count:1,
  os_info:{os:payload,confidence:'low',method:payload,all_hints:[{os:payload,confidence:'low',method:payload}]},
  ports:[{port:123, status:'open',service:'unknown',version:payload,risk:'INFO',latency:1}]};
const rendered = renderHost(fixture);
assert(!rendered.includes(payload));
assert(rendered.includes('&lt;img'));
assert.equal(esc('&<>"\''), '&amp;&lt;&gt;&quot;&#39;');
assert.equal(csv('=1+1'), '"\'=1+1"');
assert.equal(csv('a"b'), '"a""b"');
allResults = [fixture];
doExport('html'); assert(!downloaded().includes(payload)); assert(downloaded().includes('&lt;img'));
doExport('xml'); assert(!downloaded().includes(payload)); assert(downloaded().includes('&lt;img'));
doExport('csv'); assert(downloaded().includes('""alert(1)""'));
scanDone({state:'cancelled'}); assert.equal(document.getElementById('pd').textContent, 'Scan cancelled (partial results).');
scanDone({state:'failed'}); assert.equal(document.getElementById('pd').textContent, 'Scan failed.');
`, sandbox);
console.log('Frontend regression passed: rendering, CSV/HTML/XML escaping, cancellation and failure UI');
