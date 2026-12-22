const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const model = require("../demo/fixtures.js");

test("only predefined documentation IP fixtures are available",()=>{
  assert.equal(model.listScenarios().length,3);
  for(const {id} of model.listScenarios()){
    const fixture=model.getScenario(id);
    assert(fixture.hosts.every(h=>/^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$/.test(h.ip)));
    assert(fixture.hosts.flatMap(h=>h.ports).every(p=>["open","closed","filtered"].includes(p.status)));
  }
  assert.throws(()=>model.getScenario("127.0.0.1"));
  assert.throws(()=>model.createSession().start("https://example.com"));
});
test("all scenarios complete exactly their predefined fixture checks",()=>{
  for(const {id} of model.listScenarios()){
    const session=model.createSession();assert(session.start(id));assert.equal(session.start(id),false);
    let s=session.snapshot();assert.equal(s.percent,0);
    for(let i=0;i<s.total;i++){const next=session.step();assert.equal(next.completed,i+1);}
    s=session.snapshot();assert.equal(s.percent,100);assert.equal(s.state,"completed");
    assert.deepEqual(session.step(),s);
  }
});
test("cancellation halts progress, preserves partial results and supports replay",()=>{
  const session=model.createSession();session.start("web");session.step();const stopped=session.stop();
  assert.equal(stopped.state,"cancelled");assert.equal(stopped.completed,1);assert(stopped.percent<100);
  assert.deepEqual(session.step(),stopped);
  assert(session.start("restricted"));assert.equal(session.snapshot().completed,0);
  assert.equal(session.reset(),false);session.stop();assert(session.reset());assert.equal(session.snapshot().state,"idle");
});
test("scenario data and session snapshots do not expose mutable internal state",()=>{
  const fixture=model.getScenario("web");fixture.hosts[0].ip="127.0.0.1";
  assert.equal(model.getScenario("web").hosts[0].ip,"192.0.2.10");
  const session=model.createSession();session.start("web");session.step().rows[0].status="fake";
  assert.notEqual(session.snapshot().rows[0].status,"fake");
});
test("text and status filters operate together",()=>{
  const session=model.createSession();session.start("web");while(session.snapshot().state==="running")session.step();
  const rows=session.snapshot().rows;assert.equal(model.filterRows(rows,"5432","open").length,1);
  assert.equal(model.filterRows(rows,"  DATABASE-LAB ","filtered").length,1);
  assert.equal(model.filterRows(rows,"web-lab","closed").length,1);
  assert.equal(model.filterRows(rows,"not-found").length,0);
});
test("reports identify synthetic origin and partial/completed state with escaping",()=>{
  const session=model.createSession();session.start("web");session.step();const snap=session.stop();
  snap.rows[0].host='=HYPERLINK("<script>")';
  for(const format of ["csv","html","xml"]){
    const report=model.report(format,snap);assert(report.content.includes("SIMULATED"));assert(report.content.includes("cancelled"));
    if(format==="csv")assert(report.content.includes("'=HYPERLINK"));
    else assert(!report.content.includes("<script>"));
  }
  assert.throws(()=>model.report("exe",snap));
});
test("public artifact is a static allowlist with no outbound networking calls",()=>{
  const dir=path.join(__dirname,"../demo");
  assert.deepEqual(fs.readdirSync(dir).sort(),[".nojekyll","app.js","fixtures.js","index.html","styles.css"]);
  const js=["app.js","fixtures.js"].map(f=>fs.readFileSync(path.join(dir,f),"utf8")).join("\n");
  assert(!/\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(/.test(js));
  const html=fs.readFileSync(path.join(dir,"index.html"),"utf8");
  assert(html.includes("connect-src 'none'"));assert(html.includes("SIMULATED DEMO"));
  assert(!/(?:src|href)=["']https?:\/\/(?!github\.com\/Tejahk\/advanced-port-scanner-)/.test(html));
  assert(!html.includes("__LOCAL_SESSION_TOKEN__"));
});
