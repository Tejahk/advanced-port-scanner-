"use strict";
const model = ScannerDemo;
const session = model.createSession();
const $ = id => document.getElementById(id);
let timer = null;
let expanded = new Set();
const scenario = $("scenario");
for (const s of model.listScenarios()) {
  const option = document.createElement("option"); option.value=s.id; option.textContent=s.name; scenario.append(option);
}
function element(tag, cls, text) {
  const el = document.createElement(tag); if (cls) el.className=cls; if (text != null) el.textContent=text; return el;
}
function log(message, cls="info") {
  const line=element("div","nline "+cls,message); $("logEl").append(line);
  $("logEl").scrollTop=$("logEl").scrollHeight;
}
function updateScope() {
  const fixture=model.getScenario(scenario.value);
  $("description").textContent=fixture.description;
  $("scopeHosts").textContent=fixture.hosts.length;
  $("scopeChecks").textContent=fixture.hosts.reduce((n,h)=>n+h.ports.length,0);
  $("scopeIps").textContent=fixture.hosts.map(h=>h.ip).join(" · ");
}
function renderRows(snapshot) {
  const rows=model.filterRows(snapshot.rows,$("srch").value,$("statusFilter").value);
  $("rCount").textContent=rows.length;
  const body=$("tbody"); body.replaceChildren();
  if (!rows.length) {
    body.append(element("div","empty",snapshot.rows.length?"No results match these filters.":"No results yet. Run a synthetic scenario."));
    return;
  }
  const hosts=new Map();
  rows.forEach(r=>{if(!hosts.has(r.ip))hosts.set(r.ip,[]);hosts.get(r.ip).push(r);});
  for(const [ip,entries] of hosts){
    const container=element("div","hrow");
    const head=element("button","hrow-hdr"); head.type="button";
    head.setAttribute("aria-expanded",String(expanded.has(ip)));
    head.setAttribute("aria-controls","host-"+ip.replaceAll(".","-"));
    const name=element("div","col-dev");name.append(element("span","exp-arr","▶"),element("span","",entries[0].host));
    const pills=element("div","port-summ");
    entries.forEach(r=>pills.append(element("span","pb "+({open:"op",closed:"cl",filtered:"fi"}[r.status]),r.port+" "+r.status)));
    head.append(name,element("div","col-ip",ip),pills);
    const detail=element("div","dpnl"+(expanded.has(ip)?" show":"")); detail.id="host-"+ip.replaceAll(".","-");
    detail.append(element("div","dpnl-hdr dpnl-meta","Simulated port details · Latency is fictional · Risk hints are not findings"));
    const wrap=element("div","pt-wrap"), table=element("table","ptbl"), thead=element("thead"), tr=element("tr");
    ["Port","State","Service","Latency (ms)","Risk hint"].forEach(v=>tr.append(element("th","",v))); thead.append(tr);table.append(thead);
    const tBody=element("tbody");
    entries.forEach(r=>{const line=element("tr","tr-"+r.status);
      [r.port+"/tcp",r.status,r.service,r.latency??"—",r.risk].forEach((v,i)=>line.append(element("td",i===1?"st-"+r.status:i===4?"risk-"+r.risk:"",String(v))));tBody.append(line);});
    table.append(tBody);wrap.append(table);detail.append(wrap);container.append(head,detail);body.append(container);
    head.addEventListener("click",()=>{const open=!expanded.has(ip);if(open)expanded.add(ip);else expanded.delete(ip);head.setAttribute("aria-expanded",String(open));detail.classList.toggle("show",open);});
  }
}
function render(snapshot) {
  const running=snapshot.state==="running";
  $("bscan").disabled=running;$("bstop").disabled=!running;scenario.disabled=running;
  document.querySelectorAll("[data-format]").forEach(b=>b.disabled=!snapshot.rows.length||running);
  $("sTxt").textContent=snapshot.state.toUpperCase(); $("sDot").className="sdot "+(running?"scanning":snapshot.state==="completed"?"done":"");
  $("sw").classList.toggle("on",running);
  $("pp").textContent=snapshot.percent+"%";$("pf").style.width=snapshot.percent+"%";$("progress").setAttribute("aria-valuenow",snapshot.percent);
  const words={idle:"Choose a scenario to begin.",running:"Simulating",completed:"Simulation complete",cancelled:"Simulation cancelled — partial results retained"};
  $("pd").textContent=words[snapshot.state]+(snapshot.state==="idle"?"":" · "+snapshot.completed+"/"+snapshot.total+" checks");
  $("sH").textContent=new Set(snapshot.rows.map(r=>r.ip)).size;
  for(const [id,status] of [["sO","open"],["sC","closed"],["sF","filtered"]])$(id).textContent=snapshot.rows.filter(r=>r.status===status).length;
  renderRows(snapshot);
}
function clearTimer(){if(timer!==null)clearInterval(timer);timer=null;}
function step(){
  const s=session.step(), row=s.rows.at(-1);
  if(row)log(row.host+" · "+row.port+"/tcp · "+row.status,row.status==="open"?"open":"info");
  render(s);
  if(s.state!=="running"){clearTimer();log("Simulation completed.","host");}
}
$("bscan").addEventListener("click",()=>{
  if(!session.start(scenario.value))return;
  clearTimer();expanded.clear();$("logEl").replaceChildren();$("srch").value="";$("statusFilter").value="all";
  log("Synthetic scenario: "+model.getScenario(scenario.value).name,"host");
  render(session.snapshot());timer=setInterval(step,450);
});
$("bstop").addEventListener("click",()=>{clearTimer();const result=session.stop();log("Simulation cancelled; no further fixture checks.","warn");render(result);});
scenario.addEventListener("change",()=>{session.reset();expanded.clear();$("logEl").replaceChildren();updateScope();render(session.snapshot());});
$("srch").addEventListener("input",()=>renderRows(session.snapshot()));
$("statusFilter").addEventListener("change",()=>renderRows(session.snapshot()));
document.querySelectorAll("[data-format]").forEach(button=>button.addEventListener("click",()=>{
  const snapshot=session.snapshot();if(!snapshot.rows.length||snapshot.state==="running")return;
  const format=button.dataset.format, report=model.report(format,snapshot);
  const url=URL.createObjectURL(new Blob([report.content],{type:report.mime}));
  const link=document.createElement("a");link.href=url;link.download="simulated-portscan-"+format+"."+format;
  document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}));
updateScope();render(session.snapshot());log("Ready. Fixture data only; no network requests.","info");
