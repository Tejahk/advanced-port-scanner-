/* Synthetic documentation-only scenarios. No networking code. */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.ScannerDemo = api;
})(typeof globalThis === "object" ? globalThis : this, function () {
  "use strict";
  const port = (number, service, status, risk, latency = null) =>
    ({ port: number, service, status, risk, latency });
  const host = (name, ip, ports) => ({ name, ip, ports });
  const scenarios = [
    { id: "web", name: "Web application lab", description: "A web server and database host with mixed open, closed and filtered ports.", hosts: [
      host("web-lab", "192.0.2.10", [port(22,"SSH","filtered","MEDIUM"),port(80,"HTTP","open","LOW",12),port(443,"HTTPS","open","LOW",15),port(8080,"HTTP-alt","closed","INFO",8)]),
      host("database-lab", "192.0.2.20", [port(22,"SSH","closed","INFO",7),port(443,"HTTPS","closed","INFO",9),port(5432,"PostgreSQL","open","MEDIUM",18),port(3306,"MySQL","filtered","MEDIUM")])
    ] },
    { id: "office", name: "Office network lab", description: "Two fictional office devices with mixed service exposure.", hosts: [
      host("workstation-lab", "198.51.100.10", [port(22,"SSH","closed","INFO",4),port(80,"HTTP","closed","INFO",5),port(443,"HTTPS","filtered","LOW"),port(3389,"RDP","open","MEDIUM",10)]),
      host("file-lab", "198.51.100.20", [port(22,"SSH","filtered","MEDIUM"),port(139,"NetBIOS","closed","INFO",6),port(445,"SMB","open","MEDIUM",14),port(443,"HTTPS","open","LOW",11)])
    ] },
    { id: "restricted", name: "Restricted service lab", description: "A fictional isolated host with mostly filtered or closed services.", hosts: [
      host("gateway-lab", "203.0.113.10", [port(21,"FTP","filtered","MEDIUM"),port(22,"SSH","filtered","MEDIUM"),port(25,"SMTP","closed","INFO",5),port(53,"DNS TCP","closed","INFO",6),port(80,"HTTP","closed","INFO",7),port(443,"HTTPS","open","LOW",16),port(8080,"HTTP-alt","filtered","MEDIUM"),port(8443,"HTTPS-alt","closed","INFO",8)])
    ] }
  ];
  function getScenario(id) {
    const source = scenarios.find(s => s.id === id);
    if (!source) throw new Error("Unknown synthetic scenario");
    return JSON.parse(JSON.stringify(source));
  }
  function listScenarios() { return scenarios.map(({id,name}) => ({id,name})); }
  function createSession() {
    let scenario = null, state = "idle", queue = [], rows = [];
    const snapshot = () => ({
      scenario: scenario?.name || "", state, total: queue.length,
      completed: rows.length, percent: queue.length ? Math.floor(rows.length * 100 / queue.length) : 0,
      rows: rows.map(row => ({...row}))
    });
    return {
      start(id) {
        if (state === "running") return false;
        scenario = getScenario(id);
        queue = scenario.hosts.flatMap(h => h.ports.map(p => ({host:h.name, ip:h.ip, ...p})));
        rows = []; state = "running"; return true;
      },
      step() {
        if (state !== "running") return snapshot();
        rows.push(queue[rows.length]);
        if (rows.length === queue.length) state = "completed";
        return snapshot();
      },
      stop() { if (state === "running") state = "cancelled"; return snapshot(); },
      reset() { if (state === "running") return false; scenario=null; state="idle"; queue=[]; rows=[]; return true; },
      snapshot
    };
  }
  function filterRows(rows, query = "", status = "all") {
    const q = query.trim().toLowerCase();
    return rows.filter(row => (status === "all" || row.status === status) &&
      [row.host,row.ip,row.port,row.service,row.status,row.risk].join(" ").toLowerCase().includes(q));
  }
  const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]);
  const csv = v => {
    let s = String(v ?? "");
    if (/^[\s]*[=+@-]|^[\t\r\n]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  function report(format, snap) {
    const fields = ["host","ip","port","service","status","latency","risk"];
    const values = r => fields.map(k=>r[k] ?? "");
    const title = "Synthetic scan report (SIMULATED — no real TCP connections)";
    const meta = ["SIMULATED",snap.scenario,snap.state,snap.completed,snap.total];
    if (format === "csv") return {
      mime:"text/csv;charset=utf-8", content: [
        ["Mode","Scenario","Scan state","Completed checks","Total checks",...fields].map(csv).join(","),
        ...snap.rows.map(r=>[...meta,...values(r)].map(csv).join(","))
      ].join("\r\n") + "\r\n"
    };
    if (format === "html") return {
      mime:"text/html;charset=utf-8",
      content:'<!doctype html><html lang="en"><meta charset="utf-8"><title>'+esc(title)+'</title><style>body{font:15px system-ui;margin:24px}table{border-collapse:collapse}th,td{border:1px solid #999;padding:8px;text-align:left}</style><h1>'+esc(title)+'</h1><p>'+esc(snap.scenario)+' | '+esc(snap.state)+' | '+snap.completed+'/'+snap.total+' checks</p><p>Risk hints are not confirmed vulnerabilities. Latency values are synthetic.</p><table><thead><tr>'+fields.map(f=>'<th>'+esc(f)+'</th>').join("")+'</tr></thead><tbody>'+snap.rows.map(r=>'<tr>'+values(r).map(v=>'<td>'+esc(v)+'</td>').join("")+'</tr>').join("")+'</tbody></table></html>'
    };
    if (format === "xml") return {
      mime:"application/xml;charset=utf-8",
      content:'<?xml version="1.0" encoding="UTF-8"?>\n<scan mode="SIMULATED" scenario="'+esc(snap.scenario)+'" state="'+esc(snap.state)+'" completed="'+snap.completed+'" total="'+snap.total+'">'+snap.rows.map(r=>'<check>'+fields.map(k=>'<'+k+'>'+esc(r[k])+'</'+k+'>').join("")+'</check>').join("")+'</scan>'
    };
    throw new Error("Unsupported report format");
  }
  return {listScenarios,getScenario,createSession,filterRows,report};
});
