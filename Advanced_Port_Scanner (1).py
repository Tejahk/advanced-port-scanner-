#!/usr/bin/env python3
"""
PortScan Pro — All-in-One
=========================
Run:  python3 portscan_pro.py
      → Backend starts on http://127.0.0.1:9876
      → Browser opens automatically
      → Press Ctrl+C to stop

No separate files needed. No manual steps.
"""

import socket
import threading
import json
import struct
import ipaddress
import subprocess
import platform
import time
import os
import sys
import re
import ssl
import webbrowser
from http.server import HTTPServer, BaseHTTPRequestHandler
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qs

# ══════════════════════════════════════════════════════════════════════════════
#  FRONTEND HTML — served at GET /
#  (full scanner_frontend.html embedded verbatim, notice text updated)
# ══════════════════════════════════════════════════════════════════════════════

FRONTEND_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Advanced Port Scanner — Real TCP Scanner</title>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;500;600;700&family=Orbitron:wght@400;700;900&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#050b14;--surface:#0a1828;--border:#1a3a5c;--border2:#0d2040;
  --accent:#00d4ff;--accent2:#00ff9d;--accent3:#ff6b35;
  --warn:#ffb800;--danger:#ff3355;--purple:#a855f7;
  --text:#c8e0f0;--text-dim:#4a6a8a;--text-bright:#e8f4ff;
  --open:#00ff9d;--closed:#ff3355;--filtered:#ffb800;
  --font-mono:'Share Tech Mono',monospace;
  --font-ui:'Rajdhani',sans-serif;
  --font-hd:'Orbitron',sans-serif;
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{scrollbar-width:thin;scrollbar-color:var(--border) var(--bg)}
body{background:var(--bg);color:var(--text);font-family:var(--font-ui);min-height:100vh;
  background-image:radial-gradient(ellipse at 15% 10%,rgba(0,100,200,.1) 0%,transparent 45%),
  radial-gradient(ellipse at 85% 85%,rgba(0,212,255,.06) 0%,transparent 45%)}
body::after{content:'';position:fixed;inset:0;pointer-events:none;z-index:9998;
  background:repeating-linear-gradient(0deg,transparent,transparent 3px,rgba(0,0,0,.04) 3px,rgba(0,0,0,.04) 4px)}
.wrap{max-width:1500px;margin:0 auto;padding:16px 20px}

/* HEADER */
.hdr{display:flex;align-items:center;justify-content:space-between;padding:14px 22px;
  margin-bottom:16px;background:var(--surface);border:1px solid var(--border);
  border-top:2px solid var(--accent);position:relative;overflow:hidden;
  clip-path:polygon(0 0,calc(100% - 20px) 0,100% 20px,100% 100%,0 100%)}
.hdr-l{display:flex;align-items:center;gap:13px}
.hdr-logo svg{width:40px;height:40px;filter:drop-shadow(0 0 10px rgba(0,212,255,.6))}
.hdr-title h1{font-family:var(--font-hd);font-size:18px;font-weight:900;color:var(--accent);letter-spacing:3px;text-shadow:0 0 24px rgba(0,212,255,.5)}
.hdr-title p{font-size:10px;color:var(--text-dim);letter-spacing:2px;text-transform:uppercase;margin-top:2px}
.real-badge{padding:3px 10px;background:rgba(0,255,157,.08);border:1px solid rgba(0,255,157,.3);
  font-size:9px;color:var(--accent2);letter-spacing:2px;text-transform:uppercase;font-weight:700;font-family:var(--font-mono)}
.hdr-r{display:flex;align-items:center;gap:14px}
.conn-status{display:flex;align-items:center;gap:6px;font-family:var(--font-mono);font-size:10px}
.conn-dot{width:7px;height:7px;border-radius:50%;background:var(--text-dim)}
.conn-dot.connected{background:var(--accent2);box-shadow:0 0 8px var(--accent2)}
.conn-dot.error{background:var(--danger);animation:blink .8s ease-in-out infinite}
.sdot{width:7px;height:7px;border-radius:50%;background:var(--text-dim);transition:.3s}
.sdot.scanning{background:var(--accent);box-shadow:0 0 10px var(--accent);animation:blink .5s ease-in-out infinite}
.sdot.done{background:var(--accent2);box-shadow:0 0 8px var(--accent2)}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.15}}
.sweep{position:absolute;bottom:0;left:0;height:2px;
  background:linear-gradient(90deg,transparent,var(--accent),var(--accent2),transparent);display:none}
.sweep.on{display:block;animation:sw 1.4s ease-in-out infinite}
@keyframes sw{0%{left:0;width:0}50%{left:0;width:100%}100%{left:100%;width:0}}

/* BACKEND NOTICE */
.backend-notice{background:rgba(255,184,0,.06);border:1px solid rgba(255,184,0,.3);
  padding:12px 16px;margin-bottom:14px;font-family:var(--font-mono);font-size:11px;
  color:var(--warn);line-height:1.7;display:none}
.backend-notice.show{display:no}
.backend-notice b{color:var(--text-bright)}
.backend-notice code{background:rgba(0,0,0,.3);padding:2px 6px;border-radius:2px;color:var(--accent2)}

/* LAYOUT */
.grid{display:grid;grid-template-columns:330px 1fr;gap:14px;align-items:start}
.pnl{background:var(--surface);border:1px solid var(--border);padding:15px;position:relative;margin-bottom:13px}
.pnl::before{content:'';position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,var(--accent),transparent);opacity:.5}
.pnl-ttl{font-family:var(--font-hd);font-size:9px;font-weight:700;color:var(--accent);letter-spacing:3px;text-transform:uppercase;margin-bottom:14px;display:flex;align-items:center;gap:8px}
.pnl-ttl::after{content:'';flex:1;height:1px;background:var(--border)}

.flbl{display:block;font-size:10px;color:var(--text-dim);letter-spacing:1.5px;text-transform:uppercase;margin-bottom:5px}
.finp{width:100%;padding:8px 11px;background:var(--bg);border:1px solid var(--border);color:var(--text-bright);font-family:var(--font-mono);font-size:12px;outline:none;transition:.2s}
.finp:focus{border-color:var(--accent);box-shadow:0 0 0 2px rgba(0,212,255,.1)}
.finp::placeholder{color:var(--text-dim)}
.fgrp{margin-bottom:13px}
.hint{font-size:10px;color:var(--text-dim);font-family:var(--font-mono);margin-top:3px}

.scan-types{display:flex;flex-direction:column;gap:6px;margin-bottom:13px}
.stype{display:flex;align-items:flex-start;gap:9px;cursor:pointer;padding:9px 11px;border:1px solid var(--border);background:var(--bg);transition:.2s;position:relative}
.stype:hover,.stype.active{border-color:var(--accent);background:rgba(0,212,255,.04)}
.stype.active::before{content:'';position:absolute;left:0;top:0;bottom:0;width:2px;background:var(--accent)}
.stype input[type=radio]{display:none}
.scir{width:12px;height:12px;border:1.5px solid var(--text-dim);border-radius:50%;flex-shrink:0;margin-top:2px;position:relative;transition:.2s}
.stype input:checked~.scir{border-color:var(--accent)}
.stype input:checked~.scir::after{content:'';position:absolute;inset:2px;background:var(--accent);border-radius:50%}
.slbl-wrap strong{display:block;font-size:12px;font-weight:700;color:var(--text-bright)}
.slbl-wrap .sdesc{font-size:10px;color:var(--text-dim);font-family:var(--font-mono);margin-top:1px}
.slbl-wrap .sports{font-size:9px;color:var(--accent);font-family:var(--font-mono);margin-top:2px;opacity:.7}
.custw{display:none;margin-top:6px}.custw.show{display:block}

.slrow{display:flex;align-items:center;gap:9px;margin-bottom:11px}
.slrow input[type=range]{flex:1;-webkit-appearance:none;height:3px;background:var(--border);border-radius:2px;outline:none}
.slrow input[type=range]::-webkit-slider-thumb{-webkit-appearance:none;width:12px;height:12px;background:var(--accent);border-radius:50%;cursor:pointer;box-shadow:0 0 6px rgba(0,212,255,.5)}
.slval{font-family:var(--font-mono);font-size:11px;color:var(--accent);min-width:44px;text-align:right}

.brow{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:4px}
.btn{padding:10px 13px;font-family:var(--font-ui);font-size:12px;font-weight:700;letter-spacing:2px;text-transform:uppercase;border:none;cursor:pointer;transition:.2s;display:flex;align-items:center;justify-content:center;gap:6px;clip-path:polygon(0 0,calc(100% - 7px) 0,100% 7px,100% 100%,7px 100%,0 calc(100% - 7px))}
.btn-scan{background:linear-gradient(135deg,#004d7a,#007aa8);color:#fff;border:1px solid rgba(0,212,255,.5)}
.btn-scan:hover:not(:disabled){background:linear-gradient(135deg,#006699,#009ec4);box-shadow:0 0 20px rgba(0,212,255,.4)}
.btn-scan:disabled{opacity:.4;cursor:not-allowed}
.btn-stop{background:linear-gradient(135deg,#4d0018,#7a0028);color:#fff;border:1px solid rgba(255,51,85,.4)}
.btn-stop:hover:not(:disabled){background:linear-gradient(135deg,#660022,#990033)}
.btn-stop:disabled{opacity:.3;cursor:not-allowed}

.progsec{margin-top:13px}
.proghdr{display:flex;justify-content:space-between;margin-bottom:4px}
.proglbl{font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:1.5px}
.progpct{font-family:var(--font-mono);font-size:12px;color:var(--accent)}
.progbar{width:100%;height:4px;background:var(--border);border-radius:2px;overflow:hidden}
.progfill{height:100%;width:0%;border-radius:2px;background:linear-gradient(90deg,var(--accent2),var(--accent));box-shadow:0 0 8px rgba(0,212,255,.4);transition:width .3s ease}
.progdet{margin-top:4px;font-family:var(--font-mono);font-size:10px;color:var(--text-dim);min-height:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

/* nmap-style terminal */
.nmap-term{margin-top:10px;padding:9px 11px;background:#020810;border:1px solid var(--border2);font-family:var(--font-mono);font-size:10px;max-height:100px;overflow-y:auto;line-height:1.8}
.nmap-term::-webkit-scrollbar{width:3px}
.nmap-term::-webkit-scrollbar-thumb{background:var(--border)}
.nline{white-space:pre;color:#4a7a4a}
.nline.open{color:var(--accent2)}
.nline.info{color:#3a7a9a}
.nline.host{color:var(--accent)}
.nline.warn{color:var(--warn)}
.nline.err{color:var(--danger)}

.sgrid{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-top:11px}
.sbox{background:var(--bg);border:1px solid var(--border);padding:8px 10px;text-align:center}
.sval{font-family:var(--font-mono);font-size:18px;font-weight:700;color:var(--accent)}
.sval.oc{color:var(--open)}.sval.cc{color:var(--closed)}.sval.fc{color:var(--filtered)}
.slbl{font-size:9px;color:var(--text-dim);letter-spacing:1px;text-transform:uppercase;margin-top:1px}

.logbox{background:var(--bg);border:1px solid var(--border);padding:10px;font-family:var(--font-mono);font-size:10px;max-height:110px;overflow-y:auto;color:var(--text-dim)}
.logbox::-webkit-scrollbar{width:3px}
.logbox::-webkit-scrollbar-thumb{background:var(--border)}
.ll{padding:1px 0;line-height:1.7}
.ll .lt{color:var(--text-dim);margin-right:6px}
.ll.info .lm{color:var(--accent)}.ll.success .lm{color:var(--accent2)}.ll.warn .lm{color:var(--warn)}.ll.err .lm{color:var(--danger)}.ll.open .lm{color:var(--accent2)}

/* RIGHT SIDE */
.rcol{display:flex;flex-direction:column;gap:12px}
.tbar{display:flex;align-items:center;gap:9px;flex-wrap:wrap;padding:9px 13px;background:var(--surface);border:1px solid var(--border)}
.tbar-lbl{font-size:11px;color:var(--text-dim);letter-spacing:1px;text-transform:uppercase;margin-right:auto}
.tbar-lbl b{color:var(--text-bright)}
.srch{padding:5px 9px;background:var(--bg);border:1px solid var(--border);color:var(--text);font-family:var(--font-mono);font-size:11px;outline:none;width:200px;transition:.2s}
.srch:focus{border-color:var(--accent)}
.exgrp{display:flex;gap:5px}
.bex{padding:4px 10px;font-family:var(--font-ui);font-size:10px;font-weight:700;letter-spacing:1px;text-transform:uppercase;border:1px solid;cursor:pointer;background:transparent;transition:.2s}
.bex.csv{color:var(--accent2);border-color:var(--accent2)}.bex.csv:hover{background:rgba(0,255,157,.08)}
.bex.htm{color:var(--warn);border-color:var(--warn)}.bex.htm:hover{background:rgba(255,184,0,.08)}
.bex.xml{color:var(--accent3);border-color:var(--accent3)}.bex.xml:hover{background:rgba(255,107,53,.08)}
.bex:disabled{opacity:.3;cursor:not-allowed}

.rpnl{background:var(--surface);border:1px solid var(--border);overflow:hidden;position:relative}
.rpnl::before{content:'';position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,var(--accent2),transparent);opacity:.6}
.thdr{display:grid;grid-template-columns:160px 125px 150px 90px 1fr;background:rgba(0,0,0,.4);border-bottom:1px solid var(--border)}
.thdr>div{padding:8px 11px;font-size:9px;font-weight:700;color:var(--text-dim);letter-spacing:2px;text-transform:uppercase;border-right:1px solid var(--border)}
.thdr>div:last-child{border-right:none}
.tbody{max-height:540px;overflow-y:auto}
.tbody::-webkit-scrollbar{width:4px}
.tbody::-webkit-scrollbar-thumb{background:var(--border)}
.tbody::-webkit-scrollbar-thumb:hover{background:var(--accent)}

/* HOST ROW */
.hrow{border-bottom:1px solid rgba(26,58,92,.4)}
.hrow-hdr{display:grid;grid-template-columns:160px 125px 150px 90px 1fr;cursor:pointer;transition:background .12s;animation:rowIn .28s ease}
.hrow-hdr:hover{background:rgba(0,212,255,.03)}
@keyframes rowIn{from{opacity:0;transform:translateX(-6px)}to{opacity:1;transform:translateX(0)}}
.hrow-hdr>div{padding:10px 11px;font-size:11px;border-right:1px solid rgba(26,58,92,.3);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hrow-hdr>div:last-child{border-right:none;white-space:normal}
.col-dev{color:var(--text-bright);font-weight:700;font-family:var(--font-mono);font-size:10px;display:flex;align-items:center;gap:5px}
.col-ip{color:var(--accent);font-family:var(--font-mono);font-size:11px}
.col-mac{color:var(--text-dim);font-family:var(--font-mono);font-size:9px}
.col-lat{color:var(--accent2);font-family:var(--font-mono);font-size:10px}
.exp-arr{font-size:8px;color:var(--text-dim);transition:transform .2s;flex-shrink:0}
.hrow-hdr.xopen .exp-arr{transform:rotate(90deg)}
.port-summ{display:flex;flex-wrap:wrap;gap:3px;align-items:center}
.pb{display:inline-flex;align-items:center;gap:3px;padding:2px 6px;font-family:var(--font-mono);font-size:9px;border-radius:2px;border:1px solid;font-weight:600;white-space:nowrap}
.pb.op{color:var(--open);border-color:var(--open);background:rgba(0,255,157,.07)}
.pb.cl{color:var(--closed);border-color:var(--closed);background:rgba(255,51,85,.06)}
.pb.fi{color:var(--filtered);border-color:var(--filtered);background:rgba(255,184,0,.06)}
.pdot{width:5px;height:5px;border-radius:50%;flex-shrink:0}
.pdot.op{background:var(--open);box-shadow:0 0 4px var(--open)}
.pdot.cl{background:var(--closed)}
.pdot.fi{background:var(--filtered)}
.mb{padding:2px 6px;font-size:9px;color:var(--text-dim);border:1px solid rgba(26,58,92,.5);border-radius:2px;font-family:var(--font-mono)}

/* DETAIL PANEL */
.dpnl{display:none;background:rgba(3,8,18,.85);border-top:1px solid var(--border)}
.dpnl.show{display:block}
.dpnl-hdr{padding:10px 14px 6px;border-bottom:1px solid rgba(26,58,92,.3)}
.dpnl-meta{font-family:var(--font-mono);font-size:10px;color:var(--text-dim);line-height:2}
.dpnl-meta b{color:var(--text-bright)}
.dpnl-meta .oc{color:var(--open)}.dpnl-meta .cc{color:var(--closed)}.dpnl-meta .fc{color:var(--filtered)}

/* PORT TABLE */
.pt-wrap{padding:10px 14px 14px;overflow-x:auto}
.ptbl{width:100%;border-collapse:collapse;font-family:var(--font-mono);font-size:10px;min-width:680px}
.ptbl th{padding:5px 10px;text-align:left;background:rgba(0,0,0,.5);color:var(--text-dim);font-size:8px;letter-spacing:2px;text-transform:uppercase;border:1px solid rgba(26,58,92,.5);position:sticky;top:0;z-index:1}
.ptbl td{padding:6px 10px;border:1px solid rgba(26,58,92,.25);vertical-align:middle}
.ptbl tr:hover td{background:rgba(0,212,255,.025)}
.ptbl tr.tr-open td{background:rgba(0,255,157,.015)}
.ptbl tr.tr-open:hover td{background:rgba(0,255,157,.035)}
.ptbl tr.tr-filtered td{background:rgba(255,184,0,.01)}
.st-open{color:var(--open);font-weight:700;display:flex;align-items:center;gap:5px}
.st-closed{color:var(--closed);display:flex;align-items:center;gap:5px}
.st-filtered{color:var(--filtered);display:flex;align-items:center;gap:5px}
.sdot2{width:5px;height:5px;border-radius:50%;flex-shrink:0}
.sdot2.op{background:var(--open);box-shadow:0 0 4px var(--open)}
.sdot2.cl{background:var(--closed)}
.sdot2.fi{background:var(--filtered)}
.pnum{color:var(--text-bright);font-weight:700;font-size:11px}
.proto{color:var(--text-dim);font-size:9px}
.lat-val{color:var(--accent2)}
.banner-cell{color:#3a6a5a;font-size:9px;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.stag{display:inline-block;padding:1px 5px;font-size:8px;font-weight:700;letter-spacing:1px;text-transform:uppercase;border-radius:2px;border:1px solid}
.s-http{color:#00d4ff;border-color:#00d4ff;background:rgba(0,212,255,.08)}
.s-https{color:#00ff9d;border-color:#00ff9d;background:rgba(0,255,157,.08)}
.s-ftp{color:#ffb800;border-color:#ffb800;background:rgba(255,184,0,.08)}
.s-ssh{color:#ff6b35;border-color:#ff6b35;background:rgba(255,107,53,.08)}
.s-rdp{color:#cc44ff;border-color:#cc44ff;background:rgba(204,68,255,.08)}
.s-smtp{color:#ff3355;border-color:#ff3355;background:rgba(255,51,85,.08)}
.s-dns{color:#44aaff;border-color:#44aaff;background:rgba(68,170,255,.08)}
.s-db{color:#ff8844;border-color:#ff8844;background:rgba(255,136,68,.08)}
.s-smb{color:#f97316;border-color:#f97316;background:rgba(249,115,22,.08)}
.s-vnc{color:#a855f7;border-color:#a855f7;background:rgba(168,85,247,.08)}
.s-other{color:var(--text-dim);border-color:var(--border)}
.risk-HIGH{color:#ff0044;font-weight:700;font-size:9px}
.risk-MEDIUM{color:var(--warn);font-size:9px}
.risk-LOW{color:var(--accent2);font-size:9px}
.risk-INFO{color:var(--text-dim);font-size:9px}

.empty{padding:55px 20px;text-align:center;color:var(--text-dim)}
.empty svg{width:50px;height:50px;opacity:.18;margin-bottom:12px}
.empty p{font-size:13px;line-height:1.6}
/* TARGET TYPE TABS */
.target-tabs{display:flex;gap:0;margin-bottom:0;border-bottom:1px solid var(--border)}
.ttab{flex:1;padding:7px 6px;font-family:var(--font-ui);font-size:10px;font-weight:700;
  letter-spacing:1px;text-transform:uppercase;border:none;cursor:pointer;
  background:var(--bg);color:var(--text-dim);border-top:1px solid var(--border);
  border-right:1px solid var(--border);transition:.15s;display:flex;align-items:center;justify-content:center;gap:5px}
.ttab:first-child{border-left:1px solid var(--border)}
.ttab:hover{background:rgba(0,212,255,.05);color:var(--text)}
.ttab.active{background:var(--surface);color:var(--accent);border-bottom:2px solid var(--accent);margin-bottom:-1px}
.tab-panel{display:none;padding:10px 0 0}
.tab-panel.active{display:block}
.bulk-area{resize:vertical;min-height:90px;line-height:1.6}
.target-examples{display:flex;flex-wrap:wrap;gap:5px;margin-top:7px}
.target-examples span{padding:2px 8px;background:var(--bg);border:1px solid var(--border);
  font-family:var(--font-mono);font-size:9px;color:var(--text-dim);cursor:pointer;border-radius:2px;transition:.15s}
.target-examples span:hover{border-color:var(--accent);color:var(--accent)}
.dns-preview{margin-top:8px;padding:7px 10px;background:var(--bg);border:1px solid var(--border);
  font-family:var(--font-mono);font-size:10px;color:var(--accent2);min-height:28px;display:none}
.dns-preview.show{display:block}
.dns-preview.err{color:var(--danger)}
.bulk-count{margin-top:5px;font-family:var(--font-mono);font-size:10px;color:var(--text-dim)}

.notif{position:fixed;top:14px;right:14px;z-index:10000;padding:9px 15px;background:var(--surface);border:1px solid var(--border);border-left:3px solid var(--accent2);font-size:12px;color:var(--text-bright);box-shadow:0 4px 24px rgba(0,0,0,.5);animation:sli .25s ease;max-width:300px}
@keyframes sli{from{transform:translateX(110%);opacity:0}to{transform:translateX(0);opacity:1}}

</style>
</head>
<body>
<div class="wrap">

<!-- HEADER -->
<div class="hdr">
  <div class="hdr-l">
    <div class="hdr-logo">
      <svg viewBox="0 0 48 48" fill="none">
        <circle cx="24" cy="24" r="21" stroke="#00d4ff" stroke-width="1.2" stroke-dasharray="5 3"/>
        <circle cx="24" cy="24" r="13" stroke="#00d4ff" stroke-width="1" opacity=".5"/>
        <circle cx="24" cy="24" r="5.5" stroke="#00ff9d" stroke-width="1.5"/>
        <circle cx="24" cy="24" r="2" fill="#00d4ff"/>
        <line x1="24" y1="3" x2="24" y2="11" stroke="#00d4ff" stroke-width="1.5"/>
        <line x1="24" y1="37" x2="24" y2="45" stroke="#00d4ff" stroke-width="1.5"/>
        <line x1="3" y1="24" x2="11" y2="24" stroke="#00d4ff" stroke-width="1.5"/>
        <line x1="37" y1="24" x2="45" y2="24" stroke="#00d4ff" stroke-width="1.5"/>
      </svg>
    </div>
    <div class="hdr-title">
      <h1>Advanced Port Scanner</h1>
    </div>
    <div class="real-badge">● REAL SCAN</div>
  </div>
  <div class="hdr-r">
    <div class="conn-status">
      <div class="conn-dot" id="connDot"></div>
      <span id="connTxt" style="color:var(--text-dim)">Connecting to backend…</span>
    </div>
    <div style="display:flex;align-items:center;gap:7px">
      <div class="sdot" id="sDot"></div>
      <span id="sTxt" style="font-family:var(--font-mono);font-size:11px;color:var(--text-dim)">IDLE</span>
    </div>
    <div style="font-family:var(--font-mono);font-size:11px;color:var(--text-dim)" id="clk"></div>
  </div>
  <div class="sweep" id="sw"></div>
</div>

<!-- BACKEND NOTICE -->
<div class="backend-notice " id="backendNotice">
  <b>⚡ Real Scan Engine — Backend runs automatically</b><br>
  Run <code>python3 portscan_pro.py</code> — backend starts and browser opens automatically.<br>
  <span id="backendStatus" style="color:var(--accent2)">Checking connection…</span>
</div>

<div class="grid">
<!-- LEFT CONFIG -->
<div>
  <div class="pnl">
    <div class="pnl-ttl">Scan Target</div>

    <!-- TARGET TYPE TABS -->
    <div class="target-tabs" id="targetTabs">
      <button class="ttab active" data-tab="ip" onclick="switchTab('ip')">
        <svg width="10" height="10" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z"/></svg>
        IP / Range
      </button>
      <button class="ttab" data-tab="host" onclick="switchTab('host')">
        <svg width="10" height="10" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
        Hostname
      </button>
      <button class="ttab" data-tab="bulk" onclick="switchTab('bulk')">
        <svg width="10" height="10" viewBox="0 0 24 24" fill="currentColor"><path d="M4 6h16v2H4zm0 5h16v2H4zm0 5h16v2H4z"/></svg>
        Bulk / Mixed
      </button>
    </div>

    <!-- IP / RANGE / CIDR TAB -->
    <div class="tab-panel active" id="tab-ip">
      <input class="finp" type="text" id="ipInput" value="192.168.1.1-192.168.1.10"
             placeholder="192.168.1.1 or 192.168.1.1-50 or 192.168.0.0/24"
             oninput="syncTarget()">
      <div class="hint">Single IP · Range x.x.x.1-x.x.x.50 · Short 192.168.1.1-50 · CIDR /24</div>
      <div class="target-examples">
        <span onclick="setTarget('ip','192.168.1.1')">192.168.1.1</span>
        <span onclick="setTarget('ip','192.168.1.1-10')">192.168.1.1-10</span>
        <span onclick="setTarget('ip','10.0.0.0/24')">10.0.0.0/24</span>
        <span onclick="setTarget('ip','127.0.0.1')">127.0.0.1</span>
      </div>
    </div>

    <!-- HOSTNAME TAB -->
    <div class="tab-panel" id="tab-host">
      <input class="finp" type="text" id="hostInput" placeholder="scanme.nmap.org or example.com"
             oninput="syncTarget()">
      <div class="hint">DNS hostname or domain — resolves to IP(s) before scanning</div>
      <div class="target-examples">
        <span onclick="setTarget('host','scanme.nmap.org')">scanme.nmap.org</span>
        <span onclick="setTarget('host','localhost')">localhost</span>
        <span onclick="setTarget('host','example.com')">example.com</span>
      </div>
      <div class="dns-preview" id="dnsPreview"></div>
    </div>

    <!-- BULK / MIXED TAB -->
    <div class="tab-panel" id="tab-bulk">
      <textarea class="finp bulk-area" id="bulkInput" rows="5"
                placeholder="One target per line or comma-separated:&#10;192.168.1.1&#10;192.168.1.5-192.168.1.20&#10;scanme.nmap.org&#10;10.0.0.0/28&#10;example.com, myserver.local"
                oninput="syncTarget()"></textarea>
      <div class="hint">Mix IPs, ranges, CIDR blocks, and hostnames freely</div>
      <div class="bulk-count" id="bulkCount"></div>
    </div>

    <!-- hidden field used by scan logic -->
    <input type="hidden" id="targetValue" value="192.168.1.1-192.168.1.10">

    <div class="pnl-ttl" style="margin-top:4px">Port Selection</div>
    <div class="scan-types">
      <label class="stype active" id="st-common">
        <input type="radio" name="stype" value="common" checked onchange="onSType(this)">
        <div class="scir"></div>
        <div class="slbl-wrap">
          <strong>Common Ports <span style="color:var(--text-dim);font-weight:400;font-size:10px">(35 ports)</span></strong>
          <div class="sdesc">Most exploited well-known ports</div>
          <div class="sports">21 22 23 25 53 80 110 111 135 139 143 443 445 3306 3389 5900…</div>
        </div>
      </label>
      <label class="stype" id="st-top100">
        <input type="radio" name="stype" value="top100" onchange="onSType(this)">
        <div class="scir"></div>
        <div class="slbl-wrap">
          <strong>Top 100 <span style="color:var(--text-dim);font-weight:400;font-size:10px">(nmap default)</span></strong>
          <div class="sdesc">Same ports nmap scans by default (-F flag)</div>
          <div class="sports">Includes 49152+ Windows dynamic RPC ports</div>
        </div>
      </label>
      <label class="stype" id="st-full">
        <input type="radio" name="stype" value="full" onchange="onSType(this)">
        <div class="scir"></div>
        <div class="slbl-wrap">
          <strong>Full 1–65535 <span style="color:var(--text-dim);font-weight:400;font-size:10px">(all ports)</span></strong>
          <div class="sdesc">Complete scan — finds ALL open ports</div>
          <div class="sports">⚠ Slow on large ranges — use on single IPs</div>
        </div>
      </label>
      <label class="stype" id="st-custom">
        <input type="radio" name="stype" value="custom" onchange="onSType(this)">
        <div class="scir"></div>
        <div class="slbl-wrap">
          <strong>Custom</strong>
          <div class="sdesc">Your own port list or range</div>
        </div>
      </label>
      <div class="custw" id="cw">
        <input class="finp" type="text" id="cp" placeholder="80,443,8080 or 1000-2000,3306">
      </div>
    </div>

    <label class="flbl">Connection Timeout (per port)</label>
    <div class="slrow">
      <input type="range" id="timeoutSlider" min="200" max="3000" step="100" value="1000"
             oninput="document.getElementById('timeoutVal').textContent=(this.value/1000).toFixed(1)+'s'">
      <span class="slval" id="timeoutVal">1.0s</span>
    </div>

    <label class="flbl">Parallel Threads (per host)</label>
    <div class="slrow">
      <input type="range" id="threadSlider" min="10" max="500" step="10" value="100"
             oninput="document.getElementById('threadVal').textContent=this.value">
      <span class="slval" id="threadVal">100</span>
    </div>

    <div class="pnl-ttl" style="margin-top:4px">Detection Options</div>
    <label class="stype" id="st-osdetect" style="margin-bottom:6px" onclick="toggleOsDetect()">
      <input type="checkbox" id="osDetectCb" style="display:none">
      <div class="scir" id="osDetectCir" style="border-radius:2px"></div>
      <div class="slbl-wrap">
        <strong>OS Detection <span style="color:var(--warn);font-size:9px">⚠ slower</span></strong>
        <div class="sdesc">TTL fingerprint · banner analysis · port heuristics</div>
        <div class="sports">Detects Windows, Linux distros, macOS, BSD, network devices</div>
      </div>
    </label>
    <label class="stype" id="st-verbanner" style="margin-bottom:0" onclick="toggleVerBanner()">
      <input type="checkbox" id="verBannerCb" style="display:none" checked>
      <div class="scir" id="verBannerCir" style="border-radius:2px;border-color:var(--accent)" ></div>
      <div class="slbl-wrap">
        <strong>Service Version Detection <span style="color:var(--accent2);font-size:9px">● on</span></strong>
        <div class="sdesc">Banner grabbing: SSH, HTTP, FTP, RDP, SMB, Redis, TLS certs…</div>
        <div class="sports">Richer protocol probes — slight timeout increase per port</div>
      </div>
    </label>

    <div class="brow">
      <button class="btn btn-scan" id="bscan" onclick="startScan()">
        <svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor"><polygon points="5,3 19,12 5,21"/></svg>
        SCAN
      </button>
      <button class="btn btn-stop" id="bstop" onclick="stopScan()" disabled>
        <svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor"><rect x="4" y="4" width="16" height="16"/></svg>
        STOP
      </button>
    </div>

    <div class="progsec">
      <div class="proghdr">
        <span class="proglbl">Progress</span>
        <span class="progpct" id="pp">0%</span>
      </div>
      <div class="progbar"><div class="progfill" id="pf"></div></div>
      <div class="progdet" id="pd">Ready — backend must be running</div>
    </div>

    <!-- nmap-style output -->
    <div class="nmap-term" id="nmapTerm">
      <div class="nline info">PortScan Pro — Real TCP Scanner v1.0</div>
      <div class="nline info">Waiting for backend on localhost:9876…</div>
    </div>

    <div class="sgrid">
      <div class="sbox"><div class="sval" id="sH">0</div><div class="slbl">Hosts Up</div></div>
      <div class="sbox"><div class="sval oc" id="sO">0</div><div class="slbl">Open</div></div>
      <div class="sbox"><div class="sval cc" id="sC">0</div><div class="slbl">Closed</div></div>
      <div class="sbox"><div class="sval" id="sT">0s</div><div class="slbl">Elapsed</div></div>
    </div>
  </div>

  <div class="pnl">
    <div class="pnl-ttl">Live Scan Log</div>
    <div class="logbox" id="logEl">
      <div class="ll info"><span class="lt">[--:--:--]</span><span class="lm"> Real TCP scan engine. Start backend then scan.</span></div>
    </div>
  </div>
</div>

<!-- RIGHT RESULTS -->
<div class="rcol">
  <div class="tbar">
    <span class="tbar-lbl">Scan Results — <b id="rCount">0</b> host(s) up</span>
    <input class="srch" type="text" id="srch" placeholder="🔍 Filter IP, port, service, version…" oninput="doFilter()">
    <div class="exgrp">
      <button class="bex csv" id="ecsv" onclick="doExport('csv')" disabled>⬇ CSV</button>
      <button class="bex htm" id="ehtm" onclick="doExport('html')" disabled>⬇ HTML</button>
      <button class="bex xml" id="exml" onclick="doExport('xml')" disabled>⬇ XML</button>
    </div>
  </div>

  <div class="rpnl">
    <div class="thdr">
      <div>Hostname / IP</div>
      <div>Address</div>
      <div>OS Detection</div>
      <div>Latency</div>
      <div>Port Results — <span style="color:var(--accent2);font-size:8px">▶ click to expand</span></div>
    </div>
    <div class="tbody" id="tbody">
      <div class="empty">
        <svg viewBox="0 0 64 64" fill="none">
          <circle cx="32" cy="32" r="28" stroke="currentColor" stroke-width="1.5" stroke-dasharray="5 3"/>
          <circle cx="32" cy="32" r="16" stroke="currentColor" stroke-width="1"/>
          <circle cx="32" cy="32" r="5" stroke="currentColor" stroke-width="1.5"/>
        </svg>
        <p>No results yet.<br>
        <span style="font-size:11px;color:var(--text-dim)">
          Start <code style="color:var(--accent2)">python3 portscan_pro.py</code><br>
          then enter a target and click SCAN.
        </span></p>
      </div>
    </div>
  </div>
</div>
</div>
</div>

<script>
const API = 'http://127.0.0.1:9876';

// ── Target input tab management ───────────────────────────────────────────────
let activeTab = 'ip';
let dnsDebounce = null;

function switchTab(tab) {
  activeTab = tab;
  document.querySelectorAll('.ttab').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === 'tab-' + tab));
  syncTarget();
}

function setTarget(tab, val) {
  switchTab(tab);
  if (tab === 'ip')   document.getElementById('ipInput').value   = val;
  if (tab === 'host') document.getElementById('hostInput').value = val;
  if (tab === 'bulk') document.getElementById('bulkInput').value = val;
  syncTarget();
}

function syncTarget() {
  let val = '';
  if (activeTab === 'ip')   val = document.getElementById('ipInput').value.trim();
  if (activeTab === 'host') val = document.getElementById('hostInput').value.trim();
  if (activeTab === 'bulk') val = document.getElementById('bulkInput').value.trim();
  document.getElementById('targetValue').value = val;

  // Bulk: count targets
  if (activeTab === 'bulk') {
    const tokens = val.split(/[\r\n,;]+/).map(t=>t.trim()).filter(Boolean);
    document.getElementById('bulkCount').textContent =
      tokens.length ? `${tokens.length} target(s) entered` : '';
  }

  // Hostname: live DNS preview with debounce
  if (activeTab === 'host') {
    clearTimeout(dnsDebounce);
    const prev = document.getElementById('dnsPreview');
    if (!val) { prev.className = 'dns-preview'; return; }
    prev.className = 'dns-preview show';
    prev.textContent = `Resolving ${val}…`;
    dnsDebounce = setTimeout(() => previewDNS(val), 600);
  }
}

async function previewDNS(hostname) {
  const prev = document.getElementById('dnsPreview');
  if (!hostname) { prev.className = 'dns-preview'; return; }
  try {
    // Ask backend to resolve (we'll use /resolve endpoint)
    const resp = await fetch(`${API}/resolve?host=${encodeURIComponent(hostname)}`,
      { signal: AbortSignal.timeout(4000) });
    if (resp.ok) {
      const data = await resp.json();
      if (data.ips && data.ips.length) {
        prev.className = 'dns-preview show';
        prev.textContent = `✓ ${hostname} → ${data.ips.join(', ')}`;
      } else {
        prev.className = 'dns-preview show err';
        prev.textContent = `✗ Cannot resolve: ${data.error || 'unknown error'}`;
      }
    } else {
      prev.className = 'dns-preview show err';
      prev.textContent = '✗ Backend not available for DNS preview';
    }
  } catch {
    prev.className = 'dns-preview show err';
    prev.textContent = '✗ Backend offline — DNS preview unavailable';
  }
}


let pollTimer = null;
let elapsedTimer = null;
let elapsed = 0;
let allResults = [];
let backendOK = false;
let lastLogCount = 0;

// ── Clock ─────────────────────────────────────────────────────────────────────
setInterval(() => { document.getElementById('clk').textContent = new Date().toLocaleTimeString(); }, 1000);

// ── Backend connection check ──────────────────────────────────────────────────
async function checkBackend() {
  try {
    const r = await fetch(`${API}/ping`, { signal: AbortSignal.timeout(2000) });
    if (r.ok) {
      backendOK = true;
      document.getElementById('connDot').className = 'conn-dot connected';
      document.getElementById('connTxt').textContent = 'Backend connected';
      document.getElementById('connTxt').style.color = 'var(--accent2)';
      document.getElementById('backendStatus').textContent = '✓ Backend connected on localhost:9876 — ready to scan.';
      document.getElementById('bscan').disabled = false;
      nmapLog('Backend connected on localhost:9876', 'info');
      return true;
    }
  } catch {}
  backendOK = false;
  document.getElementById('connDot').className = 'conn-dot error';
  document.getElementById('connTxt').textContent = 'Backend offline';
  document.getElementById('connTxt').style.color = 'var(--danger)';
  document.getElementById('backendStatus').innerHTML = '✗ Backend not found — run: <code>python3 portscan_pro.py</code>';
  document.getElementById('bscan').disabled = true;
  return false;
}

// Poll every 3 seconds
setInterval(checkBackend, 3000);
checkBackend();

// ── Helpers ───────────────────────────────────────────────────────────────────
function ts() { return new Date().toLocaleTimeString('en-US', { hour12: false }); }

function log(msg, type = 'info') {
  const p = document.getElementById('logEl');
  const d = document.createElement('div');
  d.className = 'll ' + type;
  d.innerHTML = `<span class="lt">[${ts()}]</span><span class="lm"> ${msg}</span>`;
  p.appendChild(d); p.scrollTop = p.scrollHeight;
  while (p.children.length > 200) p.removeChild(p.firstChild);
}

function nmapLog(msg, cls = '') {
  const p = document.getElementById('nmapTerm');
  const d = document.createElement('div');
  d.className = 'nline ' + cls;
  d.textContent = msg;
  p.appendChild(d); p.scrollTop = p.scrollHeight;
  while (p.children.length > 60) p.removeChild(p.firstChild);
}

function setStatus(s) {
  document.getElementById('sDot').className = 'sdot ' + s;
  document.getElementById('sTxt').textContent = s.toUpperCase();
  document.getElementById('sw').className = 'sweep' + (s === 'scanning' ? ' on' : '');
}

function notify(m) {
  const n = document.createElement('div'); n.className = 'notif'; n.textContent = m;
  document.body.appendChild(n);
  setTimeout(() => { n.style.transition = 'opacity .3s'; n.style.opacity = '0'; setTimeout(() => n.remove(), 300); }, 3200);
}

function onSType(r) {
  document.querySelectorAll('.stype').forEach(e => e.classList.remove('active'));
  r.closest('.stype').classList.add('active');
  document.getElementById('cw').className = 'custw' + (r.value === 'custom' ? ' show' : '');
}

// ── Service tag CSS ───────────────────────────────────────────────────────────
function svcClass(svc) {
  if (!svc) return 's-other';
  const s = svc.toLowerCase();
  if (s === 'https' || s.includes('https') || s.includes('ssl') || s.includes('imaps') || s.includes('pop3s')) return 's-https';
  if (s.includes('http')) return 's-http';
  if (s.includes('ftp')) return 's-ftp';
  if (s === 'ssh') return 's-ssh';
  if (s.includes('wbt') || s.includes('rdp') || s.includes('wsman') || s.includes('citrix')) return 's-rdp';
  if (['smtp','pop3','imap','submission','smtps'].some(x => s.includes(x))) return 's-smtp';
  if (['domain','dns','ntp','time'].some(x => s.includes(x))) return 's-dns';
  if (['mysql','sql','postgresql','oracle','mongo','redis','sybase','db2'].some(x => s.includes(x))) return 's-db';
  if (['msrpc','netbios','microsoft-ds','ldap','smb'].some(x => s.includes(x))) return 's-smb';
  if (s.includes('vnc')) return 's-vnc';
  return 's-other';
}

// ── Render host row ───────────────────────────────────────────────────────────
function renderHost(r) {
  const open     = r.ports.filter(p => p.status === 'open');
  const closed   = r.ports.filter(p => p.status === 'closed');
  const filtered = r.ports.filter(p => p.status === 'filtered');

  // Summary badges
  let summ = '';
  open.slice(0, 6).forEach(p => {
    const lbl = `${p.port}/${(p.service || '?')}`;
    summ += `<span class="pb op"><span class="pdot op"></span>${lbl}</span>`;
  });
  if (open.length > 6)     summ += `<span class="mb">+${open.length - 6} open</span>`;
  if (filtered.length > 0) summ += `<span class="pb fi"><span class="pdot fi"></span>${filtered.length} filtered</span>`;
  if (closed.length > 0)   summ += `<span class="pb cl"><span class="pdot cl"></span>${closed.length} closed</span>`;
  if (!summ) summ = `<span style="color:var(--text-dim);font-size:10px">No open ports</span>`;

  // Full port table
  const trows = r.ports.map(p => {
    const stHTML =
      p.status === 'open'
        ? `<div class="st-open"><div class="sdot2 op"></div>open</div>`
        : p.status === 'filtered'
          ? `<div class="st-filtered"><div class="sdot2 fi"></div>filtered</div>`
          : `<div class="st-closed"><div class="sdot2 cl"></div>closed</div>`;

    const latHTML = p.latency ? `<span class="lat-val">${p.latency}ms</span>` : '<span style="color:var(--text-dim)">—</span>';
    const svcHTML = p.service ? `<span class="stag ${svcClass(p.service)}">${p.service}</span>` : '<span style="color:var(--text-dim)">—</span>';
    const verHTML = p.version
      ? `<span style="color:#3a8a6a;font-size:9px" title="${p.version}">${p.version.substring(0,50)}${p.version.length>50?'…':''}</span>`
      : '<span style="color:var(--text-dim)">—</span>';
    const riskCls = `risk-${p.risk || 'INFO'}`;

    return `<tr class="tr-${p.status}">
      <td><span class="pnum">${p.port}</span><span class="proto">/tcp</span></td>
      <td>${stHTML}</td>
      <td>${svcHTML}</td>
      <td>${verHTML}</td>
      <td>${latHTML}</td>
      <td><span class="${riskCls}">${p.risk || 'INFO'}</span></td>
    </tr>`;
  }).join('');

  const rid      = 'r' + r.ip.replace(/\./g, '_');
  const dispHost = r.display_host || r.hostname || r.ip;
  const isNamed  = dispHost !== r.ip;
  const label    = isNamed ? dispHost : r.ip;
  const subLabel = isNamed ? r.ip : (r.hostname && r.hostname !== r.ip ? r.hostname : null);
  const latLabel = r.latency ? `${r.latency}ms` : '—';
  const macLabel = r.mac || 'N/A';

  // OS detection display
  const oi = r.os_info;
  let osLabel = '—';
  let osTitle = '';
  let osConfColor = 'var(--text-dim)';
  if (oi && oi.os && oi.os !== 'Unknown') {
    const confColors = { high: 'var(--accent2)', medium: 'var(--accent)', low: 'var(--warn)' };
    osConfColor = confColors[oi.confidence] || 'var(--text-dim)';
    const osIcon = oi.os.toLowerCase().includes('windows') ? '🪟' :
                   oi.os.toLowerCase().includes('linux') ? '🐧' :
                   oi.os.toLowerCase().includes('macos') ? '🍎' :
                   oi.os.toLowerCase().includes('bsd') ? '😈' :
                   oi.os.toLowerCase().includes('network') || oi.os.toLowerCase().includes('cisco') ? '🌐' : '💻';
    osLabel = `${osIcon} ${oi.os}`;
    osTitle = `Method: ${oi.method} | Confidence: ${oi.confidence}`;
  }

  // OS detail breakdown for expanded panel
  let osDetailHtml = '';
  if (oi && oi.os && oi.os !== 'Unknown') {
    const allHints = (oi.all_hints || []).slice(0, 5);
    const hintRows = allHints.map(h => {
      const cc = { high: 'var(--accent2)', medium: 'var(--accent)', low: 'var(--warn)' }[h.confidence] || 'var(--text-dim)';
      return `<tr><td style="color:${cc};font-family:var(--font-mono);font-size:9px">${h.os}</td>
              <td style="color:${cc};font-size:8px;text-transform:uppercase">${h.confidence}</td>
              <td style="color:var(--text-dim);font-size:9px">${h.method}</td></tr>`;
    }).join('');
    osDetailHtml = `
    <div style="padding:8px 14px 4px;border-top:1px solid rgba(26,58,92,.3)">
      <div style="font-family:var(--font-hd);font-size:9px;color:var(--accent);letter-spacing:2px;margin-bottom:6px">OS FINGERPRINT</div>
      <table style="width:100%;border-collapse:collapse;font-family:var(--font-mono)">
        <thead><tr>
          <th style="text-align:left;padding:4px 8px;font-size:8px;color:var(--text-dim);letter-spacing:1px;background:rgba(0,0,0,.3);border:1px solid rgba(26,58,92,.4)">DETECTED OS</th>
          <th style="text-align:left;padding:4px 8px;font-size:8px;color:var(--text-dim);letter-spacing:1px;background:rgba(0,0,0,.3);border:1px solid rgba(26,58,92,.4)">CONFIDENCE</th>
          <th style="text-align:left;padding:4px 8px;font-size:8px;color:var(--text-dim);letter-spacing:1px;background:rgba(0,0,0,.3);border:1px solid rgba(26,58,92,.4)">METHOD</th>
        </tr></thead>
        <tbody style="font-size:9px">${hintRows}</tbody>
      </table>
    </div>`;
  }

  return `<div class="hrow" id="row_${rid}"
    data-raw="${r.ip} ${r.hostname||''} ${r.display_host||''} ${r.input_label||''} ${r.mac||''} ${(oi&&oi.os)||''} ${open.map(p=>p.port+' '+(p.service||'')+(p.version?' '+p.version:'')).join(' ')}">
  <div class="hrow-hdr" onclick="tog('${rid}')">
    <div class="col-dev">
      <span class="exp-arr">▶</span>
      <div>
        <div style="color:var(--text-bright);font-size:10px" title="${label}">${label.length>18?label.substring(0,17)+'…':label}</div>
        ${subLabel ? `<div style="color:var(--text-dim);font-size:9px">${subLabel}</div>` : ''}
      </div>
    </div>
    <div class="col-ip">${r.ip}</div>
    <div class="col-mac" title="${osTitle}" style="color:${osConfColor};font-size:9px;white-space:normal;line-height:1.3">${osLabel}</div>
    <div class="col-lat">${latLabel}</div>
    <div><div class="port-summ">${summ}</div></div>
  </div>
  <div class="dpnl" id="dp_${rid}">
    <div class="dpnl-hdr">
      <div class="dpnl-meta">
        <b>${r.ip}</b>${r.display_host && r.display_host !== r.ip ? ' — <b style="color:var(--accent2)">' + r.display_host + '</b>' : ''}${r.hostname && r.hostname !== r.display_host ? ' (rDNS: ' + r.hostname + ')' : ''}<br>
        MAC: <b>${r.mac || 'unknown'}</b> &nbsp;·&nbsp;
        Latency: <b>${latLabel}</b> &nbsp;·&nbsp;
        Scanned: <b>${r.ports.length}</b> ports &nbsp;·&nbsp;
        Scan time: <b>${r.scan_time}s</b><br>
        ${oi && oi.os && oi.os !== 'Unknown' ? `OS: <b style="color:${osConfColor}">${oi.os}</b> <span style="font-size:9px;color:var(--text-dim)">(${oi.confidence} confidence — ${oi.method})</span><br>` : ''}
        <span class="oc">▲ ${open.length} open</span> &nbsp;
        <span class="fc">◈ ${filtered.length} filtered</span> &nbsp;
        <span class="cc">▼ ${closed.length} closed</span>
      </div>
    </div>
    ${osDetailHtml}
    <div class="pt-wrap">
      <table class="ptbl">
        <thead><tr><th>Port/Proto</th><th>State</th><th>Service</th><th>Version / Banner</th><th>Latency</th><th>Risk</th></tr></thead>
        <tbody>${trows}</tbody>
      </table>
    </div>
  </div>
</div>`;
}

function tog(rid) {
  const hdr = document.querySelector(`#row_${rid} .hrow-hdr`);
  const dp  = document.getElementById(`dp_${rid}`);
  const isOpen = dp.classList.contains('show');
  dp.classList.toggle('show', !isOpen);
  hdr.classList.toggle('xopen', !isOpen);
}

// ── Scan control ──────────────────────────────────────────────────────────────
async function startScan() {
  if (!backendOK) {
    notify('⚠ Backend not connected — run python3 portscan_pro.py first');
    return;
  }

  const target    = document.getElementById('targetValue').value.trim();
  const mode      = document.querySelector('input[name=stype]:checked').value;
  const timeout   = parseInt(document.getElementById('timeoutSlider').value) / 1000;
  const threads   = parseInt(document.getElementById('threadSlider').value);
  const osDetect  = document.getElementById('osDetectCb').checked;

  let portSpec = mode;
  if (mode === 'custom') {
    portSpec = document.getElementById('cp').value.trim();
    if (!portSpec) { notify('⚠ Enter custom ports'); return; }
  }

  if (!target) { notify('⚠ Enter a target IP or range'); return; }

  // Reset UI
  allResults = [];
  lastLogCount = 0;
  elapsed = 0;
  document.getElementById('tbody').innerHTML =
    `<div class="empty"><p style="color:var(--accent)">Scanning ${target}…<br><span style="font-size:11px;color:var(--text-dim)">Real TCP connections in progress</span></p></div>`;
  document.getElementById('rCount').textContent = '0';
  document.getElementById('bscan').disabled = true;
  document.getElementById('bstop').disabled = false;
  ['ecsv','ehtm','exml'].forEach(id => document.getElementById(id).disabled = true);
  document.getElementById('nmapTerm').innerHTML = '';
  setStatus('scanning');

  nmapLog(`Starting PortScan Pro at ${new Date().toLocaleTimeString()}`, 'host');
  nmapLog(`Scan mode: ${mode.toUpperCase()} | Timeout: ${timeout}s | Threads: ${threads}${osDetect?' | OS-DETECT: ON':''}`, 'info');
  log(`Sending scan request — target: ${target}, mode: ${mode}${osDetect?' + OS detection':''}`, 'info');

  try {
    const resp = await fetch(`${API}/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, ports: portSpec, timeout, threads, os_detect: osDetect })
    });
    const data = await resp.json();

    if (!resp.ok || data.error) {
      notify(`⚠ ${data.error || 'Scan failed'}`);
      log(data.error || 'Scan failed', 'err');
      scanDone();
      return;
    }

    nmapLog(`Scanning ${data.targets} host(s) across ${data.ports} port(s)…`, 'info');
    log(`Scan accepted — ${data.targets} target(s), ${data.ports} port(s)`, 'info');
    if (data.warnings && data.warnings.length) {
      data.warnings.forEach(w => {
        log(`⚠ Skipped: ${w}`, 'warn');
        nmapLog(`SKIP: ${w}`, 'warn');
      });
    }

    // Start polling
    elapsedTimer = setInterval(() => {
      elapsed++;
      document.getElementById('sT').textContent = elapsed + 's';
    }, 1000);
    pollTimer = setInterval(pollStatus, 800);

  } catch (e) {
    notify('⚠ Cannot connect to backend — is it running?');
    log(`Connection error: ${e.message}`, 'err');
    scanDone();
  }
}

async function pollStatus() {
  try {
    const resp = await fetch(`${API}/status`);
    const s    = await resp.json();

    // Update progress
    document.getElementById('pf').style.width = s.pct + '%';
    document.getElementById('pp').textContent = s.pct + '%';
    if (s.current_ip) {
      document.getElementById('pd').textContent = `Scanning ${s.current_ip} (${s.progress}/${s.total})…`;
    }

    document.getElementById('sH').textContent = s.hosts_found;
    document.getElementById('sO').textContent = s.open_ports;
    document.getElementById('sC').textContent = s.closed_ports;
    document.getElementById('rCount').textContent = s.hosts_found;

    // Stream new log lines
    const newLogs = (s.log || []).slice(lastLogCount);
    lastLogCount = s.log ? s.log.length : 0;
    newLogs.forEach(entry => {
      const type = entry.level === 'open' ? 'open' : entry.level === 'success' ? 'success' : entry.level;
      log(entry.msg, type);
      // Mirror to nmap terminal
      if (entry.level === 'open') nmapLog(entry.msg, 'open');
      else if (entry.level === 'success') nmapLog(entry.msg, 'host');
      else if (entry.level === 'warn') nmapLog(entry.msg, 'warn');
    });

    // Fetch and render results
    if (s.result_count > allResults.length) {
      const rResp  = await fetch(`${API}/results`);
      const rData  = await rResp.json();
      allResults   = rData.results || [];
      renderResults();
    }

    // Scan complete?
    if (s.completed && !s.running) {
      clearInterval(pollTimer);
      clearInterval(elapsedTimer);
      scanDone(s);
    }

  } catch (e) {
    // Backend may be temporarily busy
  }
}

function renderResults() {
  const body = document.getElementById('tbody');
  const upHosts = allResults.filter(r => r.status === 'up');

  if (upHosts.length === 0) {
    body.innerHTML = '<div class="empty"><p>No hosts responded — check your target IP range.</p></div>';
    return;
  }

  body.innerHTML = upHosts.map(r => renderHost(r)).join('');
  document.getElementById('rCount').textContent = upHosts.length;
}

function scanDone(s) {
  document.getElementById('bscan').disabled = false;
  document.getElementById('bstop').disabled = true;
  setStatus(allResults.some(r => r.status === 'up') ? 'done' : 'idle');
  document.getElementById('pd').textContent = 'Scan complete.';
  document.getElementById('pf').style.width = '100%';
  document.getElementById('pp').textContent = '100%';

  if (allResults.some(r => r.status === 'up')) {
    ['ecsv','ehtm','exml'].forEach(id => document.getElementById(id).disabled = false);
    const up = allResults.filter(r => r.status === 'up').length;
    const op = allResults.reduce((a, r) => a + (r.open_count || 0), 0);
    notify(`✓ Done: ${up} host(s) up, ${op} open port(s)`);
    nmapLog(`Scan complete — ${up} host(s) up, ${op} open ports, ${elapsed}s elapsed`, 'host');
  } else {
    notify('Scan complete — no hosts responded.');
    nmapLog('All hosts appear down or blocked.', 'warn');
  }
}

async function stopScan() {
  try { await fetch(`${API}/stop`); } catch {}
  clearInterval(pollTimer);
  clearInterval(elapsedTimer);
  log('Stop requested.', 'warn');
  notify('⏹ Scan stopped.');
  scanDone();
}

// ── Detection option toggles ──────────────────────────────────────────────────
function toggleOsDetect() {
  const cb  = document.getElementById('osDetectCb');
  const cir = document.getElementById('osDetectCir');
  const lbl = document.querySelector('#st-osdetect .slbl-wrap strong');
  cb.checked = !cb.checked;
  if (cb.checked) {
    cir.style.borderColor = 'var(--accent)';
    cir.style.background  = 'var(--accent)';
    lbl.querySelector('span').style.color = 'var(--accent2)';
    lbl.querySelector('span').textContent = '✓ ON';
    document.querySelector('#st-osdetect').style.borderColor = 'var(--accent)';
  } else {
    cir.style.borderColor = '';
    cir.style.background  = '';
    lbl.querySelector('span').style.color = 'var(--warn)';
    lbl.querySelector('span').textContent = '⚠ slower';
    document.querySelector('#st-osdetect').style.borderColor = '';
  }
}

function toggleVerBanner() {
  // Version/banner detection is always active; this toggle is informational
  const cb  = document.getElementById('verBannerCb');
  const cir = document.getElementById('verBannerCir');
  cb.checked = !cb.checked;
  if (cb.checked) {
    cir.style.borderColor = 'var(--accent)';
    cir.style.background  = 'var(--accent)';
  } else {
    cir.style.borderColor = 'var(--text-dim)';
    cir.style.background  = '';
  }
  // Note: Banner grabbing is always on in the backend; this is a UI visual only
}

// Init checked state visual
(function() {
  const cir2 = document.getElementById('verBannerCir');
  cir2.style.background = 'var(--accent)';
})();

// ── Filter ────────────────────────────────────────────────────────────────────
function doFilter() {
  const q = document.getElementById('srch').value.toLowerCase();
  document.querySelectorAll('.hrow').forEach(row => {
    row.style.display = row.dataset.raw.toLowerCase().includes(q) ? '' : 'none';
  });
}

// ── Export ────────────────────────────────────────────────────────────────────
function doExport(fmt) {
  const up = allResults.filter(r => r.status === 'up');
  if (!up.length) return;

  let c = '', mime = '', fn = `portscan_${Date.now()}`;

  if (fmt === 'csv') {
    c = 'Hostname,IP,MAC,OS,OS Confidence,OS Method,Latency(ms),Port,Protocol,State,Service,Version,Risk\n';
    up.forEach(r => {
      const oi = r.os_info || {};
      r.ports.sort((a,b)=>a.port-b.port).forEach(p => {
        c += `"${r.hostname||r.ip}","${r.ip}","${r.mac||''}","${oi.os||''}","${oi.confidence||''}","${(oi.method||'').replace(/"/g,"'")}","${r.latency||''}",`;
        c += `${p.port},"tcp","${p.status}","${p.service||''}","${(p.version||'').replace(/"/g,"'")}","${p.risk||''}"\n`;
      });
    });
    mime = 'text/csv'; fn += '.csv';

  } else if (fmt === 'html') {
    const rows = up.map(r => r.ports.sort((a,b)=>a.port-b.port).map(p => {
      const sc = p.status==='open'?'#00ff9d':p.status==='filtered'?'#ffb800':'#ff3355';
      return `<tr><td>${r.hostname||r.ip}</td><td>${r.ip}</td><td>${r.mac||'—'}</td>
        <td>${r.latency||'—'}ms</td><td><b>${p.port}</b>/tcp</td>
        <td style="color:${sc};font-weight:700">${p.status}</td>
        <td>${p.service||'—'}</td><td style="font-size:11px">${p.version||'—'}</td>
        <td>${p.risk||'—'}</td></tr>`;
    }).join('')).join('');
    c = `<!DOCTYPE html><html><head><title>PortScan Pro Results</title>
<style>body{font-family:monospace;background:#050b14;color:#c8e0f0;padding:20px}
h1{color:#00d4ff;letter-spacing:3px}p{color:#5a7a9a;font-size:11px;margin:6px 0 16px}
table{width:100%;border-collapse:collapse}
th{background:#0a1525;color:#00d4ff;padding:7px 10px;text-align:left;border:1px solid #1a3a5c;font-size:10px}
td{padding:5px 10px;border:1px solid #1a3a5c;font-size:10px}tr:hover td{background:#0a1525}
tr.open td{background:rgba(0,255,157,.02)}</style></head>
<body><h1>PortScan Pro — Real TCP Scan Results</h1>
<p>Generated: ${new Date().toLocaleString()} | ${up.length} hosts up | Real TCP Connect scan</p>
<table><thead><tr><th>Hostname</th><th>IP</th><th>MAC</th><th>Latency</th><th>Port</th><th>State</th><th>Service</th><th>Version</th><th>Risk</th></tr></thead>
<tbody>${rows}</tbody></table></body></html>`;
    mime = 'text/html'; fn += '.html';

  } else {
    c = `<?xml version="1.0" encoding="UTF-8"?>\n`;
    c += `<nmaprun scanner="portscanpro" type="connect" start="${Date.now()}">\n`;
    up.forEach(r => {
      c += `  <host>\n`;
      c += `    <status state="up" latency="${r.latency||''}"/>\n`;
      c += `    <address addr="${r.ip}" addrtype="ipv4"/>\n`;
      if (r.mac) c += `    <address addr="${r.mac}" addrtype="mac"/>\n`;
      if (r.hostname) c += `    <hostnames><hostname name="${r.hostname}" type="PTR"/></hostnames>\n`;
      c += `    <ports>\n`;
      r.ports.sort((a,b)=>a.port-b.port).forEach(p => {
        c += `      <port protocol="tcp" portid="${p.port}">`;
        c += `<state state="${p.status}" reason="syn-ack"/>`;
        c += `<service name="${p.service||'unknown'}" product="${(p.version||'').replace(/</g,'&lt;')}"/>`;
        c += `<script id="risk" output="${p.risk||''}"/></port>\n`;
      });
      c += `    </ports>\n  </host>\n`;
    });
    c += `</nmaprun>`;
    mime = 'application/xml'; fn += '.xml';
  }

  const blob = new Blob([c], { type: mime });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = fn; a.click(); URL.revokeObjectURL(a.href);
  notify(`✓ Exported ${fn}`);
}
</script>
</body>
</html>"""

# ══════════════════════════════════════════════════════════════════════════════
#  SCAN ENGINE — full scanner_backend.py code unchanged below
# ══════════════════════════════════════════════════════════════════════════════

# ── Service name database (IANA assigned ports) ───────────────────────────────
SERVICE_DB = {
    1:'tcpmux',7:'echo',9:'discard',11:'systat',13:'daytime',17:'qotd',
    19:'chargen',20:'ftp-data',21:'ftp',22:'ssh',23:'telnet',25:'smtp',
    37:'time',42:'nameserver',43:'whois',49:'tacacs',53:'domain',
    67:'dhcps',68:'dhcpc',69:'tftp',70:'gopher',79:'finger',80:'http',
    88:'kerberos-sec',102:'iso-tsap',110:'pop3',111:'rpcbind',113:'ident',
    119:'nntp',123:'ntp',135:'msrpc',137:'netbios-ns',138:'netbios-dgm',
    139:'netbios-ssn',143:'imap',161:'snmp',162:'snmptrap',179:'bgp',
    194:'irc',389:'ldap',443:'https',444:'snpp',445:'microsoft-ds',
    465:'smtps',500:'isakmp',502:'modbus',512:'exec',513:'login',
    514:'shell',515:'printer',523:'ibm-db2',543:'klogin',544:'kshell',
    548:'afp',554:'rtsp',587:'submission',593:'http-rpc-epmap',
    631:'ipp',636:'ldapssl',646:'ldp',873:'rsync',902:'vmware-auth',
    990:'ftps',992:'telnets',993:'imaps',995:'pop3s',
    1025:'NFS-or-IIS',1026:'LSA-or-nterm',1027:'IIS',1028:'unknown',
    1029:'ms-lsa',1080:'socks',1099:'rmiregistry',1194:'openvpn',
    1214:'fasttrack',1241:'nessus',1311:'rxmon',1352:'lotusnotes',
    1433:'ms-sql-s',1434:'ms-sql-m',1494:'citrix-ica',1521:'oracle',
    1524:'ingreslock',1527:'tlisrv',1533:'virtual-places',
    1720:'h323q931',1723:'pptp',1755:'wms',1812:'radius',1813:'radacct',
    1863:'msnp',1900:'upnp',2000:'cisco-sccp',2049:'nfs',
    2082:'cpanel',2083:'cpanels',2086:'whm',2087:'whms',
    2100:'amiganetfs',2121:'ccproxy-ftp',2222:'EtherNetIP',
    2375:'docker',2376:'docker-ssl',2379:'etcd',2380:'etcd-peer',
    2483:'oracle-tls',2484:'oracle-tls',2638:'sybase',
    3000:'http-dev',3001:'nessus',3128:'squid-http',3268:'globalcatLDAP',
    3269:'globalcatLDAPssl',3306:'mysql',3389:'ms-wbt-server',
    3690:'svn',4000:'remoteanything',4369:'epmd',4444:'krb524',
    4567:'tram',4848:'glassfish',4899:'radmin',
    5000:'upnp',5001:'commplex-main',5060:'sip',5061:'sip-tls',
    5355:'llmnr',5357:'wsdapi',5432:'postgresql',5500:'hotline',
    5601:'kibana',5672:'amqp',5800:'vnc-http',5900:'vnc',
    5901:'vnc-1',5985:'wsman',5986:'wsmans',
    6000:'x11',6001:'x11:1',6379:'redis',6443:'sun-sr-https',
    6666:'irc',6667:'irc',6668:'irc',6669:'irc',
    7001:'afs3-callback',7071:'nexus',7077:'spark',
    8000:'http-alt',8001:'http-alt',8008:'http',8009:'ajp13',
    8080:'http-proxy',8081:'blackice-icecap',8443:'https-alt',
    8888:'sun-answerbook',8983:'solr',9000:'cslistener',
    9001:'etlservicemgr',9090:'zeus-admin',9091:'xmltec-xmlmail',
    9100:'pdl-datastream',9200:'wap-wsp',9300:'vrace',
    9418:'git',9999:'abyss',10000:'snet-sensor-mgmt',
    11211:'memcache',15672:'rabbitmq-mgmt',27017:'mongod',
    27018:'mongod-shard',27019:'mongod-config',28017:'mongod-http',
    49152:'msrpc',49153:'msrpc',49154:'msrpc',49155:'msrpc',
    49156:'msrpc',49157:'msrpc',49158:'msrpc',49159:'msrpc',
    50000:'ibm-db2',55555:'unknown',61616:'activemq',
}

# ── Banner grabbing patterns ──────────────────────────────────────────────────
BANNER_PROBES = {
    'http':  b'HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n',
    'https': b'',  # TLS — just check connection
    'ftp':   b'',  # passive — server sends banner first
    'smtp':  b'',
    'ssh':   b'',
    'pop3':  b'',
    'imap':  b'',
    'generic': b'',
}

# ── Risk database ─────────────────────────────────────────────────────────────
RISK_DB = {
    21:'HIGH',23:'HIGH',512:'HIGH',513:'HIGH',514:'HIGH',
    135:'HIGH',137:'HIGH',138:'HIGH',139:'HIGH',445:'HIGH',
    3389:'HIGH',5900:'HIGH',4899:'HIGH',5800:'HIGH',
    1080:'HIGH',6000:'HIGH',2375:'HIGH',
    25:'MEDIUM',110:'MEDIUM',143:'MEDIUM',161:'MEDIUM',162:'MEDIUM',
    1433:'MEDIUM',3306:'MEDIUM',5432:'MEDIUM',6379:'MEDIUM',
    27017:'MEDIUM',2049:'MEDIUM',111:'MEDIUM',1521:'MEDIUM',
    1723:'MEDIUM',5060:'MEDIUM',9200:'MEDIUM',11211:'MEDIUM',
    80:'LOW',443:'LOW',22:'LOW',53:'LOW',8080:'LOW',8443:'LOW',
    8000:'LOW',587:'LOW',993:'LOW',995:'LOW',465:'LOW',
    631:'LOW',873:'LOW',8888:'LOW',3128:'LOW',
}

# ═══════════════════════════════════════════════════════════════════════════════
#  REAL TCP SCANNER
# ═══════════════════════════════════════════════════════════════════════════════

def tcp_connect_scan(host, port, timeout=1.0):
    """
    Real TCP connect scan — identical to nmap -sT.
    Returns: 'open', 'closed', or 'filtered'
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        t_start = time.time()
        result = sock.connect_ex((host, port))
        latency = round((time.time() - t_start) * 1000, 2)

        if result == 0:
            # Port is open — try to grab banner
            banner = grab_banner(sock, port, host)
            sock.close()
            return {'status': 'open', 'latency': latency, 'banner': banner}
        else:
            sock.close()
            # ECONNREFUSED = closed, timeout = filtered
            if result in (111, 10061):  # ECONNREFUSED
                return {'status': 'closed', 'latency': None, 'banner': None}
            else:
                return {'status': 'filtered', 'latency': None, 'banner': None}

    except socket.timeout:
        return {'status': 'filtered', 'latency': None, 'banner': None}
    except ConnectionRefusedError:
        return {'status': 'closed', 'latency': None, 'banner': None}
    except OSError:
        return {'status': 'filtered', 'latency': None, 'banner': None}
    except Exception:
        return {'status': 'closed', 'latency': None, 'banner': None}


def grab_banner(sock, port, host, timeout=2.0):
    """Try to grab service banner for version detection — supports many protocols."""
    try:
        sock.settimeout(timeout)

        # ── Passive-banner services: just read ───────────────────────────────
        passive_ports = {21, 22, 25, 110, 143, 220, 465, 587, 993, 995,
                         1433, 3306, 5432, 6379, 27017, 6667, 194, 113}
        if port in passive_ports:
            try:
                data = sock.recv(1024)
                return data.decode('utf-8', errors='replace').strip()[:300]
            except:
                return None

        # ── HTTPS / TLS (443, 8443, 993, 995, 465) ──────────────────────────
        if port in {443, 8443}:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                tls = ctx.wrap_socket(sock, server_hostname=host)
                tls.settimeout(timeout)
                probe = f'HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode()
                tls.sendall(probe)
                data = tls.recv(1024)
                decoded = data.decode('utf-8', errors='replace').strip()[:300]
                # Append TLS cert info if available
                cert = tls.getpeercert()
                if cert:
                    subj = dict(x[0] for x in cert.get('subject', []))
                    cn   = subj.get('commonName', '')
                    san  = cert.get('subjectAltName', [])
                    san_str = ', '.join(v for _, v in san[:3]) if san else ''
                    decoded += f'\n[TLS-CN: {cn}]' if cn else ''
                    decoded += f' [SANs: {san_str}]' if san_str else ''
                return decoded
            except ssl.SSLError:
                pass
            except Exception:
                pass
            return None

        # ── HTTP ─────────────────────────────────────────────────────────────
        if port in {80, 8000, 8008, 8080, 8081, 8888, 8888, 3000, 5000, 9000}:
            probe = f'HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: PortScanPro/1.0\r\n\r\n'.encode()
            sock.sendall(probe)
            try:
                data = sock.recv(1024)
                return data.decode('utf-8', errors='replace').strip()[:300]
            except:
                return None

        # ── RDP (3389) — grab the initial TPKT/X.224 negotiation ────────────
        if port == 3389:
            try:
                rdp_req = bytes([
                    0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                    0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00,
                ])
                sock.sendall(rdp_req)
                data = sock.recv(64)
                if data and len(data) >= 4 and data[0] == 0x03:
                    return 'RDP/TPKT negotiation OK (Remote Desktop Protocol)'
            except:
                pass
            return 'RDP (port 3389)'

        # ── SMB (445) ────────────────────────────────────────────────────────
        if port == 445:
            try:
                smb_neg = (
                    b'\x00\x00\x00\x85'  # NetBIOS length
                    b'\xff\x53\x4d\x42'  # SMB magic
                    b'\x72\x00\x00\x00'  # SMB_COM_NEGOTIATE
                    b'\x00\x00\x00\x00\x00\x00\x00\x00'
                    b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
                    b'\x00\x00\xff\xff\xff\xfe\x00\x00\x00\x00'
                    b'\x00\x62\x00\x02\x50\x43\x20\x4e\x45\x54'
                    b'\x57\x4f\x52\x4b\x20\x50\x52\x4f\x47\x52'
                    b'\x41\x4d\x20\x31\x2e\x30\x00\x02\x4c\x41'
                    b'\x4e\x4d\x41\x4e\x31\x2e\x30\x00\x02\x57'
                    b'\x69\x6e\x64\x6f\x77\x73\x20\x66\x6f\x72'
                    b'\x20\x57\x6f\x72\x6b\x67\x72\x6f\x75\x70'
                    b'\x73\x20\x33\x2e\x31\x61\x00\x02\x4c\x4d'
                    b'\x31\x2e\x32\x58\x30\x30\x32\x00\x02\x4c'
                    b'\x41\x4e\x4d\x41\x4e\x32\x2e\x31\x00\x02'
                    b'\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32'
                    b'\x00'
                )
                sock.sendall(smb_neg)
                data = sock.recv(512)
                if data and len(data) > 4:
                    return f'SMB (response {len(data)} bytes)'
            except:
                pass
            return 'SMB (port 445)'

        # ── DNS (53) ─────────────────────────────────────────────────────────
        if port == 53:
            try:
                # DNS version query via chaos class
                dns_query = (
                    b'\x00\x1d'          # TCP length prefix
                    b'\xab\xcd'          # transaction ID
                    b'\x01\x00'          # standard query
                    b'\x00\x01'          # 1 question
                    b'\x00\x00\x00\x00\x00\x00'
                    b'\x07version\x04bind\x00'
                    b'\x00\x10\x00\x03'  # TXT IN CH
                )
                sock.sendall(dns_query)
                resp = sock.recv(256)
                if resp and len(resp) > 12:
                    printable = ''.join(c for c in resp.decode('latin-1') if 32 <= ord(c) < 127)
                    if printable:
                        return f'DNS ({printable[:80]})'
            except:
                pass
            return 'DNS'

        # ── SMTP STARTTLS probe (25, 587) ────────────────────────────────────
        if port in {25, 587}:
            try:
                data = sock.recv(512)
                banner = data.decode('utf-8', errors='replace').strip()[:200]
                # Try EHLO for capability list
                sock.sendall(b'EHLO scanner.local\r\n')
                ehlo = sock.recv(512).decode('utf-8', errors='replace').strip()
                return banner + '\n' + ehlo[:100]
            except:
                return None

        # ── VNC (5900, 5901) ─────────────────────────────────────────────────
        if port in {5900, 5901}:
            try:
                data = sock.recv(64)
                decoded = data.decode('utf-8', errors='replace').strip()
                if decoded.startswith('RFB'):
                    return f'VNC/RFB {decoded}'
            except:
                pass
            return None

        # ── Redis ─────────────────────────────────────────────────────────────
        if port == 6379:
            try:
                sock.sendall(b'INFO server\r\n')
                data = sock.recv(1024)
                decoded = data.decode('utf-8', errors='replace')
                for line in decoded.split('\n'):
                    if 'redis_version' in line.lower():
                        return line.strip()[:80]
                return decoded.strip()[:100]
            except:
                pass
            return None

        # ── PostgreSQL ────────────────────────────────────────────────────────
        if port == 5432:
            try:
                data = sock.recv(512)
                if data:
                    return data.decode('utf-8', errors='replace').strip()[:200]
            except:
                pass
            return None

        # ── MongoDB ───────────────────────────────────────────────────────────
        if port == 27017:
            try:
                # isMaster command
                mongo_cmd = (
                    b'\x41\x00\x00\x00'  # message length
                    b'\x01\x00\x00\x00'  # requestID
                    b'\x00\x00\x00\x00'  # responseTo
                    b'\xd4\x07\x00\x00'  # opCode OP_QUERY
                    b'\x00\x00\x00\x00'  # flags
                    b'admin.$cmd\x00'     # collection
                    b'\x00\x00\x00\x00'  # skip
                    b'\x01\x00\x00\x00'  # return 1
                    b'\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00'
                )
                sock.sendall(mongo_cmd)
                data = sock.recv(1024)
                if data and len(data) > 16:
                    # Try to extract version string
                    decoded = data.decode('latin-1')
                    m = re.search(r'(\d+\.\d+\.\d+)', decoded)
                    if m:
                        return f'MongoDB {m.group(1)}'
                    return f'MongoDB (response {len(data)} bytes)'
            except:
                pass
            return None

        # ── Generic: try reading ──────────────────────────────────────────────
        try:
            data = sock.recv(256)
            if data:
                return data.decode('utf-8', errors='replace').strip()[:200]
        except:
            pass

        return None
    except:
        return None


def parse_banner(banner, port):
    """Extract service version from raw banner."""
    if not banner:
        return None
    banner = banner.strip()

    # SSH: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4
    if banner.startswith('SSH-'):
        return banner.split('\n')[0][:80]

    # FTP: 220 vsftpd 3.0.5 / 220 ProFTPD 1.3.6
    if banner.startswith('220'):
        return banner.split('\n')[0][:80]

    # SMTP: 220 mail.example.com ESMTP Postfix
    if banner.startswith('220') and port == 25:
        return banner.split('\n')[0][:80]

    # HTTP server header
    if 'HTTP/' in banner or 'Server:' in banner:
        for line in banner.split('\n'):
            if line.lower().startswith('server:'):
                return line.strip()[:80]
        if banner.startswith('HTTP'):
            return banner.split('\n')[0][:60]

    # MySQL: version in first bytes
    if port == 3306 and len(banner) > 4:
        try:
            null = banner.index('\x00', 4)
            ver = banner[4:null]
            if ver and ver[0].isdigit():
                return f'MySQL {ver}'
        except:
            pass

    # Redis: +PONG or -ERR
    if port == 6379:
        if banner.startswith('+') or banner.startswith('-') or banner.startswith('*'):
            return f'Redis ({banner[:30]})'

    # Generic: return first 80 chars if printable
    printable = ''.join(c for c in banner if c.isprintable())
    if len(printable) > 5:
        return printable[:80]
    return None


def detect_os(ip, open_ports, banners, timeout=2.0):
    """
    OS Detection via multiple passive/active fingerprinting techniques:
      1. TTL analysis from ping output
      2. Banner string analysis (SSH, FTP, HTTP Server header, RDP, SMB)
      3. Open port heuristics (Windows vs Linux service combos)
    Returns dict: { 'os': str, 'confidence': str, 'method': str }
    """
    os_hints = []  # list of (os_name, confidence, method)

    # ── 1. TTL-based fingerprinting via ping ─────────────────────────────────
    try:
        param = ['-n', '1', '-w', '2000'] if platform.system().lower() == 'windows' else ['-c', '1', '-W', '2']
        result = subprocess.run(['ping'] + param + [ip], capture_output=True, text=True, timeout=4)
        output = result.stdout + result.stderr
        ttl_match = re.search(r'[Tt][Tt][Ll]=(\d+)', output)
        if ttl_match:
            ttl = int(ttl_match.group(1))
            if ttl <= 64:
                os_hints.append(('Linux/Unix', 'medium', f'TTL={ttl} (≤64)'))
            elif ttl <= 128:
                os_hints.append(('Windows', 'medium', f'TTL={ttl} (65-128)'))
            elif ttl <= 255:
                os_hints.append(('Cisco/Network Device', 'medium', f'TTL={ttl} (129-255)'))
    except Exception:
        pass

    # ── 2. Banner analysis ───────────────────────────────────────────────────
    for banner in banners:
        if not banner:
            continue
        b = banner.lower()

        # SSH banners
        if 'openssh' in b:
            if 'ubuntu' in b:
                os_hints.append(('Linux (Ubuntu)', 'high', 'SSH banner: OpenSSH Ubuntu'))
            elif 'debian' in b:
                os_hints.append(('Linux (Debian)', 'high', 'SSH banner: OpenSSH Debian'))
            elif 'centos' in b or 'rhel' in b or 'red hat' in b:
                os_hints.append(('Linux (RHEL/CentOS)', 'high', 'SSH banner: OpenSSH RHEL'))
            elif 'fedora' in b:
                os_hints.append(('Linux (Fedora)', 'high', 'SSH banner: OpenSSH Fedora'))
            elif 'freebsd' in b:
                os_hints.append(('FreeBSD', 'high', 'SSH banner: OpenSSH FreeBSD'))
            elif 'darwin' in b or 'mac' in b:
                os_hints.append(('macOS', 'high', 'SSH banner: OpenSSH macOS'))
            else:
                os_hints.append(('Linux/Unix', 'medium', 'SSH banner: OpenSSH'))
        elif 'ssh' in b and 'windows' in b:
            os_hints.append(('Windows', 'high', 'SSH banner: Windows'))
        elif 'dropbear' in b:
            os_hints.append(('Embedded Linux', 'high', 'SSH banner: Dropbear (embedded)'))

        # HTTP Server headers
        if 'server:' in b:
            srv_match = re.search(r'server:\s*(.+)', b)
            if srv_match:
                srv = srv_match.group(1).strip()
                if 'iis' in srv or 'microsoft' in srv:
                    iis_ver = re.search(r'iis/(\d+\.\d+)', srv)
                    if iis_ver:
                        ver = iis_ver.group(1)
                        if ver.startswith('10'): os_hints.append(('Windows Server 2016/2019/2022', 'high', f'HTTP Server: IIS/{ver}'))
                        elif ver.startswith('8'): os_hints.append(('Windows Server 2012', 'high', f'HTTP Server: IIS/{ver}'))
                        elif ver.startswith('7'): os_hints.append(('Windows Server 2008', 'high', f'HTTP Server: IIS/{ver}'))
                        else: os_hints.append(('Windows', 'medium', f'HTTP Server: IIS/{ver}'))
                    else:
                        os_hints.append(('Windows', 'high', f'HTTP Server: IIS'))
                elif 'apache' in srv:
                    if 'ubuntu' in srv: os_hints.append(('Linux (Ubuntu)', 'high', f'HTTP Server: Apache/Ubuntu'))
                    elif 'debian' in srv: os_hints.append(('Linux (Debian)', 'high', f'HTTP Server: Apache/Debian'))
                    elif 'centos' in srv or 'rhel' in srv: os_hints.append(('Linux (RHEL/CentOS)', 'high', f'HTTP Server: Apache/RHEL'))
                    elif 'win32' in srv or 'win64' in srv: os_hints.append(('Windows', 'medium', 'HTTP Server: Apache/Windows'))
                    else: os_hints.append(('Linux/Unix', 'medium', f'HTTP Server: Apache'))
                elif 'nginx' in srv:
                    os_hints.append(('Linux/Unix', 'medium', 'HTTP Server: nginx'))
                elif 'lighttpd' in srv:
                    os_hints.append(('Linux', 'medium', 'HTTP Server: lighttpd'))

        # FTP banners
        if banner.startswith('220') or '220 ' in banner[:10]:
            if 'filezilla' in b:
                os_hints.append(('Windows', 'medium', 'FTP: FileZilla Server'))
            elif 'vsftpd' in b:
                os_hints.append(('Linux/Unix', 'medium', 'FTP: vsftpd'))
            elif 'proftpd' in b:
                os_hints.append(('Linux/Unix', 'medium', 'FTP: ProFTPD'))
            elif 'pure-ftpd' in b:
                os_hints.append(('Linux/Unix', 'medium', 'FTP: Pure-FTPd'))
            elif 'iis' in b:
                os_hints.append(('Windows', 'high', 'FTP: IIS/Windows'))

        # SMTP banners
        if 'postfix' in b:
            os_hints.append(('Linux/Unix', 'medium', 'SMTP: Postfix'))
        elif 'sendmail' in b:
            os_hints.append(('Linux/Unix', 'medium', 'SMTP: Sendmail'))
        elif 'exchange' in b or 'microsoft' in b:
            os_hints.append(('Windows', 'high', 'SMTP: Microsoft Exchange'))

        # RDP
        if 'rdp' in b or 'remote desktop' in b or 'tpkt' in b.lower():
            os_hints.append(('Windows', 'high', 'RDP service detected'))

        # SMB
        if 'smb' in b and 'response' in b:
            os_hints.append(('Windows', 'high', 'SMB service detected'))

        # MySQL
        if b.startswith('mysql') or 'mariadb' in b:
            os_hints.append(('Linux/Unix', 'low', 'MySQL/MariaDB common on Linux'))

        # VNC/RFB
        if 'rfb' in b or 'vnc' in b:
            os_hints.append(('Unknown', 'low', 'VNC detected (cross-platform)'))

    # ── 3. Port-based heuristics ─────────────────────────────────────────────
    open_set = set(open_ports)
    # Classic Windows fingerprint
    if {135, 139, 445}.issubset(open_set):
        os_hints.append(('Windows', 'medium', 'Ports 135+139+445 (NetBIOS/SMB combo)'))
    if 3389 in open_set:
        os_hints.append(('Windows', 'medium', 'RDP port 3389 open'))
    if {135, 445}.issubset(open_set) and 22 not in open_set:
        os_hints.append(('Windows', 'medium', 'RPC+SMB without SSH'))
    # Classic Linux
    if 22 in open_set and 111 in open_set:
        os_hints.append(('Linux/Unix', 'medium', 'SSH + portmapper (RPC)'))
    if 22 in open_set and 3389 not in open_set and 135 not in open_set:
        os_hints.append(('Linux/Unix', 'low', 'SSH without Windows ports'))
    # Embedded / network device
    if 23 in open_set and 22 not in open_set:
        os_hints.append(('Network Device / Embedded', 'low', 'Telnet open, no SSH'))

    # ── Aggregate: pick the most confident / most-voted result ──────────────
    if not os_hints:
        return {'os': 'Unknown', 'confidence': 'none', 'method': 'No fingerprint matched'}

    # Weight by confidence
    weight = {'high': 3, 'medium': 2, 'low': 1}
    votes = {}
    methods = {}
    for (os_name, conf, method) in os_hints:
        base = os_name.split('(')[0].strip()  # group sub-variants together
        votes[base] = votes.get(base, 0) + weight.get(conf, 1)
        methods.setdefault(base, []).append((conf, method))

    best = max(votes, key=lambda k: votes[k])
    best_methods = methods[best]
    best_conf = max(best_methods, key=lambda x: weight.get(x[0], 0))
    # Find the full name (with distro if available)
    full_name = best
    for (os_name, conf, method) in os_hints:
        if os_name.startswith(best) and '(' in os_name:
            full_name = os_name
            break

    return {
        'os': full_name,
        'confidence': best_conf[0],
        'method': best_conf[1],
        'all_hints': [{'os': h[0], 'confidence': h[1], 'method': h[2]} for h in os_hints],
    }


def ping_host(host, timeout=1.0):
    """
    Check if host is up using TCP connect to common ports.
    Falls back to ICMP ping via subprocess.
    Returns (is_up, latency_ms)
    """
    # Fast TCP probe on common ports
    probe_ports = [80, 443, 22, 135, 445, 8080, 53, 3389]
    for port in probe_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            t = time.time()
            r = sock.connect_ex((host, port))
            latency = round((time.time() - t) * 1000, 2)
            sock.close()
            if r == 0 or r == 111:  # open or ECONNREFUSED = host is up
                return True, latency
        except:
            pass

    # ICMP ping via subprocess
    try:
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        t = time.time()
        ret = subprocess.run(
            ['ping', param, '1', '-W', '1', host],
            capture_output=True, timeout=2
        )
        latency = round((time.time() - t) * 1000, 2)
        if ret.returncode == 0:
            return True, latency
    except:
        pass

    return False, None


def get_mac_address(ip):
    """Get MAC from ARP cache (works on LAN)."""
    try:
        if platform.system().lower() == 'windows':
            result = subprocess.run(['arp', '-a', ip], capture_output=True, text=True, timeout=3)
            for line in result.stdout.split('\n'):
                if ip in line:
                    parts = line.split()
                    for part in parts:
                        if '-' in part and len(part) == 17:
                            return part.replace('-', ':').upper()
        else:
            result = subprocess.run(['arp', '-n', ip], capture_output=True, text=True, timeout=3)
            for line in result.stdout.split('\n'):
                if ip in line:
                    parts = line.split()
                    for part in parts:
                        if ':' in part and len(part) == 17:
                            return part.upper()
    except:
        pass
    return None


def get_hostname(ip):
    """Reverse DNS lookup."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return None


def scan_host(ip, ports, timeout=1.0, threads=50, do_os_detect=False):
    """
    Scan a single host across all specified ports.
    Returns dict with full scan results including original hostname label.
    """
    start_time = time.time()

    # First check if host is up
    is_up, ping_latency = ping_host(ip, timeout)
    if not is_up:
        return {'ip': ip, 'status': 'down', 'ports': []}

    # Get hostname (reverse DNS) and MAC, plus original input label
    hostname      = get_hostname(ip)
    mac           = get_mac_address(ip)
    input_label   = _hostname_map.get(ip, ip)   # original hostname typed by user
    # If user typed a hostname and reverse DNS differs, keep user's label as primary
    display_host  = input_label if (input_label != ip) else (hostname or ip)

    # Scan all ports in parallel
    port_results = []
    with ThreadPoolExecutor(max_workers=min(threads, len(ports))) as executor:
        future_to_port = {
            executor.submit(tcp_connect_scan, ip, port, timeout): port
            for port in ports
        }
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                result = future.result()
                svc_name = SERVICE_DB.get(port, 'unknown')
                banner   = result.get('banner')
                version  = parse_banner(banner, port) if banner else None
                risk     = RISK_DB.get(port, 'INFO')

                port_results.append({
                    'port':     port,
                    'protocol': 'tcp',
                    'status':   result['status'],
                    'service':  svc_name,
                    'version':  version,
                    'banner':   banner[:100] if banner else None,
                    'latency':  result['latency'],
                    'risk':     risk,
                })
            except Exception as e:
                port_results.append({
                    'port': port, 'protocol': 'tcp',
                    'status': 'error', 'service': SERVICE_DB.get(port,'unknown'),
                    'version': None, 'banner': None, 'latency': None, 'risk': 'INFO',
                })

    # Sort: open first, then filtered, then closed — by port number within groups
    order = {'open': 0, 'filtered': 1, 'closed': 2, 'error': 3}
    port_results.sort(key=lambda x: (order.get(x['status'], 9), x['port']))

    elapsed = round(time.time() - start_time, 2)
    open_count = sum(1 for p in port_results if p['status'] == 'open')

    # OS detection (optional)
    os_info = None
    if do_os_detect:
        open_port_nums = [p['port'] for p in port_results if p['status'] == 'open']
        all_banners    = [p['banner'] for p in port_results if p.get('banner')]
        os_info = detect_os(ip, open_port_nums, all_banners, timeout=timeout)

    return {
        'ip':          ip,
        'hostname':    hostname,
        'display_host': display_host,
        'input_label': input_label,
        'mac':         mac,
        'status':      'up',
        'latency':     ping_latency,
        'ports':       port_results,
        'open_count':  open_count,
        'scan_time':   elapsed,
        'scanned_at':  time.strftime('%Y-%m-%dT%H:%M:%S'),
        'os_info':     os_info,
    }


def resolve_hostname(hostname):
    """
    Resolve a hostname to its IP address(es).
    Returns list of IPs, raises ValueError if resolution fails.
    """
    hostname = hostname.strip()
    try:
        # getaddrinfo returns all IPs for the hostname (IPv4 + IPv6)
        results = socket.getaddrinfo(hostname, None, socket.AF_INET)
        ips = list(dict.fromkeys(r[4][0] for r in results))  # deduplicate, preserve order
        if not ips:
            raise ValueError(f'No IPv4 address found for hostname: {hostname}')
        return ips
    except socket.gaierror as e:
        raise ValueError(f'Cannot resolve hostname "{hostname}": {e}')


def is_hostname(token):
    """
    Determine if a token looks like a hostname rather than an IP/CIDR/range.
    Hostnames contain letters or look like domain names.
    """
    token = token.strip()
    if not token:
        return False
    # Pure IP address
    try:
        ipaddress.ip_address(token)
        return False
    except ValueError:
        pass
    # CIDR notation
    if '/' in token:
        try:
            ipaddress.ip_network(token, strict=False)
            return False
        except ValueError:
            pass  # fall through — might still be a hostname with a slash (unlikely but safe)
    # IP range like 192.168.1.1-50 or 192.168.1.1-192.168.1.50
    # Only treat as range if the FIRST part before '-' is a valid IP
    if '-' in token:
        parts = token.split('-', 1)
        try:
            ipaddress.ip_address(parts[0].strip())
            return False  # first segment is an IP → it's a range, not a hostname
        except ValueError:
            pass  # first segment has letters → it's a hostname like "my-server"
    # If it contains any letter it's a hostname/domain
    return any(c.isalpha() for c in token)


def parse_single_target(token):
    """
    Parse one token — IP, range, CIDR, or hostname — into a list of
    (ip, original_input) tuples so we can track what came from a hostname.
    Raises ValueError for truly invalid tokens.
    """
    token = token.strip()
    if not token:
        return []

    entries = []  # list of (ip, label)

    if is_hostname(token):
        # Hostname / domain — resolve via DNS
        ips = resolve_hostname(token)
        for ip in ips:
            entries.append((ip, token))   # label = original hostname

    elif '/' in token:
        # CIDR
        try:
            net = ipaddress.ip_network(token, strict=False)
            for ip in list(net.hosts())[:1024]:
                entries.append((str(ip), str(ip)))
        except ValueError:
            raise ValueError(f'Invalid CIDR notation: {token!r}')

    elif '-' in token:
        parts = token.split('-', 1)
        try:
            if '.' in parts[1]:
                # Full range: 192.168.1.1-192.168.1.50
                start = int(ipaddress.ip_address(parts[0].strip()))
                end   = int(ipaddress.ip_address(parts[1].strip()))
                if start > end:
                    raise ValueError(f'Range start > end: {token!r}')
                for i in range(start, min(end + 1, start + 1024)):
                    ip = str(ipaddress.ip_address(i))
                    entries.append((ip, ip))
            else:
                # Short range: 192.168.1.1-50
                base  = '.'.join(parts[0].strip().split('.')[:-1])
                start = int(parts[0].strip().split('.')[-1])
                end   = int(parts[1].strip())
                if start > end:
                    raise ValueError(f'Range start > end: {token!r}')
                for i in range(start, min(end + 1, start + 1024)):
                    ip = f'{base}.{i}'
                    entries.append((ip, ip))
        except (ValueError, IndexError) as e:
            raise ValueError(f'Invalid IP range {token!r}: {e}')

    else:
        # Single IP
        try:
            ipaddress.ip_address(token)  # validates
            entries.append((token, token))
        except ValueError:
            raise ValueError(f'Invalid IP address or unresolvable hostname: {token!r}')

    return entries


def parse_ip_range(target):
    """
    Parse target string which may contain:
      - Single IP:          192.168.1.1
      - IP range:           192.168.1.1-192.168.1.50  or  192.168.1.1-50
      - CIDR:               192.168.1.0/24
      - Hostname:           example.com  or  scanme.nmap.org
      - Comma-separated:    192.168.1.1, example.com, 10.0.0.1-10
      - Newline-separated:  (bulk mode)

    Returns list of unique IPs (preserving order).
    Also returns a hostname_map dict: {ip: original_hostname_label}
    stored as a module-level so scan_host can label results properly.
    """
    global _hostname_map
    _hostname_map = {}

    # Support comma, newline (incl. \r\n), and semicolon separators
    separators = ['\r\n', '\r', '\n', ',', ';']
    tokens = [target]
    for sep in separators:
        new_tokens = []
        for t in tokens:
            new_tokens.extend(t.split(sep))
        tokens = new_tokens

    tokens = [t.strip() for t in tokens if t.strip()]

    seen = {}   # ip -> first label
    errors = []

    for token in tokens:
        try:
            entries = parse_single_target(token)
            if not entries:
                errors.append(f'No IPs resolved for: {token!r}')
            for (ip, label) in entries:
                if ip not in seen:
                    seen[ip] = label
        except ValueError as e:
            errors.append(str(e))

    # Only hard-fail if we got zero valid targets
    if not seen:
        raise ValueError('No valid targets found. ' + ' | '.join(errors))

    # Log skipped tokens but proceed with valid ones
    _hostname_map = seen
    return list(seen.keys()), errors


# Module-level hostname map so scan_host can read original input labels
_hostname_map = {}


def parse_ports(port_spec):
    """Parse port specification into sorted list."""
    COMMON = [21,22,23,25,53,80,110,111,135,139,143,443,445,
              465,587,631,993,995,1433,1521,1723,2049,3306,
              3389,5432,5900,5985,6379,8080,8443,27017,
              49152,49153,49154,49155]

    TOP100 = sorted(set(COMMON + [
        7,9,13,17,19,37,42,43,49,67,69,70,79,81,88,102,113,
        119,123,161,162,179,194,389,444,500,512,513,514,515,
        523,543,544,548,554,593,636,646,873,902,990,992,1025,
        1026,1027,1028,1029,1080,1099,1194,1241,1352,1434,
        1494,1524,1720,1755,1812,1813,1863,1900,2000,2121,
        2222,3000,3128,3268,3269,3690,4444,4899,5000,5060,
        5357,5800,5901,6000,6001,6667,7001,8000,8001,8008,
        8009,8081,8888,9000,9090,9100,9200,9418,9999,10000,
        49156,49157,49158,49159,50000,
    ]))

    if port_spec == 'common':
        return COMMON
    if port_spec == 'top100':
        return TOP100
    if port_spec == 'full':
        return list(range(1, 65536))

    # Custom
    ports = []
    for part in port_spec.split(','):
        part = part.strip()
        if '-' in part:
            a, b = part.split('-', 1)
            ports.extend(range(int(a), min(int(b)+1, 65536)))
        else:
            ports.append(int(part))
    return sorted(set(ports))


# ═══════════════════════════════════════════════════════════════════════════════
#  HTTP SERVER — serves frontend at / and scan API at /scan /status etc.
# ═══════════════════════════════════════════════════════════════════════════════

# Global scan state
scan_state = {
    'running':   False,
    'progress':  0,
    'total':     0,
    'current_ip': '',
    'results':   [],
    'log':       [],
    'abort':     False,
    'error':     None,
    'completed': False,
}
scan_lock = threading.Lock()


def add_log(msg, level='info'):
    with scan_lock:
        scan_state['log'].append({
            'time': time.strftime('%H:%M:%S'),
            'msg': msg,
            'level': level
        })
        if len(scan_state['log']) > 500:
            scan_state['log'] = scan_state['log'][-400:]


def run_scan(targets, ports, timeout, threads_per_host, do_os_detect=False):
    """Background thread: scan all targets."""
    with scan_lock:
        scan_state['running']   = True
        scan_state['abort']     = False
        scan_state['results']   = []
        scan_state['log']       = []
        scan_state['progress']  = 0
        scan_state['total']     = len(targets)
        scan_state['completed'] = False
        scan_state['error']     = None

    add_log(f'Scan started — {len(targets)} host(s), {len(ports)} port(s)', 'info')
    add_log(f'TCP connect scan (nmap -sT compatible)', 'info')
    if do_os_detect:
        add_log('OS detection enabled (TTL + banner + port heuristics)', 'info')

    total_open   = 0
    hosts_up     = 0

    for idx, ip in enumerate(targets):
        with scan_lock:
            if scan_state['abort']:
                add_log('Scan aborted by user.', 'warn')
                break
            scan_state['current_ip'] = ip
            scan_state['progress']   = idx

        add_log(f'Scanning {ip} ({idx+1}/{len(targets)})...', 'info')

        try:
            result = scan_host(ip, ports, timeout=timeout, threads=threads_per_host,
                               do_os_detect=do_os_detect)

            with scan_lock:
                scan_state['results'].append(result)

            if result['status'] == 'up':
                hosts_up += 1
                n_open    = result['open_count']
                total_open += n_open
                host_label = result.get('display_host') or result.get('hostname') or ip
                os_str = ''
                if result.get('os_info') and result['os_info']['os'] != 'Unknown':
                    os_str = f"  [OS: {result['os_info']['os']} ({result['os_info']['confidence']})]"
                add_log(f'Host {ip} ({host_label}) — up — {n_open} open port(s){os_str}', 'success')
                for p in result['ports']:
                    if p['status'] == 'open':
                        ver_str = f"  [{p['version']}]" if p['version'] else ''
                        add_log(f"  {p['port']}/tcp  open  {p['service']}{ver_str}", 'open')
            else:
                add_log(f'Host {ip} — down (no response)', 'warn')

        except Exception as e:
            add_log(f'Error scanning {ip}: {e}', 'error')

    with scan_lock:
        scan_state['running']    = False
        scan_state['completed']  = True
        scan_state['progress']   = len(targets)
        scan_state['current_ip'] = ''
    add_log(f'Scan complete — {hosts_up} host(s) up, {total_open} open port(s)', 'info')


class ScanHandler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass  # Suppress default HTTP logs

    def send_cors(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET,POST,OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_cors()
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path   = parsed.path

        # Serve the frontend at / and /index.html
        if path in ('/', '/index.html'):
            body = FRONTEND_HTML.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', len(body))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/status':
            self.json_response(self.get_status())
        elif path == '/results':
            with scan_lock:
                self.json_response({'results': scan_state['results']})
        elif path == '/stop':
            with scan_lock:
                scan_state['abort'] = True
            self.json_response({'ok': True})
        elif path == '/ping':
            self.json_response({'ok': True, 'version': '1.0'})
        elif path == '/resolve':
            # DNS resolution preview endpoint
            qs   = parse_qs(parsed.query)
            host = qs.get('host', [''])[0].strip()
            if not host:
                self.json_response({'error': 'No host specified'}, 400)
                return
            try:
                ips = resolve_hostname(host)
                self.json_response({'host': host, 'ips': ips})
            except ValueError as e:
                self.json_response({'host': host, 'ips': [], 'error': str(e)})
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path == '/scan':
            length = int(self.headers.get('Content-Length', 0))
            body   = self.rfile.read(length)

            try:
                data   = json.loads(body)
                target = data.get('target', '').strip()
                port_spec = data.get('ports', 'common')
                timeout   = float(data.get('timeout', 1.0))
                host_threads = int(data.get('threads', 100))
                do_os_detect = bool(data.get('os_detect', False))

                if not target:
                    self.json_response({'error': 'No target specified'}, 400)
                    return

                targets, parse_errors = parse_ip_range(target)
                ports   = parse_ports(port_spec)

                with scan_lock:
                    if scan_state['running']:
                        self.json_response({'error': 'Scan already in progress'}, 409)
                        return

                # Start scan in background
                t = threading.Thread(
                    target=run_scan,
                    args=(targets, ports, timeout, host_threads, do_os_detect),
                    daemon=True
                )
                t.start()

                self.json_response({
                    'ok': True,
                    'targets': len(targets),
                    'ports':   len(ports),
                    'warnings': parse_errors,
                })

            except ValueError as e:
                self.json_response({'error': str(e)}, 400)
            except Exception as e:
                self.json_response({'error': str(e)}, 500)
        else:
            self.send_error(404)

    def get_status(self):
        with scan_lock:
            s = scan_state
            pct = round((s['progress'] / s['total'] * 100)) if s['total'] else 0
            return {
                'running':    s['running'],
                'completed':  s['completed'],
                'progress':   s['progress'],
                'total':      s['total'],
                'pct':        pct,
                'current_ip': s['current_ip'],
                'hosts_found': sum(1 for r in s['results'] if r['status']=='up'),
                'open_ports':  sum(r.get('open_count',0) for r in s['results']),
                'closed_ports':sum(
                    sum(1 for p in r['ports'] if p['status']=='closed')
                    for r in s['results']
                ),
                'log':        s['log'][-50:],
                'error':      s['error'],
                'result_count': len(s['results']),
            }

    def json_response(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_cors()
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(body))
        self.end_headers()
        self.wfile.write(body)


# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT — starts server then opens browser automatically
# ══════════════════════════════════════════════════════════════════════════════

def main():
    HOST = '127.0.0.1'
    PORT = 9876
    URL  = f'http://{HOST}:{PORT}'

    print()
    print('  PortScan Pro — All-in-One')
    print('  ==========================')
    print(f'  Server  : {URL}')
    print(f'  Browser : opening automatically…')
    print(f'  Stop    : Ctrl+C')
    print()

    server = HTTPServer((HOST, PORT), ScanHandler)

    # Open browser after a short delay so the server is ready
    def open_browser():
        time.sleep(0.8)
        webbrowser.open(URL)

    threading.Thread(target=open_browser, daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\n  Stopped.')


if __name__ == '__main__':
    main()

    