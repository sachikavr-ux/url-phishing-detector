"use strict";

// ════════════════════════════════════════════════════════════════════════════
// GAUGE GEOMETRY — updated for 250x150 viewBox
// ════════════════════════════════════════════════════════════════════════════

var CX = 125, CY = 138, R = 100, ARC_START = 210, ARC_SPAN = 240;

function deg2rad(d) { return d * Math.PI / 180; }

function scoreToXY(score, radius) {
  var ang = deg2rad(ARC_START - (score / 100) * ARC_SPAN);
  return { x: CX + radius * Math.cos(ang), y: CY - radius * Math.sin(ang) };
}

function arcPath(sA, sB, radius) {
  var p1 = scoreToXY(sA, radius), p2 = scoreToXY(sB, radius);
  var span = (sB - sA) / 100 * ARC_SPAN;
  return ["M",p1.x,p1.y,"A",radius,radius,0,span>180?1:0,1,p2.x,p2.y].join(" ");
}

function buildGauge(prefix) {
  function el(name) { return document.getElementById(prefix + name); }
  el("trackSafe")  .setAttribute("d", arcPath(0,  35,  R));
  el("trackWarn")  .setAttribute("d", arcPath(35, 70,  R));
  el("trackDanger").setAttribute("d", arcPath(70, 100, R));
  var gT = el("ticks"), gL = el("tickLabels");
  [0, 25, 50, 75, 100].forEach(function (v) {
    var o=scoreToXY(v,R+4), i=scoreToXY(v,R-10), lp=scoreToXY(v,R-23);
    var ln=document.createElementNS("http://www.w3.org/2000/svg","line");
    ln.setAttribute("x1",o.x); ln.setAttribute("y1",o.y);
    ln.setAttribute("x2",i.x); ln.setAttribute("y2",i.y);
    gT.appendChild(ln);
    var tx=document.createElementNS("http://www.w3.org/2000/svg","text");
    tx.setAttribute("x",lp.x); tx.setAttribute("y",lp.y);
    tx.textContent=String(v);
    gL.appendChild(tx);
  });
  drawAt(prefix, 0);
}

var _gs = { "u-":{cur:0,tgt:0,raf:null} };

function setScore(prefix, s) {
  var st=_gs[prefix];
  st.tgt=Math.max(0,Math.min(100,s));
  if (!st.raf) { animTick(prefix); }
}

function animTick(prefix) {
  var st=_gs[prefix], diff=st.tgt-st.cur;
  if (Math.abs(diff)<0.2) { st.cur=st.tgt; drawAt(prefix,st.cur); st.raf=null; return; }
  st.cur+=diff*0.11;
  drawAt(prefix,st.cur);
  st.raf=requestAnimationFrame(function(){ animTick(prefix); });
}

function drawAt(prefix, score) {
  function el(name) { return document.getElementById(prefix+name); }
  var arc=el("arcProgress");
  if (!arc) { return; }
  if (score<0.3) { arc.setAttribute("d",""); }
  else {
    arc.setAttribute("d", arcPath(0,score,R));
    arc.setAttribute("stroke", score>=70?"#ff3d3d":score>=35?"#ffab00":"#00e676");
  }
  var tip=scoreToXY(score,R-10), tail=scoreToXY(score,-16);
  var nd=el("needle"), tl=el("needleTail");
  if (!nd||!tl) { return; }
  nd.setAttribute("x1",CX); nd.setAttribute("y1",CY);
  nd.setAttribute("x2",tip.x); nd.setAttribute("y2",tip.y);
  tl.setAttribute("x1",CX); tl.setAttribute("y1",CY);
  tl.setAttribute("x2",tail.x); tl.setAttribute("y2",tail.y);
}


// ════════════════════════════════════════════════════════════════════════════
// DOM REFS
// ════════════════════════════════════════════════════════════════════════════

var pgStatusDot    = document.getElementById("pgStatusDot");
var pgStatusText   = document.getElementById("pgStatusText");
var pgScore        = document.getElementById("pgScore");
var pgVerdict      = document.getElementById("pgVerdict");
var pgUrl          = document.getElementById("pgUrl");
var pgSummary      = document.getElementById("pgSummary");
var pgActionIcon   = document.getElementById("pgActionIcon");
var pgAction       = document.getElementById("pgAction");
var pgScanBtn      = document.getElementById("pgScanBtn");
var pgResetBtn     = document.getElementById("pgResetBtn");
var autoScanToggle = document.getElementById("autoScanToggle");
var toggleLbl      = document.getElementById("toggleLbl");
var scanOverlay    = document.getElementById("scanOverlay");
var scanLog        = document.getElementById("scanLog");
var scanProgFill   = document.getElementById("scanProgFill");
var overlayTitle   = document.getElementById("overlayTitle");
var tabUrl         = document.getElementById("tabUrl");
var urlPanel       = document.getElementById("urlPanel");
var flagsToggle    = document.getElementById("flagsToggle");
var flagsList      = document.getElementById("flagsList");
var historyHeader  = document.getElementById("historyHeader");
var historyList    = document.getElementById("historyList");
var historyCount   = document.getElementById("historyCount");
var historyArrow   = document.getElementById("historyArrow");
var historyEmpty   = document.getElementById("historyEmpty");

var ACTION_CFG = {
  ALLOW:      { icon:"✔", text:"SAFE TO VISIT",                color:"#00e676" },
  WARN:       { icon:"⚠", text:"REVIEW BEFORE PROCEEDING",    color:"#ffab00" },
  QUARANTINE: { icon:"⛔", text:"DO NOT INTERACT — QUARANTINE", color:"#ff3d3d" },
  BLOCK:      { icon:"✖", text:"BLOCKED — KNOWN MALICIOUS",   color:"#ff3d3d" },
};

var MAX_HISTORY = 30;


// ════════════════════════════════════════════════════════════════════════════
// SCANNING OVERLAY
// ════════════════════════════════════════════════════════════════════════════

var _logTimer   = null;
var _scanActive = false;

var URL_LOG_LINES = [
  "RESOLVING DNS...","FETCHING SSL CERTIFICATE...","CHECKING DOMAIN AGE...",
  "SCANNING FOR REDIRECTS...","CHECKING TYPOSQUATTING...",
  "COMPUTING RISK SCORE...","FINALIZING REPORT...",
];

function showOverlay(label, url) {
  _scanActive = true;
  scanLog.innerHTML = '<div class="log-line">INITIALIZING MODULES...</div>';
  scanProgFill.style.transition = "none";
  scanProgFill.style.width      = "0%";
  scanProgFill.style.background = "";
  scanProgFill.style.boxShadow  = "";
  scanProgFill.classList.remove("indeterminate");
  void scanProgFill.offsetWidth;
  scanProgFill.classList.add("indeterminate");
  overlayTitle.textContent = label || "SCANNING TARGET";
  if (url) {
    try { overlayTitle.textContent = "SCANNING · "+new URL(url).hostname.toUpperCase(); } catch(e){}
  }
  scanOverlay.classList.add("active");
  setScanBtnsDisabled(true);
  var lines = URL_LOG_LINES;
  var idx=0;
  clearInterval(_logTimer);
  _logTimer = setInterval(function(){
    if (idx>=lines.length) { clearInterval(_logTimer); return; }
    var div=document.createElement("div");
    div.className="log-line"; div.textContent=lines[idx++];
    while (scanLog.children.length>=3) { scanLog.removeChild(scanLog.firstChild); }
    scanLog.appendChild(div);
  }, 800);
}

function hideOverlay(success) {
  _scanActive = false;
  clearInterval(_logTimer); _logTimer=null;
  scanProgFill.classList.remove("indeterminate");
  scanProgFill.style.transition = "width .3s ease";
  scanProgFill.style.width      = "100%";
  if (success) {
    scanProgFill.style.background="linear-gradient(180deg, #4fef68, #28a840)";
    scanProgFill.style.boxShadow ="0 0 10px #00e676";
    _appendLog("SCAN COMPLETE ✔","#00e676");
  } else {
    scanProgFill.style.background="linear-gradient(180deg, #ff7b7b, #c03030)";
    scanProgFill.style.boxShadow ="0 0 10px #ff3d3d";
    _appendLog("SCAN FAILED — CHECK BACKEND","#ff3d3d");
  }
  setTimeout(function(){
    scanOverlay.classList.remove("active");
    setScanBtnsDisabled(false);
  }, 900);
}

function setScanBtnsDisabled(d) {
  pgScanBtn.disabled=pgResetBtn.disabled=d;
  pgScanBtn.textContent = d ? "SCANNING..." : "Scan";
}

function _appendLog(text, color) {
  var div=document.createElement("div");
  div.className="log-line"; div.style.color=color||""; div.textContent=text;
  while (scanLog.children.length>=3) { scanLog.removeChild(scanLog.firstChild); }
  scanLog.appendChild(div);
}


// ════════════════════════════════════════════════════════════════════════════
// FLAGS — expandable/collapsible
// ════════════════════════════════════════════════════════════════════════════

flagsToggle.addEventListener("click", function() {
  flagsToggle.classList.toggle("open");
  flagsList.classList.toggle("open");
});

function renderFlags(result) {
  flagsList.innerHTML = "";
  var flags = [];
  if (result.flags && result.flags.length) {
    flags = result.flags;
  } else if (result.details && result.details.flags && result.details.flags.length) {
    flags = result.details.flags;
  }
  if (!flags.length) {
    flagsToggle.style.display = "none";
    return;
  }
  flagsToggle.style.display = "flex";
  flags.forEach(function(f) {
    var item = document.createElement("div");
    item.className = "flag-item";
    var dotClass = "info";
    var flagText = typeof f === "string" ? f : (f.text || f.message || JSON.stringify(f));
    var flagLower = flagText.toLowerCase();
    if (flagLower.indexOf("malicious") !== -1 || flagLower.indexOf("phishing") !== -1 || flagLower.indexOf("danger") !== -1) {
      dotClass = "danger";
    } else if (flagLower.indexOf("warning") !== -1 || flagLower.indexOf("suspicious") !== -1 || flagLower.indexOf("warn") !== -1) {
      dotClass = "warn";
    }
    item.innerHTML = '<span class="flag-dot ' + dotClass + '"></span>' + escapeHtml(flagText);
    flagsList.appendChild(item);
  });
}

function escapeHtml(text) {
  var d = document.createElement("div");
  d.textContent = text;
  return d.innerHTML;
}


// ════════════════════════════════════════════════════════════════════════════
// SCAN HISTORY
// ════════════════════════════════════════════════════════════════════════════

var _historyOpen = false;

historyHeader.addEventListener("click", function() {
  _historyOpen = !_historyOpen;
  historyList.classList.toggle("open", _historyOpen);
  historyArrow.classList.toggle("open", _historyOpen);
});

function addHistoryEntry(result) {
  chrome.storage.local.get(["scanHistory"], function(data) {
    var history = data.scanHistory || [];
    var entry = {
      url: result.url || "",
      score: Math.round(Number(result.risk_score) || 0),
      label: (result.label || "UNKNOWN").toUpperCase(),
      ts: result.ts || Date.now(),
      threat_summary: result.threat_summary || "",
      action: result.action || result.recommended_action || "",
      flags: result.flags || (result.details && result.details.flags) || []
    };
    history.unshift(entry);
    if (history.length > MAX_HISTORY) { history = history.slice(0, MAX_HISTORY); }
    chrome.storage.local.set({ scanHistory: history }, function() {
      renderHistory(history);
    });
  });
}

function renderHistory(history) {
  if (!history) { history = []; }
  historyCount.textContent = history.length;
  historyEmpty.style.display = history.length ? "none" : "block";
  // Remove old items (keep historyEmpty)
  var items = historyList.querySelectorAll(".history-item");
  items.forEach(function(el) { el.remove(); });

  history.forEach(function(entry, idx) {
    var item = document.createElement("div");
    item.className = "history-item";
    item.setAttribute("data-idx", idx);

    var ledClass = "unknown";
    if (entry.label === "SAFE") ledClass = "safe";
    else if (entry.label === "SUSPICIOUS") ledClass = "suspicious";
    else if (entry.label === "MALICIOUS") ledClass = "malicious";

    var scoreColor = entry.score >= 70 ? "#ff3d3d" : entry.score >= 35 ? "#ffab00" : "#00e676";
    var hostname = "";
    try { hostname = new URL(entry.url).hostname; } catch(e) { hostname = entry.url; }
    var timeStr = formatTime(entry.ts);

    item.innerHTML =
      '<span class="h-led ' + ledClass + '"></span>' +
      '<span class="h-url" title="' + escapeHtml(entry.url) + '">' + escapeHtml(hostname) + '</span>' +
      '<span class="h-score" style="color:' + scoreColor + '">' + entry.score + '</span>' +
      '<span class="h-time">' + timeStr + '</span>';

    item.addEventListener("click", function() {
      replayHistoryEntry(entry);
    });
    historyList.appendChild(item);
  });
}

function replayHistoryEntry(entry) {
  setScore("u-", entry.score);
  var col = entry.score >= 70 ? "#ff3d3d" : entry.score >= 35 ? "#ffab00" : "#00e676";
  pgScore.textContent = entry.score;
  pgScore.style.color = col;
  var vc = { SAFE:"v-safe", SUSPICIOUS:"v-suspicious", MALICIOUS:"v-malicious" }[entry.label] || "v-unknown";
  pgVerdict.textContent = entry.label;
  pgVerdict.className = "verdict-pill " + vc;
  pgUrl.textContent = entry.url || "—";
  pgSummary.textContent = entry.threat_summary || "No threat detail available.";
  renderFlags({ flags: entry.flags || [] });
  var act = (entry.action || "ALLOW").toUpperCase();
  var acfg = ACTION_CFG[act] || ACTION_CFG.ALLOW;
  pgActionIcon.textContent = acfg.icon;
  pgAction.textContent = acfg.text;
  pgAction.style.color = acfg.color;
}

function formatTime(ts) {
  if (!ts) return "";
  var d = new Date(ts);
  var h = d.getHours(), m = d.getMinutes();
  return (h < 10 ? "0" : "") + h + ":" + (m < 10 ? "0" : "") + m;
}


// ════════════════════════════════════════════════════════════════════════════
// RENDER RESULTS
// ════════════════════════════════════════════════════════════════════════════

function renderUrlResult(result) {
  var score=Number(result.risk_score)||0;
  var label=(result.label||"SAFE").toUpperCase();
  setScore("u-",score);
  var col=score>=70?"#ff3d3d":score>=35?"#ffab00":"#00e676";
  pgScore.textContent=Math.round(score); pgScore.style.color=col;
  var vc={SAFE:"v-safe",SUSPICIOUS:"v-suspicious",MALICIOUS:"v-malicious"}[label]||"v-unknown";
  pgVerdict.textContent=label; pgVerdict.className="verdict-pill "+vc;
  pgUrl.textContent=result.url||"—";
  pgSummary.textContent=result.threat_summary||result.explanation||"No threat detail available.";
  renderFlags(result);
  var act=(result.action||result.recommended_action||"ALLOW").toUpperCase();
  var acfg=ACTION_CFG[act]||ACTION_CFG.ALLOW;
  pgActionIcon.textContent=acfg.icon; pgAction.textContent=acfg.text; pgAction.style.color=acfg.color;
  // Add to history
  addHistoryEntry(result);
}

// ════════════════════════════════════════════════════════════════════════════
// RESET
// ════════════════════════════════════════════════════════════════════════════

function doUrlReset() {
  if (_scanActive) { return; }
  setScore("u-",0);
  pgScore.textContent="—"; pgScore.style.color="var(--text-dim)";
  pgVerdict.textContent="NO SCAN"; pgVerdict.className="verdict-pill v-unknown";
  pgUrl.textContent="awaiting scan target...";
  pgSummary.textContent="Click SCAN to begin threat assessment.";
  pgActionIcon.textContent="◈"; pgAction.textContent="—"; pgAction.style.color="var(--text-dim)";
  flagsList.innerHTML = "";
  flagsToggle.style.display = "none";
  flagsToggle.classList.remove("open");
  flagsList.classList.remove("open");
  chrome.storage.local.remove(["lastScan","scanInFlight"]);
  pgResetBtn.classList.add("confirming");
  pgResetBtn.addEventListener("animationend", function h(){
    pgResetBtn.classList.remove("confirming");
    pgResetBtn.removeEventListener("animationend",h);
  });
}

// ════════════════════════════════════════════════════════════════════════════
// AUTO-SCAN TOGGLE
// ════════════════════════════════════════════════════════════════════════════

function applyToggleUI(enabled) {
  autoScanToggle.checked=enabled;
  toggleLbl.textContent =enabled?"ON":"OFF";
  toggleLbl.style.color =enabled?"#00e676":"var(--text-dim)";
}

chrome.storage.local.get(["autoScanEnabled"],function(data){
  applyToggleUI(data.autoScanEnabled===true);
});

autoScanToggle.addEventListener("change",function(){
  var enabled=autoScanToggle.checked;
  applyToggleUI(enabled);
  chrome.storage.local.set({autoScanEnabled:enabled});
  chrome.runtime.sendMessage({type:"SET_AUTO_SCAN",enabled:enabled});
});


// ════════════════════════════════════════════════════════════════════════════
// BACKEND STATUS
// ════════════════════════════════════════════════════════════════════════════

function checkBackend() {
  chrome.runtime.sendMessage({type:"PING_BACKEND"},function(resp){
    if (resp&&resp.online) {
      pgStatusDot.className   ="s-dot online";
      pgStatusText.textContent="BACKEND ONLINE";
    } else {
      pgStatusDot.className   ="s-dot offline";
      pgStatusText.textContent="BACKEND OFFLINE — START SERVER ON :8001";
    }
  });
}


// ════════════════════════════════════════════════════════════════════════════
// URL SCAN
// ════════════════════════════════════════════════════════════════════════════

var _scanStartedAt = 0;
var _pollTimer     = null;

function startPolling() {
  clearInterval(_pollTimer);
  var attempts = 0;
  var maxAttempts = 60;

  _pollTimer = setInterval(function(){
    attempts++;

    chrome.storage.local.get(["lastScan"], function(data){
      if (data && data.lastScan) {
        var result = data.lastScan;
        var resultTs = Number(result.ts) || 0;

        if (resultTs >= _scanStartedAt) {
          clearInterval(_pollTimer); _pollTimer=null;
          chrome.storage.local.remove("scanInFlight");
          if (result.failed) {
            hideOverlay(false);
          } else {
            hideOverlay(true);
            renderUrlResult(result);
          }
          return;
        }
      }

      if (attempts >= maxAttempts) {
        clearInterval(_pollTimer); _pollTimer=null;
        chrome.storage.local.remove("scanInFlight");
        hideOverlay(false);
      }
    });
  }, 300);
}

pgScanBtn.addEventListener("click", function(){
  chrome.tabs.query({active:true,currentWindow:true},function(tabs){
    var url=(tabs&&tabs[0]&&tabs[0].url)||"";
    if (!url.startsWith("http")) {
      pgStatusText.textContent="CANNOT SCAN THIS PAGE TYPE";
      return;
    }

    _scanStartedAt = Date.now();

    chrome.storage.local.remove(["lastScan","scanInFlight"], function(){
      showOverlay(null, url);

      chrome.runtime.sendMessage({type:"SCAN_CURRENT_TAB"},function(resp){
        if (!resp||!resp.ok) {
          clearInterval(_pollTimer); _pollTimer=null;
          hideOverlay(false);
          return;
        }
        startPolling();
      });
    });
  });
});


// ════════════════════════════════════════════════════════════════════════════
// RESET BUTTON
// ════════════════════════════════════════════════════════════════════════════

pgResetBtn.addEventListener("click", doUrlReset);


// ════════════════════════════════════════════════════════════════════════════
// INIT — runs every time popup opens
// ════════════════════════════════════════════════════════════════════════════

buildGauge("u-");

checkBackend();

// Load history on open
chrome.storage.local.get(["scanHistory"], function(data) {
  renderHistory(data.scanHistory || []);
});

// On popup open: check if a result is already waiting in storage.
chrome.storage.local.get(["lastScan","scanInFlight"],function(data){
  var flight = data.scanInFlight;
  var result = data.lastScan;

  if (result && !flight) {
    renderUrlResult(result);
    return;
  }

  if (result && flight) {
    var rTs = Number(result.ts)||0;
    var fTs = Number(flight.startedAt)||0;
    if (rTs >= fTs) {
      chrome.storage.local.remove("scanInFlight");
      renderUrlResult(result);
      return;
    }
    _scanStartedAt = fTs;
    showOverlay(null, flight.url||"");
    startPolling();
    return;
  }

  if (flight && !result) {
    _scanStartedAt = Number(flight.startedAt)||0;
    showOverlay(null, flight.url||"");
    startPolling();
  }
});

setInterval(checkBackend, 30000);
