/* =============================================
   CodeML Analyzer: interactive front end
   Sections: theme, header typing effect, editor (highlight + inline findings),
   language and tabs, analyze, results (dashboard, problems...), chat, AI helpers.
   ============================================= */

let selectedLanguage = "Python";
let lastData = null;
let currentTab = "overview";
let bugFilter = "ALL";
const TAB_ORDER = ["overview", "bugs", "complexity", "security", "classifier", "history", "chat"];
const FILE_EXT = { "Python": "py", "JavaScript": "js", "Java": "java", "C++": "cpp", "SQL": "sql" };
const REDUCED_MOTION = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

// ---- THEME ----
function toggleTheme() {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("theme", next); } catch (e) { /* private mode: the theme just is not remembered */ }
}

// ---- TYPING EFFECT (header tagline) ----
(function () {
  const phrases = ["instant code analysis", "bugs underlined in your code", "security findings with CWE tags", "AI explanations with sources", "verified fixes"];
  const el = document.getElementById("typeTarget");
  if (!el) return;
  if (REDUCED_MOTION) { el.textContent = phrases[0]; return; }
  let pi = 0, ci = 0, deleting = false;
  function type() {
    const phrase = phrases[pi];
    if (!deleting) {
      el.textContent = phrase.slice(0, ++ci);
      if (ci === phrase.length) { deleting = true; setTimeout(type, 1800); return; }
    } else {
      el.textContent = phrase.slice(0, --ci);
      if (ci === 0) { deleting = false; pi = (pi + 1) % phrases.length; setTimeout(type, 300); return; }
    }
    setTimeout(type, deleting ? 35 : 65);
  }
  setTimeout(type, 800);
})();

// ---- EDITOR: syntax highlight, gutter, findings drawn on the code ----
const LINE_H = 22;
const codeInput = document.getElementById("codeInput");
const hlEl = document.getElementById("hl");
const gutterIn = document.getElementById("gutterIn");
const codeArea = document.getElementById("codeArea");
const editorEl = document.getElementById("editor");
const tipEl = document.getElementById("tip");
const edMeta = document.getElementById("edMeta");
const stalePill = document.getElementById("stalePill");

const word = s => new Set(s.split(/\s+/));
const KEYWORDS = {
  "Python": word("and as assert async await break class continue def del elif else except False finally for from global if import in is lambda None nonlocal not or pass raise return True try while with yield print"),
  "JavaScript": word("async await break case catch class const continue default delete do else export extends false finally for from function if import in instanceof let new null of return static super switch this throw true try typeof undefined var void while with yield"),
  "Java": word("abstract boolean break byte case catch char class const continue default do double else enum extends false final finally float for if implements import instanceof int interface long new null package private protected public return short static super switch this throw throws true try void volatile while String"),
  "C++": word("alignas auto bool break case catch char class const constexpr continue default delete do double else enum explicit extern false float for friend goto if include define inline int long namespace new nullptr operator private protected public return short signed sizeof static struct switch template this throw true try typedef typename union unsigned using virtual void volatile while std"),
  "SQL": word("select from where insert into values update set delete create table drop alter join inner left right outer on group by order having limit and or not null as distinct union like in is exists case when then else end primary key foreign references")
};
const COMMENT = { "Python": "#.*", "SQL": "--.*", "JavaScript": "\\/\\/.*", "Java": "\\/\\/.*", "C++": "\\/\\/.*|#\\s*\\w+" };
const tokenRes = {};
function tokenRe(lang) {
  if (!tokenRes[lang]) {
    tokenRes[lang] = new RegExp(
      "(" + (COMMENT[lang] || "#.*") + ")|(\"(?:\\\\.|[^\"\\\\])*\"?|'(?:\\\\.|[^'\\\\])*'?|`(?:\\\\.|[^`\\\\])*`?)|(\\b\\d[\\w.]*)|([A-Za-z_]\\w*)", "g");
  }
  return tokenRes[lang];
}

function highlight(text, lang) {
  const re = tokenRe(lang);
  re.lastIndex = 0;
  const kws = KEYWORDS[lang] || new Set();
  let out = "", last = 0, m;
  while ((m = re.exec(text)) !== null) {
    const s = m[0];
    out += escapeHtml(text.slice(last, m.index));
    if (m[1] !== undefined) out += `<span class="tk-c">${escapeHtml(s)}</span>`;
    else if (m[2] !== undefined) out += `<span class="tk-s">${escapeHtml(s)}</span>`;
    else if (m[3] !== undefined) out += `<span class="tk-n">${escapeHtml(s)}</span>`;
    else if (kws.has(lang === "SQL" ? s.toLowerCase() : s)) out += `<span class="tk-k">${escapeHtml(s)}</span>`;
    else if (text[m.index + s.length] === "(") out += `<span class="tk-f">${escapeHtml(s)}</span>`;
    else out += escapeHtml(s);
    last = m.index + s.length;
    if (s.length === 0) re.lastIndex++;
  }
  return out + escapeHtml(text.slice(last));
}

let marks = {};        // line number -> findings on that line
let jumpLine = 0;      // line to flash after a jump
let freshMarks = false;
const SEV_RANK = { HIGH: 3, MEDIUM: 2, LOW: 1 };
function topSeverity(bugs) {
  return bugs.reduce((best, b) => (SEV_RANK[b.severity] || 0) > (SEV_RANK[best] || 0) ? b.severity : best, "LOW");
}

function renderEditor() {
  const lines = codeInput.value.split("\n");
  const lang = selectedLanguage;
  let html = "", gut = "";
  for (let i = 0; i < lines.length; i++) {
    const n = i + 1, text = lines[i], found = marks[n];
    let cls = "ln", gcls = "gl", body;
    if (found) {
      const sev = topSeverity(found);
      const indent = text.match(/^\s*/)[0].length;
      cls += " sev-" + sev + (freshMarks ? " fresh" : "");
      gcls += " sev-" + sev + (freshMarks ? " fresh" : "");
      body = escapeHtml(text.slice(0, indent)) + `<span class="sq-${sev}">` + highlight(text.slice(indent), lang) + "</span>";
    } else {
      body = highlight(text, lang);
    }
    if (n === jumpLine) cls += " jump";
    html += `<div class="${cls}">${body}</div>`;
    gut += `<div class="${gcls}">${n}</div>`;
  }
  freshMarks = false;
  hlEl.innerHTML = html;
  gutterIn.innerHTML = gut;
  edMeta.textContent = lines.length + (lines.length === 1 ? " line" : " lines") + " · " + selectedLanguage;
  syncScroll();
}

function syncScroll() {
  hlEl.style.transform = `translate(${-codeInput.scrollLeft}px, ${-codeInput.scrollTop}px)`;
  gutterIn.style.transform = `translateY(${-codeInput.scrollTop}px)`;
}

let renderQueued = false;
function queueRender() {
  if (renderQueued) return;
  renderQueued = true;
  requestAnimationFrame(() => { renderQueued = false; renderEditor(); });
}

function setCode(text) {
  codeInput.value = text;
  renderEditor();
  markStale();
}

function markStale() { if (lastData) stalePill.hidden = false; }

codeInput.addEventListener("input", () => { queueRender(); markStale(); hideTip(); });
codeInput.addEventListener("scroll", syncScroll);
codeInput.addEventListener("keydown", e => {
  if (e.key === "Tab") {
    e.preventDefault();
    const s = codeInput.selectionStart;
    codeInput.setRangeText("    ", s, codeInput.selectionEnd, "end");
    queueRender(); markStale();
  }
});

function jumpToLine(n) {
  codeInput.scrollTop = Math.max(0, (n - 1) * LINE_H - codeInput.clientHeight / 3);
  jumpLine = n;
  renderEditor();
  setTimeout(() => { if (jumpLine === n) { jumpLine = 0; renderEditor(); } }, 1500);
}

// hover card on a marked line
let tipLine = 0, tipTimer = null;
function hideTip() { tipLine = 0; tipEl.hidden = true; }
function hideTipSoon() { clearTimeout(tipTimer); tipTimer = setTimeout(hideTip, 250); }
function showTip(n, x, lineTop) {
  clearTimeout(tipTimer);
  if (tipLine === n) return;
  tipLine = n;
  const items = marks[n].slice(0, 3).map(b => `
    <div class="tip-row">
      <span class="badge badge-${b.severity.toLowerCase()}">${escapeHtml(b.severity)}</span>
      <b>${escapeHtml(b.message)}</b> ${standardsTags(b)}
      ${b.fix ? `<p>${escapeHtml(b.fix)}</p>` : ""}
      <div class="tip-actions">
        <button class="tip-btn alt" data-act="details" data-line="${Number(b.line)}">Details</button>
        ${aiAvailable ? `<button class="tip-btn" data-act="explain" data-rule="${Number(b.rule_id)}" data-line="${Number(b.line)}">✦ Explain with AI</button>` : ""}
      </div>
    </div>`).join("");
  tipEl.innerHTML = items + (marks[n].length > 3 ? `<p>+${marks[n].length - 3} more in the Problems tab</p>` : "");
  tipEl.hidden = false;
  const w = codeArea.clientWidth, h = codeArea.clientHeight;
  tipEl.style.left = Math.max(8, Math.min(x - 30, w - tipEl.offsetWidth - 8)) + "px";
  const below = lineTop + LINE_H + 4;
  tipEl.style.top = (below + tipEl.offsetHeight > h ? Math.max(4, lineTop - tipEl.offsetHeight - 4) : below) + "px";
}
codeArea.addEventListener("mousemove", e => {
  if (!lastData || tipEl.contains(e.target)) { clearTimeout(tipTimer); return; }
  const rect = codeArea.getBoundingClientRect();
  const y = e.clientY - rect.top + codeInput.scrollTop - 10;
  const n = Math.floor(y / LINE_H) + 1;
  if (marks[n]) showTip(n, e.clientX - rect.left, (n - 1) * LINE_H + 10 - codeInput.scrollTop);
  else hideTipSoon();
});
codeArea.addEventListener("mouseleave", hideTipSoon);
tipEl.addEventListener("mouseenter", () => clearTimeout(tipTimer));
tipEl.addEventListener("click", e => {
  const btn = e.target.closest("button");
  if (!btn) return;
  const line = Number(btn.dataset.line);
  activateTab("bugs");
  if (btn.dataset.act === "explain") {
    explainWithAI(Number(btn.dataset.rule), line);
  } else {
    setTimeout(() => focusProblem(line), 60);
  }
  hideTip();
});

function focusProblem(line) {
  const card = document.querySelector(`.bug-card[data-line="${line}"]`);
  if (!card) return;
  card.scrollIntoView({ behavior: REDUCED_MOTION ? "auto" : "smooth", block: "center" });
  card.style.borderColor = "var(--acc)";
  setTimeout(() => { card.style.borderColor = ""; }, 1400);
}

// ---- LANGUAGE SELECT ----
function selectLang(btn) {
  document.querySelectorAll(".ltab").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  selectedLanguage = btn.textContent;
  document.getElementById("fileName").textContent = "code." + (FILE_EXT[selectedLanguage] || "txt");
  marks = {};
  renderEditor();
}

// ---- TABS ----
function moveInk() {
  const active = document.querySelector(".rtab.active"), ink = document.getElementById("tabInk");
  if (!active || !ink) return;
  ink.style.width = active.offsetWidth + "px";
  ink.style.transform = `translateX(${active.offsetLeft}px)`;
}

function switchTab(btn, tabName) {
  document.querySelectorAll(".rtab").forEach(t => t.classList.remove("active"));
  btn.classList.add("active");
  currentTab = tabName;
  moveInk();
  const chat = tabName === "chat";
  document.getElementById("chatPane").hidden = !chat;
  document.getElementById("resultBody").hidden = chat;
  if (chat) document.getElementById("chatInput").focus();
  else if (tabName === "history") renderHistory();
  else if (lastData) showTab(tabName);
}

function activateTab(name) {
  const btn = document.querySelectorAll(".rtab")[TAB_ORDER.indexOf(name)];
  if (btn) switchTab(btn, name);
}

window.addEventListener("resize", moveInk);
window.addEventListener("load", moveInk);

// ---- ANALYZE ----
async function analyzeCode() {
  const code = codeInput.value.trim();
  const resultBody = document.getElementById("resultBody");
  if (!code) {
    flash("Code editor is empty! Please paste your code first.");
    if (currentTab === "chat") activateTab("overview");
    resultBody.innerHTML = `
      <div class="empty-state">
        <div class="empty-spin-wrap" style="color:var(--red)">
          <svg class="empty-ring-outer" viewBox="0 0 100 100" width="100" height="100"><circle cx="50" cy="50" r="44" fill="none" stroke="currentColor" stroke-width="3.5" stroke-dasharray="80 197" stroke-linecap="round"/></svg>
          <span class="empty-icon">!</span>
        </div>
        <p class="empty-title c-red">No code found</p>
        <p class="empty-sub">Please paste your <b>${escapeHtml(selectedLanguage)}</b> code in the editor on the left, then click Analyze Code.</p>
      </div>`;
    return;
  }

  // Language mismatch detection
  const langPatterns = {
    "Python":     [/^def /m, /^class /m, /^import /m, /^from .* import/m, /print\(/, /:\s*$/m],
    "JavaScript": [/function\s+\w+/, /const |let |var /, /=>\s*{/, /console\.log/, /\.forEach\(/, /require\(/],
    "Java":       [/public (class|static|void)/, /System\.out\.print/, /new ArrayList/, /import java\./],
    "C++":        [/#include/, /using namespace/, /cout <</, /std::/, /int main\(/],
    "SQL":        [/SELECT .* FROM/i, /INSERT INTO/i, /CREATE TABLE/i, /UPDATE .* SET/i, /WHERE /i]
  };
  const scores = Object.entries(langPatterns).map(([lang, ps]) => [lang, ps.filter(p => p.test(code)).length]).sort((a, b) => b[1] - a[1]);
  const [detectedLang, detectedScore] = scores[0];
  if (detectedScore > 0 && detectedLang !== selectedLanguage) {
    if (currentTab === "chat") activateTab("overview");
    resultBody.innerHTML = `
      <div class="rcard" style="border-color:var(--red)">
        <div class="rcard-title c-red">Language mismatch detected</div>
        <p class="bug-msg" style="color:var(--ink)">You selected <b class="c-purple">${escapeHtml(selectedLanguage)}</b> but the code looks like <b class="c-red">${escapeHtml(detectedLang)}</b>.</p>
        <p class="bug-msg">Switch the language to <b>${escapeHtml(detectedLang)}</b> or paste the correct <b>${escapeHtml(selectedLanguage)}</b> code.</p>
        <div class="fix-actions"><button class="fix-btn" onclick="switchToDetected('${escapeHtml(detectedLang)}')">Switch to ${escapeHtml(detectedLang)} and analyze</button></div>
      </div>`;
    return;
  }

  const btn = document.getElementById("analyzeBtn");
  btn.classList.add("loading"); btn.disabled = true;
  editorEl.classList.add("scanning");
  if (currentTab !== "chat") {
    resultBody.innerHTML = `<div class="empty-state"><div class="spinner"></div><p class="empty-title">Analyzing your code...</p><p class="empty-sub">Running rules, taint analysis and the ML model</p></div>`;
  }

  try {
    const response = await fetch("/analyze", {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({
        code,
        language: selectedLanguage,
        run_bug:      document.getElementById("chkBug").checked,
        run_complex:  document.getElementById("chkComplex").checked,
        run_security: document.getElementById("chkSec").checked,
        run_ml:       document.getElementById("chkML").checked,
        save:         !!authUser && document.getElementById("chkSave").checked
      })
    });
    const data = await response.json();
    if (response.status === 401 && authUser) { setAuth(null, null); throw new Error("Your login expired. Please log in again."); }
    if (!response.ok) throw new Error(data.error || "Analysis failed.");
    lastData = data;
    lastFix = null;
    Object.keys(aiResults).forEach(k => delete aiResults[k]);
    marks = {};
    lastData.bugs.forEach(b => { (marks[b.line] = marks[b.line] || []).push(b); });
    freshMarks = true;
    stalePill.hidden = true;
    renderEditor();
    if (data.saved_id) flash("Saved to your history.");
    if (currentTab === "history") renderHistory();
    else if (currentTab !== "chat") showTab(currentTab);
  } catch (error) {
    if (currentTab !== "chat") resultBody.innerHTML = `<div class="rcard"><p class="c-red">Error: ${escapeHtml(error.message)}</p></div>`;
    else flash("Error: " + error.message);
  } finally {
    btn.classList.remove("loading"); btn.disabled = false;
    editorEl.classList.remove("scanning");
  }
}

function switchToDetected(lang) {
  document.querySelectorAll(".ltab").forEach(b => { if (b.textContent.trim() === lang) b.click(); });
  analyzeCode();
}

// ---- RESULTS ----
function countUp(root) {
  root.querySelectorAll("[data-count]").forEach(el => {
    const target = Number(el.dataset.count), suffix = el.dataset.suffix || "";
    if (REDUCED_MOTION || !isFinite(target)) { el.textContent = target + suffix; return; }
    const t0 = performance.now(), dur = 900;
    (function tick(now) {
      const p = Math.min(1, (now - t0) / dur), eased = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(target * eased) + suffix;
      if (p < 1) requestAnimationFrame(tick);
    })(t0);
  });
}

function animateIn(root) {
  requestAnimationFrame(() => requestAnimationFrame(() => {
    root.querySelectorAll("[data-dash]").forEach(c => { c.style.strokeDasharray = c.dataset.dash; });
    root.querySelectorAll("[data-w]").forEach(el => { el.style.width = el.dataset.w + "%"; });
    countUp(root);
  }));
}

function dashboard(d) {
  const bs = d.bug_summary, cl = d.classification;
  const modulesOff = d.health_score === null || d.health_score === undefined;
  const qs = modulesOff ? 0 : d.health_score;
  const qColor = qs >= 70 ? "var(--grn)" : qs >= 40 ? "var(--amb)" : "var(--red)";
  const qLabel = modulesOff ? "needs the Complexity module" : (qs >= 80 ? "Healthy" : qs >= 60 ? "Fair" : qs >= 40 ? "Needs improvement" : "Risky") + " · code quality " + d.complexity.quality_score;
  const secBugs = d.bugs.filter(b => b.category === "Security");
  const cweTypes = new Set(secBugs.map(b => b.cwe).filter(Boolean)).size;
  const trust = cl.expected_accuracy == null ? "no accuracy estimate" : `weak signal · ${cl.expected_accuracy}% on held-out data`;

  const kpis = `<div class="kpis">
    <div class="kpi" style="--i:0"><div class="kpi-ring">
      <svg class="ring" viewBox="0 0 36 36"><circle class="track" cx="18" cy="18" r="15.9"/><circle class="val" cx="18" cy="18" r="15.9" pathLength="100" stroke="${qColor}" style="stroke-dasharray:0 100" data-dash="${qs} ${100 - qs}"/></svg>
      <div><small title="Code quality minus points for findings: HIGH 12, MEDIUM 5, LOW 1">Health score</small><div class="big" style="color:${qColor}" data-count="${qs}">0</div><div class="sub">${qLabel}</div></div></div></div>
    <div class="kpi" style="--i:1"><small>High severity</small><div class="big" style="color:var(--red)" data-count="${bs.high}">0</div><div class="sub">${bs.high ? "fix these first" : "none found"}</div></div>
    <div class="kpi" style="--i:2"><small>Security findings</small><div class="big" data-count="${secBugs.length}">0</div><div class="sub">${cweTypes} CWE type${cweTypes === 1 ? "" : "s"}</div></div>
    <div class="kpi" style="--i:3"><small>ML hint</small><div class="big" style="font-size:20px;margin:4px 0;color:${verdictColor(cl.verdict)}">${escapeHtml(cl.verdict)}</div><div class="sub">${escapeHtml(trust)}</div></div>
  </div>`;

  let off = 0;
  const segs = [["High", bs.high, "var(--red)"], ["Medium", bs.medium, "var(--amb)"], ["Low", bs.low, "var(--grn)"]];
  const circles = bs.total ? segs.filter(s => s[1] > 0).map(([, v, c]) => {
    const len = v / bs.total * 100;
    const html = `<circle cx="21" cy="21" r="15.9" stroke="${c}" pathLength="100" style="stroke-dasharray:0 100" data-dash="${len} ${100 - len}" stroke-dashoffset="${-off}"/>`;
    off += len; return html;
  }).join("") : "";
  const donut = `<div class="rcard" style="--i:4"><div class="rcard-title c-purple">Findings by severity</div><div class="dash-row">
    <div class="donut-wrap"><svg class="donut" viewBox="0 0 42 42"><circle cx="21" cy="21" r="15.9" stroke="var(--line)"/>${circles}</svg>
      <div class="donut-mid"><div>${bs.total}<small>findings</small></div></div></div>
    <div class="legend">${segs.map(([n, v, c]) => `<div><span><i style="background:${c}"></i>${n}</span><b>${v}</b></div>`).join("")}</div></div></div>`;

  const groups = {};
  d.bugs.forEach(b => { const k = b.owasp ? b.owasp.replace(/^A(\d+):\d{4} /, "A$1 ") : b.category; groups[k] = (groups[k] || 0) + 1; });
  const rows = Object.entries(groups).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const maxv = rows.length ? rows[0][1] : 1;
  const bars = rows.length ? rows.map(([k, v]) => `<div class="hbar"><span class="name" title="${escapeHtml(k)}">${escapeHtml(k)}</span><div class="track"><div class="fill" data-w="${Math.round(v / maxv * 100)}"></div></div><b>${v}</b></div>`).join("")
    : `<p class="bug-msg">Nothing to group.</p>`;
  const owasp = `<div class="rcard" style="--i:5"><div class="rcard-title c-purple">By OWASP category / type</div>${bars}</div>`;

  const c = d.complexity;
  const spots = (c.hotspots || []).slice(0, 4);
  const maxCog = Math.max(1, ...spots.map(h => h.cognitive));
  const hot = spots.length ? `<div class="rcard" style="--i:6"><div class="rcard-title c-purple">Hardest functions to read</div>${
    spots.map(h => `<div class="hbar"><span class="name" title="${escapeHtml(h.name)}">${escapeHtml(h.name)}()</span><div class="track"><div class="fill" data-w="${Math.round(h.cognitive / maxCog * 100)}"></div></div><b>${h.cognitive}</b></div>`).join("")}</div>` : "";

  const facts = `<div class="rcard" style="--i:7"><div class="rcard-title c-purple">Code facts · ${escapeHtml(d.language)}</div><div class="facts">
    <div><b>${c.total_lines}</b><small>lines</small></div><div><b>${c.function_count}</b><small>functions</small></div>
    <div><b>${c.class_count}</b><small>classes</small></div><div><b>${c.max_nesting}</b><small>max nesting</small></div></div>
    <div class="mrow" style="margin-top:8px"><span class="mlabel">Time / space complexity</span><span class="mvalue">${escapeHtml(String(c.time_complexity))} / ${escapeHtml(String(c.space_complexity))}</span></div></div>`;
  return kpis + donut + owasp + hot + facts;
}

function bugCard(bug, i) {
  const bc = bug.severity === "HIGH" ? "badge-high" : bug.severity === "MEDIUM" ? "badge-medium" : "badge-low";
  return `<div class="rcard bug-card" data-line="${Number(bug.line)}" style="--i:${Math.min(i, 10)}" title="Click to jump to this line in the editor">
    <div style="display:flex;align-items:center;flex-wrap:wrap;gap:6px;margin-bottom:4px">
      <span class="badge ${bc}">${escapeHtml(bug.severity)}</span>
      <span class="bug-meta">Line ${Number(bug.line)} · ${escapeHtml(bug.category)}</span>
      ${standardsTags(bug)}
    </div>
    <p class="bug-msg" style="color:var(--ink)">${escapeHtml(bug.message)}</p>
    <code class="bug-code">${escapeHtml(bug.code)}</code>
    ${bug.fix ? `<p class="fix-line">Fix: ${escapeHtml(bug.fix)}</p>` : ""}
    ${aiExplainBlock(bug)}
  </div>`;
}

function setBugFilter(f) { bugFilter = f; showTab("bugs"); }

function showTab(tabName) {
  const resultBody = document.getElementById("resultBody");
  if (!lastData || tabName === "chat") return;
  const d = lastData;

  const skipMap = {
    bugs:       !document.getElementById("chkBug").checked,
    security:   !document.getElementById("chkSec").checked,
    complexity: !document.getElementById("chkComplex").checked,
    classifier: !document.getElementById("chkML").checked
  };
  if (skipMap[tabName]) {
    resultBody.innerHTML = `<div class="rcard" style="text-align:center;padding:30px">
      <p style="font-size:14px;color:var(--mid);margin:0 0 8px">This module was disabled</p>
      <p class="bug-msg">Enable the checkbox and click Analyze Code again to see results.</p></div>`;
    return;
  }

  if (tabName === "overview") {
    resultBody.innerHTML = dashboard(d);
    animateIn(resultBody);

  } else if (tabName === "bugs") {
    const bugs = d.bugs;
    if (bugs.length === 0) {
      resultBody.innerHTML = `<div class="rcard"><div class="rcard-title c-green">Problems</div><p style="color:var(--grn);font-size:14px;text-align:center;padding:20px">No problems detected!</p></div>`;
      return;
    }
    const shown = bugFilter === "ALL" ? bugs : bugs.filter(b => b.severity === bugFilter);
    const chip = (key, label, n) => `<button class="chip-btn ${bugFilter === key ? "on" : ""}" onclick="setBugFilter('${key}')">${label} ${n}</button>`;
    let html = `<div class="filters">${chip("ALL", "All", bugs.length)}${chip("HIGH", "High", d.bug_summary.high)}${chip("MEDIUM", "Medium", d.bug_summary.medium)}${chip("LOW", "Low", d.bug_summary.low)}</div>`;
    html += autoFixCard() + aiNoticeCard();
    html += shown.length ? shown.map(bugCard).join("") : `<p class="bug-msg" style="text-align:center;padding:16px">No ${bugFilter.toLowerCase()} severity problems.</p>`;
    resultBody.innerHTML = html;

  } else if (tabName === "security") {
    const secBugs = d.bugs.filter(b => b.category === "Security");
    if (secBugs.length === 0) {
      resultBody.innerHTML = `<div class="rcard"><div class="rcard-title c-green">Security scan</div><p style="color:var(--grn);font-size:14px;text-align:center;padding:20px">No security issues found!</p></div>`;
      return;
    }
    resultBody.innerHTML = `<div class="rcard"><div class="rcard-title c-red">Security issues · ${secBugs.length} found</div><p class="bug-msg" style="margin:0">Pattern and data-flow checks, not a full audit. Each issue carries its CWE and OWASP label.</p></div>`
      + aiNoticeCard() + secBugs.map(bugCard).join("");


  } else if (tabName === "complexity") {
    const c = d.complexity;
    resultBody.innerHTML = `
      <div class="rcard" style="animation-delay:0s">
        <div class="rcard-title c-cyan">Complexity Analysis</div>
        <div class="mrow"><span class="mlabel">Time Complexity</span><span class="mvalue c-cyan">${c.time_complexity}</span></div>
        <div class="mrow"><span class="mlabel">Space Complexity</span><span class="mvalue c-purple">${c.space_complexity}</span></div>
        <div class="mrow"><span class="mlabel">Loop Count</span><span class="mvalue">${c.loop_count}</span></div>
        <div class="mrow"><span class="mlabel">Conditions</span><span class="mvalue">${c.condition_count}</span></div>
        <div class="mrow"><span class="mlabel">Max Nesting</span><span class="mvalue">${c.max_nesting} levels</span></div>
        <div class="mrow"><span class="mlabel">Recursive Calls</span><span class="mvalue">${c.recursive_calls}</span></div>
        <div class="mrow"><span class="mlabel">Data Structures Used</span><span class="mvalue">${c.data_structures_used}</span></div>
        <div class="mrow"><span class="mlabel">Complexity Score</span><span class="mvalue c-yellow">${c.complexity_score}</span></div>
      </div>
      <div class="rcard" style="animation-delay:0.05s">
        <div class="rcard-title c-blue">Code Metrics</div>
        <div class="mrow"><span class="mlabel">Total Lines</span><span class="mvalue">${c.total_lines}</span></div>
        <div class="mrow"><span class="mlabel">Comment Lines</span><span class="mvalue">${c.comment_lines}</span></div>
        <div class="mrow"><span class="mlabel">Functions</span><span class="mvalue">${c.function_count}</span></div>
        <div class="mrow"><span class="mlabel">Classes</span><span class="mvalue">${c.class_count}</span></div>
      </div>
      ${standardMetricsCard(c)}`;


  } else if (tabName === "classifier") {
    const cl = d.classification;
    const mainColor = verdictColor(cl.verdict);
    const icon = cl.verdict === "Likely Safe" ? "✓" : (cl.verdict === "N/A" ? "–" : "⚠");
    const trust = cl.expected_accuracy == null ? "n/a" : `${cl.expected_accuracy}% (balanced accuracy on held-out data)`;
    resultBody.innerHTML = `
      <div class="rcard" style="animation-delay:0s">
        <div class="rcard-title c-purple">ML Vulnerability Hint</div>
        <div style="text-align:center;padding:12px 0 6px">
          <div style="font-size:36px;font-weight:700;font-family:var(--mono);color:${mainColor};margin-bottom:4px">${icon}</div>
          <div style="font-size:20px;font-weight:700;color:${mainColor}">${escapeHtml(cl.verdict)}</div>
        </div>
        <div class="mrow"><span class="mlabel">Confidence</span><span class="mvalue">${cl.confidence}%</span></div>
        <div class="mrow"><span class="mlabel">Vulnerability risk</span><span class="mvalue c-red">${cl.risk_score}%</span></div>
        <div class="mrow"><span class="mlabel">How far to trust it</span><span class="mvalue">${trust}</span></div>
        <div class="pbar-wrap" style="margin-top:10px">
          <div class="pbar-fill" style="width:${cl.risk_score}%;background:linear-gradient(90deg,#34d399,${mainColor})"></div>
        </div>
        <p style="margin-top:12px;font-size:11px;color:var(--text-dim);text-align:center">${escapeHtml(cl.note || "")}</p>
        <p style="margin-top:6px;font-size:10px;color:var(--text-dim);text-align:center">
          Model: character n-gram TF-IDF + logistic regression, one per language, trained on independent vulnerability datasets. The rules and taint analysis remain the main detectors.
        </p>
      </div>`;
  }
}

// ---- CHAT ----
function sendChat() {
  const input = document.getElementById("chatInput");
  const question = input.value.trim();
  if (!question) return;

  addBubble(escapeHtml(question), "user");
  input.value = "";

  if (!lastData) {
    addBubble("Please analyze your code first! Paste your code on the left and click <b>Analyze Code</b>, then I can answer your questions.", "ai");
    return;
  }
  if (aiChatOn()) { askGemini(question); return; }
  const dots = addTyping();
  setTimeout(() => { dots.remove(); ruleBasedReply(question); }, REDUCED_MOTION ? 0 : 450);
}

function askChip(question) {
  document.getElementById("chatInput").value = question;
  sendChat();
}

function addTyping() {
  const chat = document.getElementById("chatMessages");
  const div = document.createElement("div");
  div.className = "bubble ai";
  div.innerHTML = `<div class="bubble-avatar">AI</div><div class="bubble-content"><span class="typing"><i></i><i></i><i></i></span></div>`;
  chat.appendChild(div);
  chat.scrollTop = chat.scrollHeight;
  return div;
}

// Types an AI reply into a bubble with textContent (never markup), a few characters at a time.
function typeInto(el, text) {
  return new Promise(resolve => {
    const chat = document.getElementById("chatMessages");
    if (REDUCED_MOTION || text.length > 1500) { el.textContent = text; chat.scrollTop = chat.scrollHeight; resolve(); return; }
    let i = 0;
    el.textContent = "";
    const timer = setInterval(() => {
      i = Math.min(text.length, i + 4);
      el.textContent = text.slice(0, i);
      chat.scrollTop = chat.scrollHeight;
      if (i >= text.length) { clearInterval(timer); resolve(); }
    }, 12);
  });
}

function updateChatNote() {
  const note = document.getElementById("chatNote");
  note.textContent = aiChatOn()
    ? "Gemini AI is on: your code, the analysis and your question are sent to Google. It can be wrong, so check what it says."
    : "Rule-based helper by default: answers come from your analysis results, not from an AI model.";
}
document.getElementById("aiChatBox").addEventListener("change", updateChatNote);

function ruleBasedReply(question) {
  const q = question.toLowerCase();
  const d = lastData;
  const c = d.complexity;
  const bugs = d.bugs;
  const qs = (d.health_score ?? c.quality_score);

  // OPTIMIZE / IMPROVE
  if (q.includes("optim") || q.includes("improve") || q.includes("better") || q.includes("enhance") || q.includes("suggest") || q.includes("tip") || q.includes("help") || q.includes("fix") || q.includes("how")) {
    let tips = [];

    if (c.max_nesting > 3)
      tips.push("<b>Reduce deep nesting</b> — your max nesting depth is " + c.max_nesting + " levels. Anything beyond 3 makes code hard to read. Use early returns or extract helper functions.");

    if (c.loop_count > 3)
      tips.push("<b>Optimize your loops</b> — " + c.loop_count + " loops detected. Nested loops increase time complexity. Try list comprehensions or built-in functions like <code>map()</code> and <code>filter()</code>.");

    if (c.comment_lines === 0)
      tips.push("<b>Add comments</b> — there are no comments in your code! Write a brief description above each function explaining what it does. This greatly improves readability.");

    if (c.function_count === 0 && c.code_lines > 10)
      tips.push("<b>Break code into functions</b> — all your code is in one block. Separate concerns into named functions like <code>calculate()</code>, <code>display()</code>, <code>validate()</code>.");

    if (bugs.filter(b => b.severity === "HIGH").length > 0)
      tips.push("<b>Fix high severity bugs first</b> — " + bugs.filter(b => b.severity === "HIGH").length + " critical issue(s) found. Check the Bugs tab and resolve them immediately.");

    if (bugs.filter(b => b.category === "Best Practice").length > 0)
      tips.push("<b>Follow best practices</b> — for example, use <code>is None</code> instead of <code>== None</code>, and use variables directly instead of comparing to <code>True</code>.");

    if (c.function_count > 0 && c.comment_lines < c.function_count)
      tips.push("<b>Add docstrings</b> — add a docstring inside each function. Example: <code>\"\"\"Sorts the input list in ascending order.\"\"\"</code>");

    if (qs >= 80)
      tips.push("<b>Code is already quite good!</b> Score: " + qs + "/100. Focus on improving comments and error handling to reach a perfect score.");

    if (tips.length === 0)
      tips.push("<b>Great job! Code looks clean.</b> Score: " + qs + "/100 — no major issues found. Consider writing unit tests as the next step!");

    addBubble("<b>Here are ways to improve your code:</b><br><br>" + tips.join("<br><br>"), "ai");

  // BUGS
  } else if (q.includes("bug") || q.includes("error") || q.includes("issue") || q.includes("problem") || q.includes("wrong")) {
    if (bugs.length === 0) {
      addBubble("No bugs found! Your code appears to be bug-free. High: 0, Medium: 0, Low: 0. Excellent work!", "ai");
    } else {
      const highBugs = bugs.filter(b => b.severity === "HIGH");
      const medBugs  = bugs.filter(b => b.severity === "MEDIUM");
      let reply = `<b>${bugs.length} issue(s) detected:</b> ${d.bug_summary.high} High &nbsp; ${d.bug_summary.medium} Medium &nbsp; ${d.bug_summary.low} Low<br><br>`;
      if (highBugs.length > 0) {
        reply += "<b>Fix these first (HIGH priority):</b><br>";
        highBugs.slice(0, 2).forEach(b => { reply += `• Line ${b.line}: ${escapeHtml(b.message)}<br>`; });
      }
      if (medBugs.length > 0) {
        reply += "<br><b>Medium priority:</b><br>";
        medBugs.slice(0, 2).forEach(b => { reply += `• Line ${b.line}: ${escapeHtml(b.message)}<br>`; });
      }
      reply += "<br>Visit the <b>Bugs tab</b> for full details.";
      addBubble(reply, "ai");
    }

  // COMPLEXITY
  } else if (q.includes("complex") || q.includes("time") || q.includes("loop") || q.includes("nesting") || q.includes("slow") || q.includes("fast") || q.includes("performance")) {
    let reply = `<b>Complexity Report:</b><br><br>`;
    reply += `Time Complexity: <b>${c.time_complexity}</b><br>`;
    reply += `Space Complexity: <b>${c.space_complexity}</b><br>`;
    reply += `Loops: ${c.loop_count} &nbsp; | &nbsp; Conditions: ${c.condition_count}<br>`;
    reply += `Max Nesting Depth: ${c.max_nesting} levels<br><br>`;
    if (c.max_nesting > 4)
      reply += "Nesting is very deep! Each extra nesting level adds O(n) overhead. Refactor using helper functions to bring it under 3 levels.<br>";
    else if (c.loop_count >= 2)
      reply += "Multiple loops detected — check for any nested loops causing O(n²) complexity. Using a dictionary or set can often bring this down to O(n).<br>";
    else
      reply += "Complexity looks good! Code appears to be efficient.<br>";
    addBubble(reply, "ai");

  // SECURITY
  } else if (q.includes("security") || q.includes("safe") || q.includes("secure") || q.includes("vulnerable") || q.includes("password") || q.includes("hack")) {
    const secBugs = bugs.filter(b => b.category === "Security");
    if (secBugs.length === 0) {
      addBubble("<b>No security rules were triggered.</b> This is pattern matching, not a full security audit, so it cannot prove the code is safe.", "ai");
    } else {
      let reply = `<b>${secBugs.length} security issue(s) found — these must be fixed:</b><br><br>`;
      secBugs.forEach(b => { reply += `Line ${b.line}: ${escapeHtml(b.message)}<br>`; });
      reply += "<br><b>General security tips:</b><br>• Never store passwords in source code — use environment variables or a <code>.env</code> file<br>• Avoid <code>eval()</code> and <code>exec()</code> — they open the door to code injection attacks<br>• Avoid <code>import *</code> — always use specific imports";
      addBubble(reply, "ai");
    }

  // QUALITY / SCORE
  } else if (q.includes("quality") || q.includes("score") || q.includes("rating") || q.includes("marks") || q.includes("grade") || q.includes("good") || q.includes("bad")) {
    const grade = qs >= 80 ? "A — Excellent!" : qs >= 60 ? "B — Good, needs a bit more polish" : qs >= 40 ? "C — Average, several improvements required" : "D — Needs significant work";
    addBubble(`<b>Code Quality Report:</b><br><br>Quality Score: <b>${qs}/100</b><br>Grade: <b>${grade}</b><br>ML vulnerability hint: <b>${escapeHtml(d.classification.verdict)}</b> (${d.classification.confidence}% confidence)<br><br>${qs < 60 ? "Try asking me <i>'how to improve'</i> for detailed, actionable suggestions!" : "Looking great! A few more refinements and it will be excellent."}`, "ai");

  // EXPLAIN CODE
  } else if (q.includes("explain") || q.includes("what does") || q.includes("describe") || q.includes("overview") || q.includes("summary")) {
    addBubble(`<b>Code Overview:</b><br><br>${c.total_lines} total lines<br>${c.function_count} function(s) defined<br>${c.class_count} class(es) found<br>Time complexity: ${c.time_complexity}<br>${bugs.length} potential issue(s) detected<br><br>Code is ${d.classification.verdict === "Likely Vulnerable" ? "flagged by the ML hint as resembling vulnerable code: check the Security findings" : "not flagged by the ML hint (it is only a hint: check the Bugs tab too)"}`, "ai");

  // FUNCTIONS / CLASSES
  } else if (q.includes("function") || q.includes("def") || q.includes("method") || q.includes("class") || q.includes("structure")) {
    let reply = `<b>Code Structure:</b><br><br>Functions: <b>${c.function_count}</b><br>Classes: <b>${c.class_count}</b><br>`;
    if (c.function_count === 0 && c.code_lines > 8)
      reply += "<br><b>Tip:</b> Consider breaking your code into functions. This improves reusability and readability — one function, one responsibility is the golden rule.";
    else if (c.function_count > 0)
      reply += "<br>Good — you are using functions! Make sure each function name clearly describes what it does.";
    addBubble(reply, "ai");

  // HELLO
  } else if (/\b(hi|hello|hey)\b/.test(q)) {
    addBubble("Hi! I answer questions about your analysis results (rule-based, not an AI model). You can ask me:<br><br>• <b>'How do I optimize my code?'</b><br>• <b>'What bugs were found?'</b><br>• <b>'Is my code secure?'</b><br>• <b>'What is my quality score?'</b><br>• <b>'Explain my code'</b>", "ai");

  // DEFAULT
  } else {
    const tips = [];
    if (d.bug_summary.high > 0) tips.push(`fix ${d.bug_summary.high} high-severity bug(s)`);
    if (c.max_nesting > 3) tips.push("reduce nesting depth");
    if (c.comment_lines === 0) tips.push("add comments");
    if (c.function_count === 0) tips.push("use functions");

    addBubble(`Here is a quick summary of your code:<br><br>Score: <b>${qs}/100</b> &nbsp;|&nbsp; Bugs: <b>${bugs.length}</b> &nbsp;|&nbsp; ML hint: <b>${escapeHtml(d.classification.verdict)}</b><br><br>${tips.length > 0 ? "Recommended actions: " + tips.join(", ") + "." : "Code looks clean overall!"}<br><br>Try asking: <i>'how to optimize'</i>, <i>'what bugs'</i>, <i>'security check'</i>, or <i>'explain my code'</i>`, "ai");
  }
}

// Plain-text bubble for AI replies: built with textContent, so nothing the model says can become markup.
function addTextBubble(text, type) {
  const chat = document.getElementById("chatMessages");
  const div = document.createElement("div");
  div.className = `bubble ${type}`;
  const avatar = document.createElement("div");
  avatar.className = "bubble-avatar";
  avatar.textContent = type === "ai" ? "AI" : "U";
  const content = document.createElement("div");
  content.className = "bubble-content plain";
  content.textContent = text;
  div.appendChild(avatar); div.appendChild(content);
  chat.appendChild(div);
  chat.scrollTop = chat.scrollHeight;
  return content;
}

function addBubble(text, type) {
  const chat = document.getElementById("chatMessages");
  const div = document.createElement("div");
  div.className = `bubble ${type}`;
  div.innerHTML = `
    <div class="bubble-avatar">${type === "ai" ? "AI" : "U"}</div>
    <div class="bubble-content">${text}</div>`;
  chat.appendChild(div);
  chat.scrollTop = chat.scrollHeight;
}

// CWE and OWASP labels on a finding (only security rules have them)
function standardsTags(bug) {
  const tag = (t) => `<span class="bug-meta" style="border:1px solid rgba(148,163,184,0.4);border-radius:4px;padding:0 5px">${escapeHtml(t)}</span>`;
  return (bug.cwe ? tag(bug.cwe) : "") + (bug.owasp ? tag("OWASP " + bug.owasp) : "");
}

function standardMetricsCard(c) {
  if (c.cyclomatic === null || c.cyclomatic === undefined) {
    return `<div class="rcard"><div class="rcard-title c-purple">Standard Metrics</div>
      <p class="bug-msg">Not available: the code does not parse, or the language has no functions to measure.</p></div>`;
  }
  const rank = c.maintainability_rank ? ` (${escapeHtml(c.maintainability_rank)})` : "";
  const mi = c.maintainability_index === null ? "n/a" : c.maintainability_index + rank;
  const spots = (c.hotspots || []).map(h =>
    `<div class="mrow"><span class="mlabel">${escapeHtml(h.name)}() line ${h.line}</span><span class="mvalue">cyclomatic ${h.cyclomatic} · cognitive ${h.cognitive}</span></div>`).join("");
  return `<div class="rcard"><div class="rcard-title c-purple">Standard Metrics</div>
    <div class="mrow"><span class="mlabel">Cyclomatic (whole file)</span><span class="mvalue">${c.cyclomatic}</span></div>
    <div class="mrow"><span class="mlabel">Worst function cyclomatic</span><span class="mvalue">${c.max_function_cyclomatic}</span></div>
    <div class="mrow"><span class="mlabel">Cognitive (sum of functions)</span><span class="mvalue">${c.cognitive}</span></div>
    <div class="mrow"><span class="mlabel">Worst function cognitive</span><span class="mvalue">${c.max_function_cognitive}</span></div>
    <div class="mrow"><span class="mlabel">Maintainability index</span><span class="mvalue">${mi}</span></div>
    ${spots ? `<div class="rcard-title c-cyan" style="margin-top:10px">Hardest functions to read</div>${spots}` : ""}
  </div>`;
}

function verdictColor(v) {
  return v === "Likely Safe" ? "#34d399" : (v === "N/A" ? "#7e93ad" : "#f87171");
}

let lastFix = null;
let fixBusy = false;

function renderDiff(diff) {
  return diff.split("\n").map(line => {
    let cls = "diff-ctx";
    if (line.startsWith("+++") || line.startsWith("---")) cls = "diff-file";
    else if (line.startsWith("@@")) cls = "diff-hunk";
    else if (line.startsWith("+")) cls = "diff-add";
    else if (line.startsWith("-")) cls = "diff-del";
    return `<span class="${cls}">${escapeHtml(line) || " "}</span>`;
  }).join("\n");
}

function autoFixCard() {
  if (selectedLanguage !== "Python") {
    return `<div class="rcard"><div class="rcard-title c-green">Auto-fix</div>
      <p class="bug-msg">Auto-fix is available for Python only.</p></div>`;
  }
  let body = "";
  if (fixBusy) {
    body = `<p class="bug-msg">Fixing...</p>`;
  } else if (!lastFix) {
    body = `<p class="bug-msg">Safe fixes are applied one at a time and each is re-checked, so the result still parses and never adds new high-severity findings.</p>
      <button class="fix-btn" onclick="runAutoFix()">Auto-fix my code</button>`;
  } else if (lastFix.error) {
    body = `<p class="bug-msg c-red">${escapeHtml(lastFix.error)}</p>
      <button class="fix-btn" onclick="runAutoFix()">Try again</button>`;
  } else if (!lastFix.applied || lastFix.applied.length === 0) {
    body = `<p class="bug-msg">Nothing could be fixed automatically. ${lastFix.remaining || 0} finding(s) need a manual fix.</p>`;
  } else {
    const items = lastFix.applied.map(a =>
      `<div class="mrow"><span class="mlabel">Line ${a.line} (rule ${a.rule_id})</span><span class="mvalue fix-desc">${escapeHtml(a.description)}</span></div>`).join("");
    body = `<p class="bug-msg">${lastFix.applied.length} fix(es) applied, ${lastFix.remaining} finding(s) left for you.</p>
      ${items}
      <pre class="diff-box">${renderDiff(lastFix.diff || "")}</pre>
      <div class="fix-actions">
        <button class="fix-btn" onclick="applyFixToEditor()">Apply to editor</button>
        <button class="fix-btn fix-btn-alt" onclick="copyFixedCode()">Copy fixed code</button>
      </div>`;
  }
  return `<div class="rcard" id="autoFixCard"><div class="rcard-title c-green">Auto-fix</div>${body}</div>`;
}

async function runAutoFix() {
  const code = codeInput.value;
  if (!code.trim() || fixBusy) return;
  fixBusy = true; showTab("bugs");
  try {
    const r = await fetch("/fix", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, language: selectedLanguage })
    });
    const data = await r.json();
    lastFix = r.ok ? data : { error: data.error || "Auto-fix failed." };
  } catch (e) {
    lastFix = { error: "Could not reach the server." };
  }
  fixBusy = false; showTab("bugs");
}

function applyFixToEditor() {
  if (!lastFix || !lastFix.fixed_code) return;
  setCode(lastFix.fixed_code);
  lastFix = null;
  flash("Fixed code applied. Click Analyze Code to re-check it.");
}

function copyFixedCode() {
  if (!lastFix || !lastFix.fixed_code) return;
  const done = () => flash("Fixed code copied.");
  if (navigator.clipboard) navigator.clipboard.writeText(lastFix.fixed_code).then(done, () => flash("Copy failed."));
  else flash("Copy is not supported in this browser.");
}

function escapeHtml(s) {
  return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

function flash(msg) {
  const existing = document.querySelector(".flash-msg");
  if (existing) existing.remove();
  const el = document.createElement("div");
  el.className = "flash-msg";
  el.textContent = msg;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 2600);
}

document.getElementById("chatInput").addEventListener("keypress", e => {
  if (e.key === "Enter") sendChat();
});


// ---- AI EXPLANATION (optional; only shown when the server has an AI key) ----
let aiAvailable = false;
let aiConsent = false;
const aiResults = {};   // "rule:line" -> {state, data|error}

fetch("/ai-status").then(r => r.json()).then(d => {
  aiAvailable = !!d.available;
  const box = document.getElementById("aiChatToggle");
  if (box) box.style.display = aiAvailable ? "inline-flex" : "none";
  if (lastData) showTab(currentTab);
}).catch(() => {});

function aiKey(bug) { return bug.rule_id + ":" + bug.line; }

function aiNoticeCard() {
  if (!aiAvailable) return "";
  return `<div class="rcard"><div class="rcard-title c-purple">AI explanations</div>
    <p class="bug-msg">"Explain with AI" sends the flagged line and a few lines around it to Google's Gemini service. Do not use it on code you are not allowed to share. On the free Gemini tier, Google may use what you send to improve its products.</p>
    <label class="opt-check" style="margin-top:8px"><input type="checkbox" id="aiConsentBox" ${aiConsent ? "checked" : ""} onchange="aiConsent=this.checked"/><span class="checkmark"></span>I understand and agree</label></div>`;
}

function aiExplainBlock(bug) {
  if (!aiAvailable) return "";
  const key = aiKey(bug);
  const r = aiResults[key];
  let inner = "";
  if (!r) {
    inner = `<button class="fix-btn fix-btn-alt" onclick="explainWithAI(${Number(bug.rule_id)}, ${Number(bug.line)})">Explain with AI</button>`;
  } else if (r.state === "loading") {
    inner = `<p class="bug-msg">Asking the AI...</p>`;
  } else if (r.state === "error") {
    inner = `<p class="bug-msg c-red">${escapeHtml(r.error)}</p>
      <button class="fix-btn fix-btn-alt" onclick="explainWithAI(${Number(bug.rule_id)}, ${Number(bug.line)})">Try again</button>`;
  } else {
    const d = r.data;
    const sources = (d.sources || []).map(id => escapeHtml(id + (d.source_titles && d.source_titles[id] ? " - " + d.source_titles[id] : ""))).join("<br>");
    inner = `<div class="ai-box">
      <div class="ai-label">AI explanation (generated text, check before trusting it)</div>
      <p class="bug-msg">${escapeHtml(d.explanation)}</p>
      <div class="ai-label">Example of an attack</div>
      <pre class="diff-box">${escapeHtml(d.attack_example)}</pre>
      <div class="ai-label">Safer version</div>
      <pre class="diff-box">${escapeHtml(d.safer_code)}</pre>
      <div class="ai-label">Sources</div><p class="bug-msg">${sources}</p></div>`;
  }
  return `<div style="margin-top:8px">${inner}</div>`;
}

async function explainWithAI(ruleId, line) {
  if (!aiConsent) { flash("Tick the box in the AI explanations card first."); return; }
  const code = codeInput.value;
  if (!code.trim()) return;
  const key = ruleId + ":" + line;
  aiResults[key] = { state: "loading" };
  showTab(currentTab);
  try {
    const resp = await fetch("/explain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, language: selectedLanguage, rule_id: ruleId, line, consent: true })
    });
    const data = await resp.json();
    aiResults[key] = resp.ok ? { state: "done", data } : { state: "error", error: data.error || "The AI explanation failed." };
  } catch (e) {
    aiResults[key] = { state: "error", error: "Could not reach the server." };
  }
  showTab(currentTab);
}


// ---- AI CHAT (optional; falls back to the rule-based helper) ----
const chatHistory = [];   // [{role, text}], kept only in this page

function aiChatOn() {
  const box = document.getElementById("aiChatBox");
  return aiAvailable && box && box.checked;
}

async function askGemini(question) {
  const content = addTextBubble("", "ai");
  content.innerHTML = '<span class="typing"><i></i><i></i><i></i></span>';
  try {
    const resp = await fetch("/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        code: codeInput.value, language: selectedLanguage, message: question,
        history: chatHistory.slice(-6), consent: true
      })
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "The AI chat failed.");
    let text = data.answer;
    if (data.sources && data.sources.length) {
      text += "\n\nSources: " + data.sources.map(id => id + (data.source_titles && data.source_titles[id] ? " (" + data.source_titles[id] + ")" : "")).join("; ");
    }
    await typeInto(content, text);
    if (data.fixed_code) appendFixedCode(content, data.fixed_code, data.verification);
    chatHistory.push({ role: "user", text: question }, { role: "assistant", text: data.answer });
  } catch (e) {
    content.parentElement.remove();
    addTextBubble((e.message || "The AI chat failed.") + " Using the rule-based helper for this question instead.", "ai");
    ruleBasedReply(question);
  }
}


function appendFixedCode(content, code, v) {
  const label = document.createElement("div");
  label.className = "ai-label";
  label.textContent = v ? `Corrected code - re-checked by the analyzer: HIGH findings ${v.high_before} -> ${v.high_after}, all findings ${v.total_before} -> ${v.total_after}` : "Corrected code";
  const pre = document.createElement("pre");
  pre.className = "diff-box";
  pre.textContent = code;
  const btn = document.createElement("button");
  btn.className = "fix-btn fix-btn-alt";
  btn.textContent = "Copy code";
  btn.onclick = () => { if (navigator.clipboard) navigator.clipboard.writeText(code).then(() => flash("Code copied."), () => flash("Copy failed.")); };
  const apply = document.createElement("button");
  apply.className = "fix-btn fix-btn-alt";
  apply.textContent = "Put in editor";
  apply.onclick = () => { codeInput.value = code; codeInput.dispatchEvent(new Event("input")); flash("Code placed in the editor. Click Analyze Code to re-check it."); };
  content.appendChild(label); content.appendChild(pre); content.appendChild(btn); content.appendChild(apply);
  const chat = document.getElementById("chatMessages");
  chat.scrollTop = chat.scrollHeight;
}


// ---- START ----
renderEditor();
moveInk();


// ---- ACCOUNT: login, history ----
let authToken = null, authUser = null, authMode = "login";
try { authToken = sessionStorage.getItem("token"); } catch (e) { /* storage blocked: stay logged out after reload */ }

function authHeaders(extra) {
  const h = Object.assign({ "Content-Type": "application/json" }, extra || {});
  if (authToken) h["Authorization"] = "Bearer " + authToken;
  return h;
}

function setAuth(token, user) {
  authToken = token; authUser = user;
  try { if (token) sessionStorage.setItem("token", token); else sessionStorage.removeItem("token"); } catch (e) { /* ignore */ }
  renderAuthBox();
  if (currentTab === "history") renderHistory();
}

function renderAuthBox() {
  const box = document.getElementById("authBox");
  box.textContent = "";
  if (authUser) {
    const who = document.createElement("span");
    who.className = "auth-user"; who.textContent = authUser.email; who.title = "Logged in";
    const out = document.createElement("button");
    out.className = "auth-btn"; out.textContent = "Log out"; out.onclick = () => { setAuth(null, null); flash("Logged out."); };
    box.appendChild(who); box.appendChild(out);
  } else {
    const inn = document.createElement("button");
    inn.className = "auth-btn"; inn.textContent = "Log in"; inn.onclick = () => openAuth("login");
    box.appendChild(inn);
  }
  document.getElementById("saveLabel").style.display = authUser ? "inline-flex" : "none";
  if (!authUser) document.getElementById("chkSave").checked = false;
}

function openAuth(mode) {
  authMode = mode || "login";
  paintAuthModal();
  document.getElementById("authModal").hidden = false;
  document.getElementById("authEmail").focus();
}
function closeAuth() { document.getElementById("authModal").hidden = true; document.getElementById("authPass").value = ""; }
function switchAuth() { authMode = authMode === "login" ? "register" : "login"; paintAuthModal(); return false; }
function paintAuthModal() {
  const reg = authMode === "register";
  document.getElementById("authTitle").textContent = reg ? "Create an account" : "Log in";
  document.getElementById("authSubmit").textContent = reg ? "Create account" : "Log in";
  document.getElementById("authSwitchText").textContent = reg ? "Already have an account?" : "New here?";
  document.getElementById("authSwitchLink").textContent = reg ? "Log in" : "Create an account";
  document.getElementById("authPass").autocomplete = reg ? "new-password" : "current-password";
  document.getElementById("authErr").textContent = "";
}

async function submitAuth(ev) {
  ev.preventDefault();
  const err = document.getElementById("authErr"), btn = document.getElementById("authSubmit");
  err.textContent = ""; btn.disabled = true;
  try {
    const resp = await fetch(authMode === "register" ? "/auth/register" : "/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: document.getElementById("authEmail").value, password: document.getElementById("authPass").value })
    });
    const data = await resp.json();
    if (!resp.ok) { err.textContent = data.error || "Something went wrong."; return false; }
    setAuth(data.token, data.user);
    closeAuth();
    flash(authMode === "register" ? "Account created. You are logged in." : "Logged in.");
  } catch (e) {
    err.textContent = "Could not reach the server.";
  } finally { btn.disabled = false; }
  return false;
}

document.addEventListener("keydown", e => { if (e.key === "Escape" && !document.getElementById("authModal").hidden) closeAuth(); });
document.getElementById("authModal").addEventListener("click", e => { if (e.target.id === "authModal") closeAuth(); });

async function renderHistory() {
  const body = document.getElementById("resultBody");
  if (!authUser) {
    body.innerHTML = `<div class="empty-state"><div class="empty-spin-wrap"><span class="empty-icon">&#128274;</span></div>
      <p class="empty-title">Your private history</p>
      <p class="empty-sub">Log in to keep past analyses. Tick "Save to my history" before you analyze; nothing is saved otherwise.</p>
      <p style="margin-top:14px"><button class="fix-btn" onclick="openAuth('login')">Log in or sign up</button></p></div>`;
    return;
  }
  body.innerHTML = `<div class="empty-state"><div class="spinner"></div><p class="empty-sub">Loading your history...</p></div>`;
  try {
    const resp = await fetch("/history", { headers: authHeaders() });
    const data = await resp.json();
    if (resp.status === 401) { setAuth(null, null); return; }
    if (!resp.ok) throw new Error(data.error || "Could not load history.");
    if (currentTab !== "history") return;
    const danger = `<p class="auth-note" style="margin-top:18px"><a href="#" onclick="return deleteAccount()">Delete my account and all saved data</a></p>`;
    if (!data.items.length) {
      body.innerHTML = `<div class="empty-state"><p class="empty-title">Nothing saved yet</p><p class="empty-sub">Tick "Save to my history" next to the Analyze button, then analyze some code.</p>${danger}</div>`;
      return;
    }
    body.innerHTML = `<div class="rcard"><div class="rcard-title c-purple">Saved analyses · ${Number(data.total)}</div><p class="bug-msg" style="margin:0">Only you can see these. Open one to load its code back into the editor.</p></div>` +
      data.items.map((it, i) => `<div class="rcard hist-card" style="--i:${Math.min(i, 10)}">
        <div class="hist-top"><b>${escapeHtml(it.language)}</b><span class="bug-meta">${escapeHtml(new Date(it.created_at).toLocaleString())}</span></div>
        <div class="hist-stats">
          <span>health <b>${it.health === null ? "n/a" : Number(it.health)}</b></span>
          <span class="c-red">${Number(it.high)} high</span><span class="c-yellow">${Number(it.medium)} medium</span><span class="c-green">${Number(it.low)} low</span>
          <span>${escapeHtml(it.verdict)}</span></div>
        <div class="fix-actions"><button class="fix-btn" onclick="openSaved(${Number(it.id)})">Open</button>
          <button class="fix-btn fix-btn-alt" onclick="deleteSaved(${Number(it.id)})">Delete</button></div></div>`).join("") + danger;
  } catch (e) {
    if (currentTab === "history") body.innerHTML = `<div class="rcard"><p class="c-red">${escapeHtml(e.message)}</p></div>`;
  }
}

async function openSaved(id) {
  try {
    const resp = await fetch("/history/" + Number(id), { headers: authHeaders() });
    const item = await resp.json();
    if (!resp.ok) throw new Error(item.error || "Could not open it.");
    document.querySelectorAll(".ltab").forEach(b => { if (b.textContent.trim() === item.language) { b.click(); } });
    setCode(item.code);
    document.getElementById("chkSave").checked = false;   // do not save it a second time
    activateTab("overview");
    analyzeCode();
  } catch (e) { flash(e.message); }
}

async function deleteSaved(id) {
  if (!window.confirm("Delete this saved analysis?")) return;
  try {
    const resp = await fetch("/history/" + Number(id), { method: "DELETE", headers: authHeaders() });
    if (!resp.ok) throw new Error((await resp.json()).error || "Could not delete it.");
    flash("Deleted.");
    renderHistory();
  } catch (e) { flash(e.message); }
}

(async function restoreLogin() {
  renderAuthBox();
  if (!authToken) return;
  try {
    const resp = await fetch("/auth/me", { headers: authHeaders() });
    if (resp.ok) setAuth(authToken, await resp.json()); else setAuth(null, null);
  } catch (e) { /* offline: stay logged out */ }
})();

async function deleteAccount() {
  const password = window.prompt("This permanently deletes your account and every saved analysis. Type your password to confirm:");
  if (!password) return false;
  try {
    const resp = await fetch("/auth/me", { method: "DELETE", headers: authHeaders(), body: JSON.stringify({ password }) });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Could not delete the account.");
    setAuth(null, null);
    flash("Your account and data were deleted.");
  } catch (e) { flash(e.message); }
  return false;
}
