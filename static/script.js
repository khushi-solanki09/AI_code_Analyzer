/* =============================================
   CodeML Analyzer — Interactive Frontend
   ============================================= */

let selectedLanguage = "Python";
let lastData = null;
let currentTab = "overview";

// ---- PARTICLE BACKGROUND ----
(function () {
  const canvas = document.getElementById("bgCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  let W, H, particles;

  function resize() {
    W = canvas.width = window.innerWidth;
    H = canvas.height = window.innerHeight;
  }

  function createParticles() {
    particles = [];
    const count = Math.floor(W / 18);
    for (let i = 0; i < count; i++) {
      particles.push({
        x: Math.random() * W, y: Math.random() * H,
        r: Math.random() * 1.5 + 0.3,
        vx: (Math.random() - 0.5) * 0.3,
        vy: (Math.random() - 0.5) * 0.3,
        alpha: Math.random() * 0.4 + 0.1
      });
    }
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < 120) {
          ctx.beginPath();
          ctx.strokeStyle = `rgba(59,130,246,${0.05 * (1 - dist / 120)})`;
          ctx.lineWidth = 0.5;
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.stroke();
        }
      }
    }
    particles.forEach(p => {
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0 || p.x > W) p.vx *= -1;
      if (p.y < 0 || p.y > H) p.vy *= -1;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(99,130,246,${p.alpha})`;
      ctx.fill();
    });
    requestAnimationFrame(draw);
  }

  resize(); createParticles(); draw();
  window.addEventListener("resize", () => { resize(); createParticles(); });
})();

// ---- TYPING EFFECT ----
(function () {
  const phrases = [
    "instant code analysis",
    "real-time bug detection",
    "complexity breakdown",
    "security scanning",
    "ML classification"
  ];
  const el = document.getElementById("typeTarget");
  if (!el) return;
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
    setTimeout(type, deleting ? 45 : 75);
  }
  setTimeout(type, 800);
})();

// ---- LINE NUMBERS ----
const codeInput = document.getElementById("codeInput");
const lineNums  = document.getElementById("lineNums");

function updateLineNums() {
  const lines = codeInput.value.split("\n").length;
  lineNums.textContent = Array.from({ length: lines }, (_, i) => i + 1).join("\n");
  lineNums.scrollTop = codeInput.scrollTop;
}

codeInput.addEventListener("input", updateLineNums);
codeInput.addEventListener("scroll", () => { lineNums.scrollTop = codeInput.scrollTop; });
codeInput.addEventListener("keydown", e => {
  if (e.key === "Tab") {
    e.preventDefault();
    const s = codeInput.selectionStart;
    codeInput.value = codeInput.value.slice(0, s) + "    " + codeInput.value.slice(codeInput.selectionEnd);
    codeInput.selectionStart = codeInput.selectionEnd = s + 4;
    updateLineNums();
  }
});
updateLineNums();

// ---- LANGUAGE SELECT ----
function selectLang(btn) {
  document.querySelectorAll(".ltab").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  selectedLanguage = btn.textContent;
}

// ---- TAB SWITCH ----
function switchTab(btn, tabName) {
  document.querySelectorAll(".rtab").forEach(t => t.classList.remove("active"));
  btn.classList.add("active");
  currentTab = tabName;
  if (lastData) showTab(tabName);
}

// ---- ANALYZE ----
async function analyzeCode() {
  const code = codeInput.value.trim();
  if (!code) {
    flash("Code editor is empty! Please paste your code first.");
    document.getElementById("resultBody").innerHTML = `
      <div class="empty-state">
        <div class="empty-spin-wrap">
          <svg class="empty-ring-outer" viewBox="0 0 100 100" width="100" height="100">
            <circle cx="50" cy="50" r="44" fill="none" stroke="#f87171" stroke-width="3.5"
              stroke-dasharray="80 197" stroke-linecap="round"/>
          </svg>
          <span class="empty-icon" style="color:#f87171">!</span>
        </div>
        <p class="empty-title" style="color:#f87171">No Code Found</p>
        <p class="empty-sub">Please paste your <strong>${selectedLanguage}</strong> code in the editor on the left, then click Analyze Code.</p>
      </div>`;
    return;
  }

  const btn = document.getElementById("analyzeBtn");
  btn.classList.add("loading"); btn.disabled = true;

  const resultBody = document.getElementById("resultBody");
  resultBody.innerHTML = `
    <div class="empty-state">
      <div style="width:50px;height:50px;border:3px solid #1a2d4a;border-top-color:#3b82f6;border-radius:50%;animation:spin 0.8s linear infinite;margin-bottom:12px"></div>
      <p class="empty-title">Analyzing your code...</p>
      <p class="empty-sub">Running ML models</p>
    </div>`;

  // Language mismatch detection
  const langPatterns = {
    "Python":     [/^def /, /^class /, /^import /, /^from .* import/, /print\(/, /:\s*$/m],
    "JavaScript": [/function\s+\w+/, /const |let |var /, /=>\s*{/, /console\.log/, /\.forEach\(/, /require\(/],
    "Java":       [/public (class|static|void)/, /System\.out\.print/, /new ArrayList/, /import java\./],
    "C++":        [/#include/, /using namespace/, /cout <</, /std::/, /int main\(/],
    "SQL":        [/SELECT .* FROM/i, /INSERT INTO/i, /CREATE TABLE/i, /UPDATE .* SET/i, /WHERE /i]
  };

  function detectLanguage(code) {
    let scores = {};
    for (const [lang, patterns] of Object.entries(langPatterns)) {
      scores[lang] = patterns.filter(p => p.test(code)).length;
    }
    return Object.entries(scores).sort((a, b) => b[1] - a[1])[0];
  }

  const [detectedLang, detectedScore] = detectLanguage(code);
  if (detectedScore > 0 && detectedLang !== selectedLanguage) {
    document.getElementById("resultBody").innerHTML = `
      <div class="rcard" style="border-color:#f87171">
        <div class="rcard-title" style="color:#f87171">Language Mismatch Detected</div>
        <p style="font-size:13px;color:#dce8f5;margin-bottom:12px">
          You selected <strong style="color:#60a5fa">${selectedLanguage}</strong> but the code looks like
          <strong style="color:#f87171">${detectedLang}</strong>.
        </p>
        <p style="font-size:12px;color:#8eaac8;margin-bottom:14px">
          Please either switch the language tab to <strong>${detectedLang}</strong>
          or paste the correct <strong>${selectedLanguage}</strong> code.
        </p>
        <div style="display:flex;gap:10px;flex-wrap:wrap">
          <button onclick="switchToDetected('${detectedLang}')"
            style="padding:8px 16px;background:rgba(248,113,113,0.15);border:1px solid #f87171;
            color:#f87171;border-radius:8px;cursor:pointer;font-size:12px;font-family:var(--mono)">
            Switch to ${detectedLang} and Analyze
          </button>

        </div>
      </div>`;
    btn.classList.remove("loading"); btn.disabled = false;
    return;
  }

  try {
    const response = await fetch("/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        code,
        language: selectedLanguage,
        run_bug:      document.getElementById("chkBug").checked,
        run_complex:  document.getElementById("chkComplex").checked,
        run_security: document.getElementById("chkSec").checked,
        run_ml:       document.getElementById("chkML").checked
      })
    });
    lastData = await response.json();
    lastFix = null;
    Object.keys(aiResults).forEach(k => delete aiResults[k]);
    showTab(currentTab);
  } catch (error) {
    resultBody.innerHTML = `<div class="rcard"><p class="c-red">Error: ${error.message}</p></div>`;
  } finally {
    btn.classList.remove("loading"); btn.disabled = false;
  }
}

// ---- LANGUAGE MISMATCH HELPERS ----
function switchToDetected(lang) {
  document.querySelectorAll(".ltab").forEach(b => {
    if (b.textContent.trim() === lang) {
      b.click();
    }
  });
  analyzeCode();
}



// ---- SHOW TAB ----
function showTab(tabName) {
  const resultBody = document.getElementById("resultBody");
  if (!lastData) return;
  const d = lastData;

  // Show "disabled" message if this module was unchecked
  const skipMap = {
    bugs:       !document.getElementById("chkBug").checked,
    security:   !document.getElementById("chkSec").checked,
    complexity: !document.getElementById("chkComplex").checked,
    classifier: !document.getElementById("chkML").checked
  };
  if (skipMap[tabName]) {
    resultBody.innerHTML = `<div class="rcard" style="text-align:center;padding:30px">
      <p style="font-size:14px;color:#546e8a;margin-bottom:8px">This module was disabled</p>
      <p style="font-size:12px;color:#2e4f6e">Enable the checkbox and click Analyze Code again to see results.</p>
    </div>`;
    return;
  }

  if (tabName === "overview") {
    const qs = d.complexity.quality_score;
    const qColor = qs >= 70 ? "#34d399" : qs >= 40 ? "#fbbf24" : "#f87171";
    resultBody.innerHTML = `
      <div class="rcard" style="animation-delay:0s">
        <div class="rcard-title c-blue">Overview</div>
        <div class="mrow"><span class="mlabel">Language</span><span class="mvalue">${d.language}</span></div>
        <div class="mrow"><span class="mlabel">Total Lines</span><span class="mvalue">${d.complexity.total_lines}</span></div>
        <div class="mrow"><span class="mlabel">Code Lines</span><span class="mvalue">${d.complexity.code_lines}</span></div>
        <div class="mrow"><span class="mlabel">Functions</span><span class="mvalue">${d.complexity.function_count}</span></div>
        <div class="mrow"><span class="mlabel">Classes</span><span class="mvalue">${d.complexity.class_count}</span></div>
        <div class="mrow"><span class="mlabel">Bugs Found</span><span class="mvalue c-red">${d.bug_summary.total}</span></div>
        <div class="mrow"><span class="mlabel">ML vulnerability hint</span><span class="mvalue" style="color:${verdictColor(d.classification.verdict)}">${escapeHtml(d.classification.verdict)}</span></div>
      </div>
      <div class="rcard" style="animation-delay:0.05s">
        <div class="rcard-title c-purple">Quality Score</div>
        <div class="score-big" style="background:linear-gradient(135deg,${qColor},#8b5cf6);-webkit-background-clip:text;background-clip:text">${qs}<span style="font-size:16px">/100</span></div>
        <div class="pbar-wrap"><div class="pbar-fill" style="width:${qs}%;background:linear-gradient(90deg,${qColor},#8b5cf6)"></div></div>
      </div>
      <div class="rcard" style="animation-delay:0.1s">
        <div class="rcard-title c-cyan">Bug Summary</div>
        <div class="mrow"><span class="mlabel">🔴 High Severity</span><span class="mvalue c-red">${d.bug_summary.high}</span></div>
        <div class="mrow"><span class="mlabel">🟡 Medium Severity</span><span class="mvalue c-yellow">${d.bug_summary.medium}</span></div>
        <div class="mrow"><span class="mlabel">🟢 Low Severity</span><span class="mvalue c-green">${d.bug_summary.low}</span></div>
      </div>`;

  } else if (tabName === "bugs") {
    const bugs = d.bugs;
    if (bugs.length === 0) {
      resultBody.innerHTML = `<div class="rcard"><div class="rcard-title c-green">Bug Detection</div><p style="color:#34d399;font-size:14px;text-align:center;padding:20px">No bugs detected!</p></div>`;
      return;
    }
    let html = `<div class="rcard" style="animation-delay:0s">
      <div class="rcard-title c-red">Bugs Found — ${bugs.length} issues</div>
      <div class="mrow"><span class="mlabel">High</span><span class="mvalue c-red">${d.bug_summary.high}</span></div>
      <div class="mrow"><span class="mlabel">Medium</span><span class="mvalue c-yellow">${d.bug_summary.medium}</span></div>
      <div class="mrow"><span class="mlabel">Low</span><span class="mvalue c-green">${d.bug_summary.low}</span></div>
    </div>`;
    html += autoFixCard();
    html += aiNoticeCard();
    bugs.forEach((bug, i) => {
      const bc = bug.severity === "HIGH" ? "badge-high" : bug.severity === "MEDIUM" ? "badge-medium" : "badge-low";
      html += `<div class="rcard" style="animation-delay:${(i+1)*0.05}s">
        <div style="display:flex;align-items:center;flex-wrap:wrap;gap:4px;margin-bottom:4px">
          <span class="badge ${bc}">${bug.severity}</span>
          <span class="bug-meta">Line ${bug.line} — ${bug.category}</span>
          ${standardsTags(bug)}
        </div>
        <p class="bug-msg">${escapeHtml(bug.message)}</p>
        <code class="bug-code">${escapeHtml(bug.code)}</code>
        ${bug.fix ? `<p style="margin-top:6px;font-size:12px;color:#34d399;background:rgba(52,211,153,0.08);padding:6px 10px;border-radius:6px;border-left:2px solid #34d399">Fix: ${escapeHtml(bug.fix)}</p>` : ''}
        ${aiExplainBlock(bug)}
      </div>`;
    });
    resultBody.innerHTML = html;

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

  } else if (tabName === "security") {
    const secBugs = d.bugs.filter(b => b.category === "Security");
    if (secBugs.length === 0) {
      resultBody.innerHTML = `<div class="rcard"><div class="rcard-title c-green">Security Scan</div><p style="color:#34d399;font-size:14px;text-align:center;padding:20px">No security issues found!</p></div>`;
      return;
    }
    let html = `<div class="rcard"><div class="rcard-title c-red">Security Issues — ${secBugs.length} found</div></div>`;
    html += aiNoticeCard();
    secBugs.forEach((bug, i) => {
      html += `<div class="rcard" style="animation-delay:${i*0.05}s">
        <div style="display:flex;align-items:center;gap:4px;margin-bottom:4px;flex-wrap:wrap">
          <span class="badge badge-high">SECURITY</span>
          <span class="bug-meta">Line ${bug.line}</span>
          ${standardsTags(bug)}
        </div>
        <p class="bug-msg">${escapeHtml(bug.message)}</p>
        <code class="bug-code">${escapeHtml(bug.code)}</code>
        ${bug.fix ? `<p style="margin-top:6px;font-size:12px;color:#34d399;background:rgba(52,211,153,0.08);padding:6px 10px;border-radius:6px;border-left:2px solid #34d399">Fix: ${escapeHtml(bug.fix)}</p>` : ''}
        ${aiExplainBlock(bug)}
      </div>`;
    });
    resultBody.innerHTML = html;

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

// ---- SMART CHATBOT ----
function sendChat() {
  const input = document.getElementById("chatInput");
  const question = input.value.trim();
  if (!question) return;

  addBubble(question, "user");
  input.value = "";

  if (!lastData) {
    addBubble("Please analyze your code first! Paste your code on the left and click <b>Analyze Code</b> — then I can answer all your questions. 😊", "ai");
    return;
  }

  if (aiChatOn()) { askGemini(question); return; }
  ruleBasedReply(question);
}

function ruleBasedReply(question) {
  const q = question.toLowerCase();
  const d = lastData;
  const c = d.complexity;
  const bugs = d.bugs;
  const qs = c.quality_score;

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
  codeInput.value = lastFix.fixed_code;
  updateLineNums();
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
  return s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

function flash(msg) {
  const existing = document.querySelector(".flash-msg");
  if (existing) existing.remove();
  const el = document.createElement("div");
  el.className = "flash-msg";
  el.style.cssText = `position:fixed;top:80px;left:50%;transform:translateX(-50%);background:#1a2d4a;border:1px solid #3b82f6;color:#60a5fa;padding:10px 20px;border-radius:8px;font-size:13px;z-index:9999;font-family:var(--mono);animation:fadeSlide 0.3s ease`;
  el.textContent = msg;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 2500);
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
  if (box) box.style.display = aiAvailable ? "flex" : "none";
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
  const content = addTextBubble("Thinking...", "ai");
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
    content.textContent = text;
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
