(() => {
  const links = [...document.querySelectorAll(".nav a")];
  const sections = [...document.querySelectorAll(".section, .hero")];
  const jump = document.getElementById("jump");
  const modal = document.getElementById("search-modal");
  const openSearch = document.getElementById("open-search");
  const openSearchMobile = document.getElementById("open-search-mobile");
  const searchInput = document.getElementById("search-input");
  const results = document.getElementById("search-results");

  const tabs = {
    connect: `<div class="muted"># WebSocket</div>
<div><span class="c">$</span> <span class="g">wss://auth.example.com/ws</span></div>
<div class="muted"># Pin host public key, then ONP handshake</div>
<div><span class="c">$</span> <span class="g">verify ed25519 host signature</span></div>`,
    init: `<div class="muted"># RPC Init</div>
<div><span class="g">{</span></div>
<div>  "method": <span class="g">"Init"</span>,</div>
<div>  "args": {</div>
<div>    "ownerId": <span class="g">"…"</span>,</div>
<div>    "appId": <span class="g">"…"</span>,</div>
<div>    "version": <span class="g">"1.0.0"</span></div>
<div>  }</div>
<div><span class="g">}</span></div>`,
    license: `<div class="muted"># RPC License</div>
<div><span class="g">{</span></div>
<div>  "method": <span class="g">"License"</span>,</div>
<div>  "args": {</div>
<div>    "key": <span class="g">"OPELA-…"</span>,</div>
<div>    "hwid": <span class="g">"…"</span>,</div>
<div>    "deviceId": <span class="g">"…"</span>,</div>
<div>    "ownerId": <span class="g">"…"</span>,</div>
<div>    "appId": <span class="g">"…"</span></div>
<div>  }</div>
<div><span class="g">}</span></div>`,
  };

  document.querySelectorAll(".terminal-tabs button").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".terminal-tabs button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const body = document.getElementById("terminal-body");
      if (body) body.innerHTML = tabs[btn.dataset.tab] || tabs.connect;
    });
  });

  function setActive() {
    const y = window.scrollY + 90;
    let current = sections[0]?.id || "overview";
    for (const section of sections) {
      if (section.offsetTop <= y) current = section.id;
    }
    for (const link of links) {
      link.classList.toggle("active", link.getAttribute("href") === `#${current}`);
    }
  }
  window.addEventListener("scroll", setActive, { passive: true });
  setActive();

  if (jump) {
    jump.addEventListener("change", () => {
      if (jump.value) location.hash = jump.value;
    });
  }

  async function copyText(btn, text) {
    try {
      await navigator.clipboard.writeText(text || "");
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = "Copy"; }, 1100);
    } catch {
      btn.textContent = "Failed";
      setTimeout(() => { btn.textContent = "Copy"; }, 1100);
    }
  }

  document.querySelectorAll("[data-copy]").forEach((wrap) => {
    const btn = wrap.querySelector(".copy");
    const pre = wrap.querySelector("pre");
    if (!btn || !pre) return;
    btn.addEventListener("click", () => copyText(btn, pre.textContent || ""));
  });

  document.querySelectorAll("[data-copy-text]").forEach((btn) => {
    const pre = btn.parentElement?.querySelector("pre");
    if (!pre) return;
    btn.addEventListener("click", () => copyText(btn, pre.textContent || ""));
  });

  function closeModal() {
    modal?.classList.remove("open");
  }
  function showModal() {
    modal?.classList.add("open");
    searchInput?.focus();
    searchInput.value = "";
    results.innerHTML = "";
  }

  openSearch?.addEventListener("click", showModal);
  openSearchMobile?.addEventListener("click", showModal);
  modal?.addEventListener("click", (e) => {
    if (e.target === modal) closeModal();
  });

  window.addEventListener("keydown", (e) => {
    const meta = e.metaKey || e.ctrlKey;
    if (meta && e.key.toLowerCase() === "k") {
      e.preventDefault();
      showModal();
    }
    if (e.key === "Escape") closeModal();
  });

  const index = [...document.querySelectorAll(".section")].map((el) => ({
    id: el.id,
    title: el.querySelector("h2")?.textContent || el.id,
    text: `${el.dataset.search || ""} ${el.textContent || ""}`.toLowerCase(),
  }));

  searchInput?.addEventListener("input", () => {
    const q = searchInput.value.trim().toLowerCase();
    if (!q) {
      results.innerHTML = "";
      return;
    }
    const hits = index.filter((item) => item.text.includes(q)).slice(0, 8);
    results.innerHTML = hits
      .map(
        (item) =>
          `<a href="#${item.id}"><strong>${item.title}</strong>Jump to section</a>`,
      )
      .join("");
    results.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => closeModal());
    });
  });
})();
