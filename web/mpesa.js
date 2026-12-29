(() => {
  const anchor = document.querySelector("#wallet .wallet-grid");
  if (!anchor) return;
  const panel = document.createElement("article");
  panel.className = "admin-panel mpesa-panel";
  panel.innerHTML = `
    <div class="section-heading"><div><h3>Deposit with M-Pesa</h3><p class="muted">Top up your Cardspace wallet using an M-Pesa STK Push.</p></div><span class="role-pill">DARaja</span></div>
    <form id="mpesa-topup-form" class="inline-form wallet-form">
      <label>M-Pesa phone number<input id="mpesa-phone" type="tel" inputmode="tel" autocomplete="tel" placeholder="0712345678" maxlength="16" required></label>
      <label>Amount (KES)<input id="mpesa-amount" type="number" min="1" max="250000" step="1" placeholder="e.g. 500" required></label>
      <button id="mpesa-submit" class="primary" type="submit">Send payment prompt</button>
    </form>
    <p id="mpesa-notice" class="muted security-note" role="status">You will receive a prompt on your phone. Your wallet is credited only after Safaricom confirms payment.</p>
    <div class="table-wrap"><table><thead><tr><th>Date</th><th>Reference</th><th>Amount</th><th>Status</th><th>M-Pesa receipt</th></tr></thead><tbody id="mpesa-history"><tr><td colspan="5" class="empty-state">Loading M-Pesa activity…</td></tr></tbody></table></div>
  `;
  anchor.insertAdjacentElement("afterend", panel);

  const mpesaNotice = (message) => { const el = document.getElementById("mpesa-notice"); if (el) el.textContent = message || ""; };
  const render = (rows) => {
    const target = document.getElementById("mpesa-history");
    if (!target) return;
    target.innerHTML = rows.length ? rows.map(item => {
      const status = String(item.status || "").toUpperCase();
      const label = status === "SUCCESS" ? "Credited" : status === "PENDING" || status === "INITIATING" ? "Awaiting payment" : status === "REVIEW" ? "Under review" : "Not paid";
      return `<tr><td>${safe(date(item.created_at))}</td><td>${safe(item.reference)}</td><td>KES ${money(item.amount)}</td><td><span class="role-pill">${safe(label)}</span></td><td>${safe(item.mpesa_receipt || "—")}</td></tr>`;
    }).join("") : '<tr><td colspan="5" class="empty-state">No M-Pesa deposits yet.</td></tr>';
  };
  const load = async () => {
    try { const rows = await api("/api/v1/payments/mpesa"); render(rows); return rows; }
    catch (error) { mpesaNotice(error.message); return []; }
  };
  let pollHandle = null;
  const poll = async () => {
    let attempts = 0;
    if (pollHandle) clearInterval(pollHandle);
    pollHandle = setInterval(async () => {
      attempts += 1;
      const rows = await load();
      const latest = rows[0];
      if (latest?.status === "SUCCESS") {
        clearInterval(pollHandle); pollHandle = null;
        mpesaNotice(`Payment confirmed. KES ${money(latest.amount)} has been added to your Cardspace wallet.`);
        try { await refreshWallet(); } catch (_) {}
      } else if (latest?.status === "FAILED" || latest?.status === "REVIEW") {
        clearInterval(pollHandle); pollHandle = null;
        mpesaNotice(latest.status === "REVIEW" ? "Payment received but requires reconciliation. Contact support before retrying." : "The M-Pesa payment was not completed. You can try again.");
      } else if (attempts >= 15) {
        clearInterval(pollHandle); pollHandle = null;
        mpesaNotice("Still waiting for Safaricom's confirmation. Refresh this page later; do not repeat the payment unless the status changes.");
      }
    }, 4000);
  };
  document.getElementById("mpesa-topup-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = document.getElementById("mpesa-submit");
    const phone = document.getElementById("mpesa-phone").value.trim();
    const amount = Number(document.getElementById("mpesa-amount").value);
    if (!Number.isSafeInteger(amount) || amount < 1 || amount > 250000) {
      mpesaNotice("Enter an amount between KES 1 and KES 250,000."); return;
    }
    if (!confirm(`Request an M-Pesa payment of KES ${money(amount)} from ${phone}?`)) return;
    button.disabled = true;
    try {
      const result = await api("/api/v1/payments/mpesa", {
        method: "POST",
        body: JSON.stringify({ phone_number: phone, amount })
      });
      mpesaNotice(result.message || "Payment prompt sent. Approve it on your phone.");
      await load();
      poll();
    } catch (error) {
      mpesaNotice(error.message);
    } finally { button.disabled = false; }
  });
  load();
})();