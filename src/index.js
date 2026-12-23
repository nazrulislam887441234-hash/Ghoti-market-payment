const GATEWAY = "https://nictbd.com/api/v1/gateway";

// ---------- Firebase Auth (Service Account JWT) ----------
let cachedToken = null, tokenExpiry = 0;

function b64url(data) {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : new Uint8Array(data);
  let bin = "";
  bytes.forEach(b => bin += String.fromCharCode(b));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function getFirebaseToken(env) {
  if (cachedToken && Date.now() < tokenExpiry) return cachedToken;
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64url(JSON.stringify({
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now, exp: now + 3600
  }));
  const pem = env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, "\n")
    .replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replace(/\s/g, "");
  const keyBytes = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", keyBytes,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key,
    new TextEncoder().encode(header + "." + claim));
  const jwt = header + "." + claim + "." + b64url(sig);
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jwt
  });
  const data = await res.json();
  cachedToken = data.access_token;
  tokenExpiry = Date.now() + 50 * 60 * 1000;
  return cachedToken;
}

// ---------- Firestore helpers ----------
function fsBase(env) {
  return `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
}
async function fsGet(env, path) {
  const token = await getFirebaseToken(env);
  const res = await fetch(`${fsBase(env)}/${path}`, { headers: { Authorization: "Bearer " + token } });
  if (!res.ok) return null;
  return res.json();
}
function val(field) {
  if (!field) return null;
  if (field.stringValue !== undefined) return field.stringValue;
  if (field.integerValue !== undefined) return Number(field.integerValue);
  if (field.doubleValue !== undefined) return field.doubleValue;
  if (field.booleanValue !== undefined) return field.booleanValue;
  return null;
}
function toFs(v) {
  if (typeof v === "string") return { stringValue: v };
  if (Number.isInteger(v)) return { integerValue: String(v) };
  return { doubleValue: v };
}

// ---------- Gateway helpers ----------
async function getGatewayToken(env) {
  const res = await fetch(GATEWAY + "/token", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ api_key: env.API_KEY, pin: env.MERCHANT_PIN })
  });
  const data = await res.json();
  if (!data.success) throw new Error("Token failed: " + JSON.stringify(data));
  return data.data.access_token;
}

async function verifyPayment(env, tranId) {
  const token = await getGatewayToken(env);
  const res = await fetch(GATEWAY + "/payments/status", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json", Authorization: "Bearer " + token },
    body: JSON.stringify({ tran_id: tranId })
  });
  return res.json();
}

// ---------- আসল কাজ: যাচাই + কনফার্ম + ব্যালেন্স ----------
async function confirmOrder(env, tranId) {
  const orderCode = tranId.split("-")[0];
  const order = await fsGet(env, "orders/" + orderCode);
  if (!order) return { ok: false, reason: "order not found" };
  const f = order.fields || {};
  if (val(f.paymentStatus) === "Paid") return { ok: true, reason: "already paid" };

  // ১. গেটওয়ে থাইকা যাচাই
  const statusRes = await verifyPayment(env, tranId);
  const pay = statusRes.data || statusRes;
  if (!statusRes.success || pay.status !== "success") return { ok: false, reason: "not success", pay };

  // ২. টাকার পরিমাণ মিলানো
  const grandTotal = Number(val(f.grandTotal));
  const paidAmount = Number(pay.amount);
  if (paidAmount !== grandTotal) return { ok: false, reason: "amount mismatch", grandTotal, paidAmount };

  // ৩. ৫% চার্জ কাইটা সেলারের টাকা
  const chargeAmount = Math.round(paidAmount * 0.05 * 100) / 100;
  const sellerAmount = Math.round((paidAmount - chargeAmount) * 100) / 100;

  const sellerId = val(f.sellerId);
  const seller = await fsGet(env, "users/" + sellerId);
  if (!seller) return { ok: false, reason: "seller not found" };
  const prevBalance = Number(val((seller.fields || {}).balance) || 0);

  // ৪. একসাথে সব আপডেট
  const token = await getFirebaseToken(env);
  const proj = `projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
  const nowIso = new Date().toISOString();
  const commit = {
    writes: [
      {
        update: {
          name: `${proj}/orders/${orderCode}`,
          fields: {
            paymentStatus: toFs("Paid"),
            paymentMethod: toFs("Online Payment"),
            orderStatus: toFs("Confirmed"),
            gatewayTranId: toFs(tranId),
            gatewayTrxId: toFs(pay.gateway_trx_id || ""),
            chargeAmount: toFs(chargeAmount),
            sellerAmount: toFs(sellerAmount),
            paidAt: { timestampValue: nowIso }
          }
        },
        updateMask: { fieldPaths: ["paymentStatus", "paymentMethod", "orderStatus", "gatewayTranId", "gatewayTrxId", "chargeAmount", "sellerAmount", "paidAt"] },
        currentDocument: { updateTime: order.updateTime }
      },
      {
        transform: {
          document: `${proj}/users/${sellerId}`,
          fieldTransforms: [{ fieldPath: "balance", increment: toFs(sellerAmount) }]
        },
        currentDocument: { updateTime: seller.updateTime }
      },
      {
        update: {
          name: `${proj}/users_transection/pay_${tranId}`,
          fields: {
            amount: toFs("+" + sellerAmount),
            prevBalance: toFs(prevBalance),
            type: toFs("Product Order & Online Payment"),
            note: toFs(`Order ID: ${orderCode}, Paid ${paidAmount} taka, 5% charge ${chargeAmount} taka, +${sellerAmount} taka added`),
            userId: toFs(sellerId),
            createdAt: { timestampValue: nowIso }
          }
        },
        currentDocument: { exists: false }
      }
    ]
  };
  const res = await fetch(fsBase(env) + ":commit", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
    body: JSON.stringify(commit)
  });
  if (!res.ok) return { ok: false, reason: "commit failed", detail: await res.text() };
  return { ok: true, reason: "confirmed", paidAmount, chargeAmount, sellerAmount };
}

// ---------- Routes ----------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const json = (obj, status = 200) => new Response(JSON.stringify(obj),
      { status, headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" } });

    if (request.method === "OPTIONS") return new Response(null, {
      headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "POST,GET", "Access-Control-Allow-Headers": "Content-Type" }
    });

    // পেমেন্ট লিংক বানানো
    if (url.pathname === "/create-payment" && request.method === "POST") {
      try {
        const { orderCode } = await request.json();
        const order = await fsGet(env, "orders/" + orderCode);
        if (!order) return json({ success: false, message: "Order not found" }, 404);
        const f = order.fields || {};
        if (val(f.paymentStatus) === "Paid") return json({ success: false, message: "Already paid" });
        const amount = Number(val(f.grandTotal));
        if (!amount || amount <= 0) return json({ success: false, message: "grandTotal nai" });

        const tranId = orderCode + "-" + Date.now().toString(36);
        const token = await getGatewayToken(env);
        const res = await fetch(GATEWAY + "/payments", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json", Authorization: "Bearer " + token },
          body: JSON.stringify({
            tran_id: tranId, amount, currency: "BDT",
            customer_name: val(f.customerName) || "Customer",
            customer_mobile: val(f.customerPhone) || undefined,
            description: "AMR SHOP Order " + orderCode
          })
        });
        const data = await res.json();
        if (!data.success) return json({ success: false, message: data.message, detail: data }, 400);
        return json({ success: true, paymentLink: data.data.payment_url, tranId });
      } catch (e) { return json({ success: false, message: e.message }, 500); }
    }

    // Webhook: গেটওয়ে খবর পাঠাইবো
    if (url.pathname === "/webhook" && request.method === "POST") {
      try {
        const payload = await request.json();
        if (payload.tran_id && payload.status === "success") {
          await confirmOrder(env, payload.tran_id);
        }
      } catch (e) { console.log(e); }
      return new Response("OK", { status: 200 });
    }

    // ফ্রন্টএন্ড জিজ্ঞেস করবো: কনফার্ম হইছে?
    if (url.pathname === "/payment-status") {
      const orderCode = url.searchParams.get("orderCode");
      const tranId = url.searchParams.get("tranId");
      if (tranId) await confirmOrder(env, tranId).catch(() => {});
      const order = await fsGet(env, "orders/" + orderCode);
      if (!order) return json({ success: false }, 404);
      const f = order.fields || {};
      return json({
        success: true,
        paymentStatus: val(f.paymentStatus),
        orderStatus: val(f.orderStatus),
        confirmed: val(f.paymentStatus) === "Paid"
      });
    }

    // সফল/ব্যর্থ/বাতিল পেজ
    if (["/success", "/failed", "/cancel"].includes(url.pathname)) {
      const tranId = url.searchParams.get("tran_id") || "";
      const orderCode = tranId.split("-")[0];
      if (url.pathname === "/success" && tranId) await confirmOrder(env, tranId).catch(() => {});
      const title = url.pathname === "/success" ? "✅ পেমেন্ট সফল!" :
                    url.pathname === "/failed" ? "❌ পেমেন্ট ব্যর্থ" : "⚠️ পেমেন্ট বাতিল";
      return new Response(`<!DOCTYPE html><html lang="bn"><head><meta charset="UTF-8">
        <meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title></head>
        <body style="font-family:Arial;background:#0f172a;color:#fff;text-align:center;padding:60px 20px">
        <h2>${title}</h2><p>Order: ${orderCode}</p>
        <p id="s">যাচাই চলতেছে...</p>
        <script>
          async function check(){
            const r = await fetch("/payment-status?orderCode=${orderCode}&tranId=${tranId}");
            const d = await r.json();
            document.getElementById("s").textContent = d.confirmed
              ? "🎉 অর্ডার Confirmed হইয়া গেছে বস!"
              : "⏳ এখনো কনফার্ম হয় নাই, একটু অপেক্ষা করো...";
            if(!d.confirmed) setTimeout(check, 3000);
          }
          check();
        </script></body></html>`, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    return json({ success: false, message: "Not found" }, 404);
  }
};
