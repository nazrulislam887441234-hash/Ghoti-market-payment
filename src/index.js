// ========== CLIENT_EMAIL + PRIVATE_KEY দিয়া টোকেন নেওয়া ==========
async function getToken(env) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT" };
  const claim = {
    iss: env.CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    exp: now + 3600,
    iat: now,
  };
  const b64 = (obj) => btoa(JSON.stringify(obj)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  const unsigned = b64(header) + "." + b64(claim);
  const pem = env.PRIVATE_KEY.replace(/\\n/g, "\n");
  const pemBody = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replace(/\s/g, "");
  const binary = Uint8Array.from(atob(pemBody), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", binary.buffer, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  let sigB64 = btoa(String.fromCharCode(...new Uint8Array(sig))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  const jwt = unsigned + "." + sigB64;
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`
  });
  const data = await res.json();
  return data.access_token;
}

function firestoreUrl(env, path) {
  return `https://firestore.googleapis.com/v1/projects/${env.PROJECT_ID}/databases/(default)/documents/${path}`;
}

// ✅ FIX 1 - CORS
const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};
function json(data, status = 200) {
  return Response.json(data, { status, headers: corsHeaders });
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);

      // ✅ FIX 2 - OPTIONS এর উত্তর
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: corsHeaders });
      }

      // ✅ টেস্ট - pay.ghotimarket.com খুললে এইটা দেখাইবো
      if (url.pathname === "/" && request.method === "GET") {
        return json({ success: true, message: "Worker চলতেছে বস ✅" });
      }

      // ========== 1. লিংক বানানো: POST /create-payment ==========
      if (url.pathname === "/create-payment" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        const orderCode = body.orderCode;
        if (!orderCode) return json({ success: false, error: "orderCode নাই" }, 400);

        const token = await getToken(env);
        const headers = { Authorization: `Bearer ${token}` };

        // takas/{orderCode} থেকে amount পড়ো
        const takasRes = await fetch(firestoreUrl(env, `takas/${orderCode}`), { headers });
        if (!takasRes.ok) return json({ success: false, error: "takas/" + orderCode + " পাইলাম না" }, 404);
        const takasData = await takasRes.json();
        const amount = takasData.fields?.amount?.integerValue || takasData.fields?.amount?.doubleValue;
        if (!amount) return json({ success: false, error: "amount নাই" }, 400);

        // ✅ Ekhoni-রে ফোন করো
        const ekhoniRes = await fetch(`https://source.ekhonidigital.com/api/payment/create`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "API-KEY": env.EKHONI_API_KEY
          },
          body: JSON.stringify({
            cus_name: orderCode,
            cus_email: orderCode + "@amrshop.com",
            amount: Number(amount),
            webhook_url: `https://pay.ghotimarket.com/callback?orderCode=${orderCode}`,
            success_url: `https://ghotimarket.com/payment-success?orderCode=${orderCode}`,
            cancel_url: `https://ghotimarket.com/payment-cancel?orderCode=${orderCode}`
          })
        });
        const ekhoniData = await ekhoniRes.json().catch(() => ({}));
        if (!ekhoniData.payment_url) return json({ success: false, error: ekhoniData });

        return json({ success: true, paymentLink: ekhoniData.payment_url });
      }

      // ========== 2. পেমেন্ট পাইলে: /callback ==========
      if (url.pathname === "/callback") {
        const orderCode = url.searchParams.get("orderCode");
        let transactionId = url.searchParams.get("transactionId") || url.searchParams.get("transaction_id");
        if (!transactionId && request.method === "POST") {
          const b = await request.json().catch(() => ({}));
          transactionId = b.transactionId || b.transaction_id || b.trxId;
        }
        if (!orderCode || !transactionId) return json({ success: false, error: "orderCode / transactionId নাই" }, 400);

        const verifyRes = await fetch(`https://source.ekhonidigital.com/api/payment/verify`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "API-KEY": env.EKHONI_API_KEY
          },
          body: JSON.stringify({ transaction_id: transactionId })
        });
        const verifyData = await verifyRes.json().catch(() => ({}));
        if (verifyData.status !== "COMPLETED") return json({ success: false, error: verifyData });

        const token = await getToken(env);
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
        const amount = verifyData.amount;

        await fetch(firestoreUrl(env, `payment/${transactionId}`), {
          method: "PATCH", headers,
          body: JSON.stringify({
            fields: {
              amount: { integerValue: String(Math.floor(Number(amount))) },
              orderCode: { stringValue: orderCode },
              trxId: { stringValue: transactionId },
              status: { stringValue: "paid" },
              createdAt: { timestampValue: new Date().toISOString() }
            }
          })
        });

        await fetch(firestoreUrl(env, `orders/${orderCode}`), {
          method: "PATCH", headers,
          body: JSON.stringify({
            fields: {
              orderStatus: { stringValue: "Confirmed" },
              paymentStatus: { stringValue: "Paid" },
              paymentMethod: { stringValue: "Online Payment" }
            }
          })
        });

        return json({ success: true });
      }

      // ========== 3. টেস্ট ==========
      if (url.pathname.startsWith("/pay/")) {
        const orderCode = url.pathname.split("/").pop();
        return json({ orderCode, message: "Link ঠিক আছে বস" });
      }

      return json({ success: false, error: "Route পাইলাম না" }, 404);
    } catch (e) {
      // ✅ FIX 3 - এখন ভুলটা লুকাইবো না, দেখাইবো
      return json({ success: false, error: e.message }, 500);
    }
  }
};
