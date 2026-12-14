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

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);

      // ========== 1. লিংক বানানো: POST /create-payment ==========
      if (url.pathname === "/create-payment" && request.method === "POST") {
        const body = await request.json();
        const orderCode = body.orderCode;
        if (!orderCode) return Response.json(false);

        const token = await getToken(env);
        const headers = { Authorization: `Bearer ${token}` };

        // takas/djdkdnd থেকে amount পড়ো
        const takasRes = await fetch(firestoreUrl(env, `takas/${orderCode}`), { headers });
        if (!takasRes.ok) return Response.json(false);
        const takasData = await takasRes.json();
        const amount = takasData.fields?.amount?.integerValue || takasData.fields?.amount?.doubleValue;
        if (!amount) return Response.json(false);

        // ✅ আসল নিয়ম: Ekhoni-রে এইভাবে ফোন করো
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
            webhook_url: `https://amr-payment-worker.tomar-subdomain.workers.dev/callback?orderCode=${orderCode}`,
            success_url: `https://amr-payment-worker.tomar-subdomain.workers.dev/success?orderCode=${orderCode}`,
            cancel_url: `https://amr-payment-worker.tomar-subdomain.workers.dev/cancel?orderCode=${orderCode}`
          })
        });
        const ekhoniData = await ekhoniRes.json();
        // ✅ আসল ফেরত: payment_url
        if (!ekhoniData.payment_url) return Response.json({ success: false, error: ekhoniData });

        return Response.json({ success: true, paymentLink: ekhoniData.payment_url });
      }

      // ========== 2. পেমেন্ট পাইলে: GET /callback?orderCode=xxx&transactionId=xxx ==========
      // Ekhoni webhook মারবো, তারপর আমরা verify করমু
      if (url.pathname === "/callback") {
        const orderCode = url.searchParams.get("orderCode");
        const transactionId = url.searchParams.get("transactionId") || (await request.json().catch(()=>({}))).transactionId;
        if (!orderCode || !transactionId) return Response.json(false);

        // ✅ আসল নিয়ম: verify করো
        const verifyRes = await fetch(`https://source.ekhonidigital.com/api/payment/verify`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "API-KEY": env.EKHONI_API_KEY
          },
          body: JSON.stringify({ transaction_id: transactionId })
        });
        const verifyData = await verifyRes.json();
        if (verifyData.status !== "COMPLETED") return Response.json(false);

        const token = await getToken(env);
        const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
        const amount = verifyData.amount;

        // payment কালেকশনে ডকুমেন্ট বানাও - ID = Transaction ID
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

        // orders/djdkdnd আপডেট করো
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

        return Response.json(true);
      }

      // ========== 3. টেস্ট ==========
      if (url.pathname.startsWith("/pay/")) {
        const orderCode = url.pathname.split("/").pop();
        return Response.json({ orderCode, message: "Link ঠিক আছে বস" });
      }

      return Response.json(false);
    } catch (e) {
      return Response.json(false);
    }
  }
};
