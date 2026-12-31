import { createClient } from "npm:@supabase/supabase-js@2.121.0";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "content-type",
  "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
};

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}
function isUuid(v: string) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(v);
}
function toHex(b: ArrayBuffer) {
  return [...new Uint8Array(b)].map((v) => v.toString(16).padStart(2, "0")).join("");
}
function safeEqual(a: string, b: string) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function hmac(secret: string, message: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toHex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}
async function sha256(value: string) {
  return toHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}
function decimal(value: unknown): number | null {
  if (typeof value !== "string" && typeof value !== "number") return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "GET" && req.method !== "POST") return json({ error: "method_not_allowed" }, 405);

  try {
    const secret = Deno.env.get("OFFERWALL_GG_SECRET");
    const url = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!secret || !url || !serviceKey) {
      console.error("Webhook environment is incomplete");
      return json({ error: "server_not_configured" }, 500);
    }

    let params: URLSearchParams;
    let rawBody = "";
    if (req.method === "GET") {
      params = new URL(req.url).searchParams;
      rawBody = params.toString();
    } else {
      rawBody = await req.text();
      if ((req.headers.get("content-type") ?? "").includes("application/json")) {
        const body = JSON.parse(rawBody);
        params = new URLSearchParams();
        for (const [k, v] of Object.entries(body)) {
          if (v !== null && v !== undefined) params.set(k, String(v));
        }
      } else {
        params = new URLSearchParams(rawBody);
      }
    }

    const userId = (params.get("userId") ?? "").trim();
    const transactionId = (params.get("transactionId") ?? "").trim();
    const currencyAmountRaw = (params.get("currencyAmount") ?? "").trim();
    const signature = (params.get("signature") ?? "").trim().toLowerCase();
    const status = (params.get("status") ?? "credited").trim().toLowerCase();
    const test = ["1", "true", "yes"].includes((params.get("test") ?? "0").trim().toLowerCase());

    // Offerwall's signed test callbacks use a synthetic userId (for example, "test-user-1").
    // Only real, non-test conversions must carry a Supabase UUID.
    if (!userId || (!test && !isUuid(userId)) || !transactionId || transactionId.length > 64 ||
        !/^-?\d+(\.\d+)?$/.test(currencyAmountRaw) ||
        !["credited", "reversed"].includes(status) ||
        !/^[0-9a-f]{64}$/.test(signature)) {
      return json({ error: "invalid_payload" }, 400);
    }

    const expected = await hmac(secret, `${userId}:${transactionId}:${currencyAmountRaw}`);
    if (!safeEqual(signature, expected)) return json({ error: "invalid_signature" }, 401);

    const supabase = createClient(url, serviceKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });

    // Signed test callbacks are acknowledged but never create financial records or balances.
    if (test) {
      return json({ ok: true, received: true, credited: false, test: true });
    }

    // payoutUsd in the webhook is not covered by the HMAC. Always reconcile it against
    // the authenticated Offerwall.GG API before trusting any payout or changing the ledger.
    const apiUrl = new URL("https://offerwall.gg/api/v1/conversions");
    apiUrl.searchParams.set("appId", "2d84c88f71c33d854a99b8f0fdab00be");
    apiUrl.searchParams.set("transactionId", transactionId);

    const apiResponse = await fetch(apiUrl.toString(), {
      method: "GET",
      headers: { "X-Api-Key": secret, "Accept": "application/json" },
    });
    if (!apiResponse.ok) {
      console.error("Offerwall conversion reconciliation failed", apiResponse.status);
      return json({ error: "provider_reconciliation_unavailable" }, 503);
    }

    const apiBody = await apiResponse.json();
    const conversions = apiBody?.data?.conversions;
    if (apiBody?.success !== true || !Array.isArray(conversions)) {
      console.error("Unexpected Offerwall conversion API response");
      return json({ error: "provider_response_invalid" }, 503);
    }

    const confirmed = conversions.find((item: Record<string, unknown>) =>
      String(item.transactionId ?? "") === transactionId
    );
    if (!confirmed) return json({ error: "conversion_not_yet_visible" }, 503);

    const apiUserId = String(confirmed.userId ?? "").trim();
    const apiStatus = String(confirmed.status ?? "").trim().toLowerCase();
    if (apiUserId !== userId) return json({ error: "provider_user_mismatch" }, 409);
    if (apiStatus !== status) return json({ error: "provider_status_mismatch" }, 409);
    if (apiStatus !== "credited" && apiStatus !== "reversed") {
      return json({ error: "conversion_not_final" }, 503);
    }

    const payoutValue = decimal(confirmed.payoutUsd);
    if (payoutValue === null) {
      console.error("Offerwall API payout is missing or invalid");
      return json({ error: "provider_payout_invalid" }, 503);
    }
    const payoutUsd = Math.abs(payoutValue);
    if (status === "credited" && payoutUsd <= 0) {
      return json({ error: "provider_payout_invalid" }, 503);
    }

    const currencyAmount = decimal(currencyAmountRaw);
    if (currencyAmount === null) return json({ error: "invalid_currency_amount" }, 400);

    const payloadHash = await sha256(rawBody);
    const { data, error } = await supabase.rpc("process_offerwall_gg_conversion", {
      p_transaction_id: transactionId,
      p_user_id: userId,
      p_status: status,
      p_currency_amount: currencyAmount,
      p_currency_name: params.get("currencyName"),
      p_offer_id: params.get("offerId"),
      p_offer_name: params.get("offerName"),
      p_goal_id: params.get("goalId"),
      p_payout_usd: payoutUsd,
      p_payload_sha256: payloadHash,
      p_is_test: false,
    });

    if (error) {
      console.error("Verified conversion processing failed", error.code ?? "database_error");
      return json({ error: "conversion_processing_failed" }, 500);
    }

    return json({ ok: true, received: true, result: data });
  } catch (_error) {
    console.error("Offerwall webhook request failed");
    return json({ error: "internal_error" }, 500);
  }
});