import { createClient } from "npm:@supabase/supabase-js@2.121.0";
import nodemailer from "npm:nodemailer@11.4.1";

const allowedOrigins = new Set([
  "https://levelcash.com.br",
  "https://www.levelcash.com.br",
  "https://danilorb15.github.io",
]);
const getCorsHeaders = (req: Request) => {
  const origin = req.headers.get("Origin") ?? "";
  const headers: Record<string, string> = {
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
  if (allowedOrigins.has(origin)) headers["Access-Control-Allow-Origin"] = origin;
  return headers;
};
const escapeHtml = (value: string) => value.replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c
);

Deno.serve(async (req) => {
  const corsHeaders = getCorsHeaders(req);
  const json = (body: Record<string, unknown>, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed." }, 405);
  const authHeader = req.headers.get("Authorization");
  if (!authHeader?.startsWith("Bearer ")) return json({ error: "Authentication required." }, 401);

  try {
    const url = Deno.env.get("SUPABASE_URL");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    const host = Deno.env.get("GMAIL_SMTP_HOST");
    const port = Number(Deno.env.get("GMAIL_SMTP_PORT") || "465");
    const username = Deno.env.get("GMAIL_SMTP_USER");
    const password = Deno.env.get("GMAIL_SMTP_APP_PASSWORD");
    const from = Deno.env.get("LEVELCASH_FROM_EMAIL");
    if (!url || !anonKey || !serviceKey || !host || !username || !password || !from || port !== 465) {
      return json({ error: "Email service is not fully configured." }, 500);
    }

    const userClient = createClient(url, anonKey, {
      global: { headers: { Authorization: authHeader } },
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data: auth, error: authError } = await userClient.auth.getUser();
    if (authError || !auth.user) return json({ error: "Invalid session." }, 401);

    // This RPC already enforces administrator membership on the database side.
    const { data: adminRows, error: adminError } = await userClient.rpc("admin_list_withdrawals");
    if (adminError || !Array.isArray(adminRows)) return json({ error: "Administrator access required." }, 403);

    const adminClient = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
    const body = await req.json().catch(() => ({}));
    const transporter = nodemailer.createTransport({
      host, port, secure: true, auth: { user: username, pass: password },
      connectionTimeout: 15000, greetingTimeout: 15000, socketTimeout: 20000,
    });

    try {
      if (body.action === "test") {
        if (!auth.user.email) return json({ error: "Administrator account has no email address." }, 400);
        await transporter.sendMail({
          from: { name: "LevelCash", address: from },
          to: auth.user.email,
          subject: "LevelCash — email notifications test",
          text: "Your LevelCash email notification connection is working.",
          html: "<p>Your LevelCash email notification connection is working.</p>",
        });
        return json({ success: true, message: "Test email sent to the administrator account." });
      }

      if (body.action === "test_statuses") {
        const recipient = auth.user.email;
        if (!recipient) return json({ error: "Administrator account has no email address." }, 400);
        const samples = [
          { status: "approved", wording: "approved", detail: "This is a simulated approval notice. No withdrawal was created or approved." },
          { status: "rejected", wording: "rejected", detail: "This is a simulated rejection notice. No withdrawal was created or rejected." },
          { status: "paid", wording: "marked as paid", detail: "This is a simulated payment notice. No payment was sent and no wallet balance was changed." },
        ];
        const results = [];
        for (const sample of samples) {
          try {
            await transporter.sendMail({
              from: { name: "LevelCash", address: from },
              to: recipient,
              subject: "[TEST] LevelCash — withdrawal request status: " + sample.wording,
              text: "TEST MESSAGE ONLY — " + sample.detail + " This email was sent to the administrator for template verification.",
              html: "<p><strong>TEST MESSAGE ONLY</strong></p><p>Your simulated withdrawal status is: <strong>" +
                escapeHtml(sample.wording) + "</strong>.</p><p>" + escapeHtml(sample.detail) +
                "</p><p>This email was sent to the administrator for template verification.</p>",
            });
            results.push({ status: sample.status, sent: true });
          } catch (_sendError) {
            results.push({ status: sample.status, sent: false });
          }
        }
        const sentCount = results.filter((item) => item.sent).length;
        return json({
          success: sentCount === samples.length,
          sent: sentCount,
          total: samples.length,
          results,
          message: sentCount === samples.length
            ? "All three simulated status emails were sent to the administrator."
            : "Some simulated status emails could not be sent. Check the function logs.",
        }, sentCount === samples.length ? 200 : 502);
      }

      const withdrawalId = Number(body.withdrawal_id);
      const status = String(body.status || "");
      if (!Number.isSafeInteger(withdrawalId) || withdrawalId <= 0 ||
          !["approved", "rejected", "paid"].includes(status)) {
        return json({ error: "Invalid withdrawal notification request." }, 400);
      }

      const { data: event, error: eventError } = await adminClient
        .from("withdrawal_status_events").select("id,user_id,new_status,changed_by")
        .eq("withdrawal_id", withdrawalId).eq("new_status", status)
        .order("changed_at", { ascending: false }).limit(1).maybeSingle();
      if (eventError || !event || event.changed_by !== auth.user.id) {
        return json({ error: "No matching administrator status change was found." }, 404);
      }

      const { data: withdrawal, error: withdrawalError } = await adminClient
        .from("withdrawals").select("id,user_id,amount_usd,status")
        .eq("id", withdrawalId).maybeSingle();
      if (withdrawalError || !withdrawal || withdrawal.user_id !== event.user_id || withdrawal.status !== status) {
        return json({ error: "Withdrawal status could not be verified." }, 409);
      }

      const { data: member, error: memberError } = await adminClient.auth.admin.getUserById(withdrawal.user_id);
      const recipient = member?.user?.email;
      if (memberError || !recipient) return json({ error: "Member account email is unavailable." }, 404);

      // Idempotency: one delivery record per immutable withdrawal status event.
      const { data: insertedDelivery, error: insertDeliveryError } = await adminClient
        .from("withdrawal_notification_deliveries")
        .insert({
          event_id: event.id,
          withdrawal_id: withdrawal.id,
          user_id: withdrawal.user_id,
          notification_status: "sending",
        }, { onConflict: "event_id", ignoreDuplicates: true })
        .select("event_id,notification_status")
        .maybeSingle();
      if (insertDeliveryError) return json({ error: "Notification delivery could not be reserved." }, 500);

      let deliveryClaimed = Boolean(insertedDelivery);
      if (!deliveryClaimed) {
        const { data: existingDelivery, error: existingDeliveryError } = await adminClient
          .from("withdrawal_notification_deliveries")
          .select("event_id,notification_status")
          .eq("event_id", event.id)
          .maybeSingle();
        if (existingDeliveryError || !existingDelivery) {
          return json({ error: "Notification delivery state could not be verified." }, 500);
        }
        if (existingDelivery.notification_status === "sent") {
          return json({ success: true, already_sent: true, message: "This status notification was already sent; no duplicate email was sent." });
        }
        if (existingDelivery.notification_status === "sending") {
          return json({ success: false, already_processing: true, message: "This status notification is already being processed; no duplicate email was sent." }, 409);
        }
        const { data: reclaimedDelivery, error: reclaimError } = await adminClient
          .from("withdrawal_notification_deliveries")
          .update({ notification_status: "sending", claimed_at: new Date().toISOString(), sent_at: null })
          .eq("event_id", event.id)
          .eq("notification_status", "failed")
          .select("event_id")
          .maybeSingle();
        if (reclaimError) return json({ error: "Failed notification could not be retried safely." }, 500);
        deliveryClaimed = Boolean(reclaimedDelivery);
        if (!deliveryClaimed) {
          return json({ success: false, already_processing: true, message: "Another request has claimed this notification; no duplicate email was sent." }, 409);
        }
      }

      const amount = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" }).format(Number(withdrawal.amount_usd));
      const wording: Record<string, string> = { approved: "approved", rejected: "rejected", paid: "marked as paid" };
      const subject = "LevelCash — withdrawal request #" + withdrawalId + " update";
      const text = "Your LevelCash withdrawal request #" + withdrawalId + " for " + amount +
        " has been " + wording[status] + ". Sign in to your LevelCash account to view the latest status.";
      const html = "<p>Your LevelCash withdrawal request <strong>#" + withdrawalId +
        "</strong> for <strong>" + escapeHtml(amount) + "</strong> has been <strong>" +
        escapeHtml(wording[status]) + "</strong>.</p><p>Sign in to your LevelCash account to view the latest status.</p>";

      try {
        await transporter.sendMail({
          from: { name: "LevelCash", address: from }, to: recipient, subject, text, html,
          headers: { "X-LevelCash-Withdrawal-Event": String(event.id) },
        });
      } catch (sendError) {
        await adminClient.from("withdrawal_notification_deliveries")
          .update({ notification_status: "failed" }).eq("event_id", event.id);
        throw sendError;
      }
      const { error: markSentError } = await adminClient
        .from("withdrawal_notification_deliveries")
        .update({ notification_status: "sent", sent_at: new Date().toISOString() })
        .eq("event_id", event.id)
        .eq("notification_status", "sending");
      if (markSentError) {
        console.error("Email sent but delivery record could not be finalized for event", event.id);
        return json({ error: "Email was sent, but its delivery record could not be finalized. Do not retry automatically." }, 500);
      }
      return json({ success: true, message: "Withdrawal status notification sent." });
    } finally {
      transporter.close();
    }
  } catch (_error) {
    return json({ error: "The notification could not be sent. Check the function logs." }, 500);
  }
});