export async function onRequestPost(context) {
  const json = (status, body) =>
    new Response(JSON.stringify(body), {
      status,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
      },
    });

  let payload;
  try {
    payload = await context.request.json();
  } catch {
    return json(400, { error: "Invalid JSON payload" });
  }

  // Honeypot anti-bot check.
  if (payload && typeof payload.website === "string" && payload.website.trim() !== "") {
    return json(200, { ok: true, message: "Request received." });
  }

  const email = typeof payload?.email === "string" ? payload.email.trim().toLowerCase() : "";
  const aiClient = typeof payload?.ai_client === "string" ? payload.ai_client.trim() : "gemini";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 254) {
    return json(400, { error: "Please enter a valid email address." });
  }

  const record = {
    email,
    ai_client: aiClient,
    created_at: new Date().toISOString(),
  };

  let stored = false;
  if (context.env?.WAITLIST_KV && typeof context.env.WAITLIST_KV.put === "function") {
    try {
      await context.env.WAITLIST_KV.put(`waitlist:${email}`, JSON.stringify(record));
      stored = true;
    } catch {
      return json(502, { error: "Failed to persist waitlist entry." });
    }
  }

  if (context.env?.WAITLIST_WEBHOOK_URL) {
    try {
      await fetch(context.env.WAITLIST_WEBHOOK_URL, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(record),
      });
      stored = true;
    } catch {
      if (!stored) {
        return json(502, { error: "Waitlist webhook temporarily unavailable." });
      }
    }
  }

  return json(200, {
    ok: true,
    stored,
    message: stored
      ? "Thanks! Your beta waitlist request has been recorded."
      : "Thanks! Waitlist intake is acknowledged (no storage binding configured).",
  });
}
