/**
 * Sami Production — Webhook Bridge
 * Receives webhooks from e-commerce platforms and forwards them to Discord.
 *
 * Supported platforms:
 *   - Gumroad       → POST /webhook/gumroad
 *   - Payhip        → POST /webhook/payhip
 *   - Ko-fi         → POST /webhook/kofi
 *   - Roblox        → POST /webhook/roblox
 *   - BuiltByBit    → POST /webhook/builtbybit
 *
 * NOT supported (no webhook system exists):
 *   - Envato Market (no webhook/API for sales notifications)
 *   - itch.io       (no webhook for sales — feature request open since 2015)
 */

const express = require("express");
const crypto  = require("crypto");

const app  = express();
const PORT = process.env.PORT || 3000;

// ─── Raw body capture (required for HMAC signature verification) ───────────
app.use(express.json({
  verify: (req, _res, buf) => { req.rawBody = buf; }
}));
app.use(express.urlencoded({
  extended: true,
  verify: (req, _res, buf) => { req.rawBody = buf; }
}));

// ─── Discord Webhook URLs (one per platform) ────────────────────────────────
const DISCORD = {
  gumroad:    process.env.DISCORD_GUMROAD_URL,
  payhip:     process.env.DISCORD_PAYHIP_URL,
  kofi:       process.env.DISCORD_KOFI_URL,
  roblox:     process.env.DISCORD_ROBLOX_URL,
  builtbybit: process.env.DISCORD_BUILTBYBIT_URL,
};

// ─── Verification secrets ────────────────────────────────────────────────────
const PAYHIP_API_KEY = process.env.PAYHIP_API_KEY;   // Settings → Developer → API Key
const KOFI_TOKEN     = process.env.KOFI_TOKEN;        // ko-fi.com/manage/webhooks → Token
const ROBLOX_SECRET  = process.env.ROBLOX_SECRET;     // Creator Dashboard → Webhooks → Secret
// BuiltByBit: embed your secret directly in the webhook URL or body via their dashboard

// ─── Platform accent colors ──────────────────────────────────────────────────
const COLOR = {
  gumroad:    0xFF90E8, // pink
  payhip:     0x36A3F7, // blue
  kofi:       0xFF5E5B, // coral red
  roblox:     0x00A2FF, // roblox blue
  builtbybit: 0xF5A623, // orange
  refund:     0xFF4444, // red
  success:    0x00CC88, // green
  neutral:    0x888888, // grey
};

// ════════════════════════════════════════════════════════════════════════════
// HELPERS
// ════════════════════════════════════════════════════════════════════════════

/**
 * Send a Discord embed to the given webhook URL.
 * @param {string} url   - Discord webhook URL
 * @param {object} embed - Discord embed object
 */
async function sendToDiscord(url, embed) {
  if (!url) {
    console.error("[Discord] Webhook URL is not configured.");
    return;
  }
  try {
    const res = await fetch(url, {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ embeds: [embed] }),
    });
    if (!res.ok) {
      const text = await res.text();
      console.error(`[Discord] Error ${res.status}: ${text}`);
    }
  } catch (err) {
    console.error("[Discord] Fetch failed:", err.message);
  }
}

/**
 * Format a price given in cents to a human-readable string.
 * Example: formatCents(1990, "USD") → "19.90 USD"
 */
function formatCents(cents, currency = "USD") {
  return `${(Number(cents) / 100).toFixed(2)} ${currency.toUpperCase()}`;
}

/**
 * Format a price already in major currency units.
 * Example: formatAmount(19.9, "USD") → "19.90 USD"
 */
function formatAmount(amount, currency = "USD") {
  return `${parseFloat(amount || 0).toFixed(2)} ${currency.toUpperCase()}`;
}

// ════════════════════════════════════════════════════════════════════════════
// 1. GUMROAD
//    POST /webhook/gumroad
//
//    Format:  application/x-www-form-urlencoded
//    Auth:    None (Gumroad does not send a verifiable secret)
//    Price:   Integer, in cents (e.g. 999 = $9.99)
//    Docs:    https://help.gumroad.com/article/100-webhooks
//
//    Key fields:
//      seller_id, product_name, product_id, price, currency,
//      email, full_name, sale_id, order_id, refunded, quantity
// ════════════════════════════════════════════════════════════════════════════
app.post("/webhook/gumroad", async (req, res) => {
  res.sendStatus(200); // respond immediately — Gumroad requires < 5s

  try {
    const d = req.body;

    const productName = d.product_name || "Unknown product";
    const price       = formatCents(d.price || 0, d.currency);
    const buyerName   = d.full_name    || "Unknown buyer";
    const buyerEmail  = d.email        || "—";
    const orderId     = d.sale_id      || d.order_id || "—";
    const quantity    = d.quantity     || "1";
    const refunded    = d.refunded === "true";

    const embed = {
      title:  refunded ? "↩️ Refund — Gumroad" : "🛒 New Sale — Gumroad",
      color:  refunded ? COLOR.refund : COLOR.gumroad,
      fields: [
        { name: "📦 Product",    value: productName,               inline: true  },
        { name: "💰 Price",      value: price,                     inline: true  },
        { name: "📦 Quantity",   value: String(quantity),          inline: true  },
        { name: "👤 Buyer",      value: `${buyerName} (${buyerEmail})`, inline: false },
        { name: "🔢 Order ID",   value: orderId,                   inline: true  },
      ],
      footer:    { text: "Gumroad • Sami Production" },
      timestamp: new Date().toISOString(),
    };

    await sendToDiscord(DISCORD.gumroad, embed);
    console.log(`[Gumroad] ${refunded ? "Refund" : "Sale"}: ${productName} — ${price}`);
  } catch (err) {
    console.error("[Gumroad] Handler error:", err.message);
  }
});

// ════════════════════════════════════════════════════════════════════════════
// 2. PAYHIP
//    POST /webhook/payhip
//
//    Format:  application/json
//    Auth:    SHA-256 hash of your API key must match body.signature
//             signature = sha256(PAYHIP_API_KEY) as hex string
//    Price:   Integer, in cents (e.g. 900 = $9.00)
//    Docs:    https://help.payhip.com/article/115-webhooks
//
//    Events:
//      "paid"                 — new purchase
//      "refunded"             — full or partial refund
//      "subscription.created" — new subscription
//      "subscription.deleted" — subscription cancelled
// ════════════════════════════════════════════════════════════════════════════
app.post("/webhook/payhip", async (req, res) => {
  res.sendStatus(200);

  try {
    const d = req.body;

    // Signature verification
    if (PAYHIP_API_KEY) {
      const expected = crypto.createHash("sha256").update(PAYHIP_API_KEY).digest("hex");
      if (d.signature !== expected) {
        console.warn("[Payhip] Invalid signature — request ignored.");
        return;
      }
    }

    const eventType = d.type || "paid";

    // ── paid ──────────────────────────────────────────────────────────────
    if (eventType === "paid") {
      const items        = d.items || [];
      const productNames = items.map(i => i.product_name).join(", ") || "Unknown product";
      const price        = formatCents(d.price || 0, d.currency);

      await sendToDiscord(DISCORD.payhip, {
        title:  "💳 New Sale — Payhip",
        color:  COLOR.payhip,
        fields: [
          { name: "📦 Product",      value: productNames,           inline: true  },
          { name: "💰 Price",        value: price,                  inline: true  },
          { name: "👤 Buyer",        value: d.email || "—",         inline: false },
          { name: "🔢 Transaction",  value: d.id    || "—",         inline: true  },
          { name: "💳 Payment Type", value: d.payment_type || "—",  inline: true  },
        ],
        footer:    { text: "Payhip • Sami Production" },
        timestamp: new Date().toISOString(),
      });

    // ── refunded ──────────────────────────────────────────────────────────
    } else if (eventType === "refunded") {
      const price      = formatCents(d.price            || 0, d.currency);
      const refunded   = formatCents(d.amount_refunded  || 0, d.currency);
      const isFullRef  = (d.amount_refunded === d.price);

      await sendToDiscord(DISCORD.payhip, {
        title:  `↩️ ${isFullRef ? "Full" : "Partial"} Refund — Payhip`,
        color:  COLOR.refund,
        fields: [
          { name: "💰 Original Price", value: price,    inline: true  },
          { name: "💸 Refunded",       value: refunded, inline: true  },
          { name: "👤 Customer",       value: d.email   || "—", inline: false },
          { name: "🔢 Transaction",    value: d.id      || "—", inline: true  },
        ],
        footer:    { text: "Payhip • Sami Production" },
        timestamp: new Date().toISOString(),
      });

    // ── subscription.created ──────────────────────────────────────────────
    } else if (eventType === "subscription.created") {
      const name = [d.customer_first_name, d.customer_last_name].filter(Boolean).join(" ")
                || d.customer_email || "—";

      await sendToDiscord(DISCORD.payhip, {
        title:  "🔔 New Subscription — Payhip",
        color:  COLOR.success,
        fields: [
          { name: "📦 Product",  value: d.product_name || "—", inline: true  },
          { name: "📋 Plan",     value: d.plan_name    || "—", inline: true  },
          { name: "👤 Customer", value: name,                  inline: false },
        ],
        footer:    { text: "Payhip • Sami Production" },
        timestamp: new Date().toISOString(),
      });

    // ── subscription.deleted ──────────────────────────────────────────────
    } else if (eventType === "subscription.deleted") {
      const name = [d.customer_first_name, d.customer_last_name].filter(Boolean).join(" ")
                || d.customer_email || "—";

      await sendToDiscord(DISCORD.payhip, {
        title:  "❌ Subscription Cancelled — Payhip",
        color:  COLOR.refund,
        fields: [
          { name: "📦 Product",  value: d.product_name || "—", inline: true  },
          { name: "📋 Plan",     value: d.plan_name    || "—", inline: true  },
          { name: "👤 Customer", value: name,                  inline: false },
        ],
        footer:    { text: "Payhip • Sami Production" },
        timestamp: new Date().toISOString(),
      });
    }

    console.log(`[Payhip] Event: ${eventType}`);
  } catch (err) {
    console.error("[Payhip] Handler error:", err.message);
  }
});

// ════════════════════════════════════════════════════════════════════════════
// 3. KO-FI
//    POST /webhook/kofi
//
//    Format:  application/x-www-form-urlencoded
//             Body contains a single "data" field which is a JSON string.
//    Auth:    d.verification_token must equal KOFI_TOKEN
//    Price:   Decimal string in major units (e.g. "9.99")
//    Docs:    https://ko-fi.com/manage/webhooks
//
//    d.type values:
//      "Donation"   — one-time donation
//      "Shop Order" — product purchase
//      "Subscription" — recurring subscription
// ════════════════════════════════════════════════════════════════════════════
app.post("/webhook/kofi", async (req, res) => {
  res.sendStatus(200);

  try {
    const raw = req.body.data;
    if (!raw) return;

    const d = JSON.parse(raw);

    // Token verification
    if (KOFI_TOKEN && d.verification_token !== KOFI_TOKEN) {
      console.warn("[Ko-fi] Invalid token — request ignored.");
      return;
    }

    const type      = d.type || "Donation";
    const amount    = formatAmount(d.amount, d.currency);
    const buyerName = d.from_name || "Anonymous";
    let title, extraFields = [];

    if (type === "Shop Order") {
      title = "🛍️ Shop Order — Ko-fi";
      const items = (d.shop_items || []);
      const itemList = items.map(i => {
        const name = i.direct_link_code || i.variation_name || "Item";
        const qty  = i.quantity || 1;
        return `${name} × ${qty}`;
      }).join("\n") || "—";
      extraFields.push({ name: "📦 Items", value: itemList, inline: false });

    } else if (type === "Subscription") {
      title = "🔔 Subscription — Ko-fi";
      extraFields.push({
        name: "📋 Tier", value: d.tier_name || "Default", inline: true
      });
      extraFields.push({
        name: "🔄 First?", value: d.is_first_subscription_payment ? "Yes" : "No", inline: true
      });

    } else {
      title = "☕ Donation — Ko-fi";
      if (d.message) {
        extraFields.push({ name: "💬 Message", value: d.message, inline: false });
      }
    }

    await sendToDiscord(DISCORD.kofi, {
      title,
      color:  COLOR.kofi,
      fields: [
        { name: "💰 Amount", value: amount,    inline: true },
        { name: "👤 From",   value: buyerName, inline: true },
        ...extraFields,
        { name: "🔢 ID", value: d.kofi_transaction_id || "—", inline: true },
      ],
      footer:    { text: "Ko-fi • Sami Production" },
      timestamp: new Date().toISOString(),
    });

    console.log(`[Ko-fi] Event: ${type} — ${amount}`);
  } catch (err) {
    console.error("[Ko-fi] Handler error:", err.message);
  }
});

// ════════════════════════════════════════════════════════════════════════════
// 4. ROBLOX
//    POST /webhook/roblox
//
//    Format:  application/json
//    Auth:    HMAC-SHA256; header "roblox-signature: t=<unix_ts>,v1=<base64_sig>"
//             message = `${timestamp}.${rawBody}`
//             signature = HMAC-SHA256(secret, message) → base64
//    Price:   TotalPrice in USD cents
//    Docs:    https://create.roblox.com/docs/cloud/webhooks/webhook-notifications
//
//    EventType values:
//      "CommerceProductOrderPaid"      — product sold
//      "CommerceProductOrderRefunded"  — product refunded
//      "SubscriptionPurchased"         — subscription started
//      "SubscriptionRenewed"           — subscription renewed
//      "SubscriptionCancelled"         — subscription cancelled
//      "SampleNotification"            — test notification from dashboard
// ════════════════════════════════════════════════════════════════════════════

function verifyRobloxSignature(req) {
  if (!ROBLOX_SECRET) return true; // no secret configured → skip check

  const header = req.headers["roblox-signature"] || "";
  const parts  = header.split(",");
  const tPart  = parts.find(p => p.startsWith("t="));
  const v1Part = parts.find(p => p.startsWith("v1="));

  if (!tPart || !v1Part) {
    console.warn("[Roblox] Missing signature header fields.");
    return false;
  }

  const ts        = tPart.substring(2);
  const signature = v1Part.substring(3);

  // Replay attack prevention: reject requests older than 5 minutes
  const ageMs = Date.now() - parseInt(ts, 10) * 1000;
  if (ageMs > 5 * 60 * 1000) {
    console.warn(`[Roblox] Expired request (age: ${Math.round(ageMs / 1000)}s)`);
    return false;
  }

  const message  = `${ts}.${req.rawBody.toString()}`;
  const expected = crypto
    .createHmac("sha256", ROBLOX_SECRET)
    .update(message)
    .digest("base64");

  return signature === expected;
}

app.post("/webhook/roblox", async (req, res) => {
  res.sendStatus(200);

  try {
    if (!verifyRobloxSignature(req)) {
      console.warn("[Roblox] Signature verification failed — request ignored.");
      return;
    }

    const body      = req.body;
    const eventType = body.EventType   || "";
    const payload   = body.EventPayload || {};
    const eventTime = body.EventTime   || new Date().toISOString();

    // ── CommerceProductOrderPaid ──────────────────────────────────────────
    if (eventType === "CommerceProductOrderPaid") {
      const price = payload.TotalPrice != null
        ? formatCents(payload.TotalPrice, "USD")
        : "—";

      await sendToDiscord(DISCORD.roblox, {
        title:  "🎮 New Sale — Roblox Commerce",
        color:  COLOR.roblox,
        fields: [
          { name: "📦 Product ID",  value: String(payload.ProductId   || "—"), inline: true  },
          { name: "💰 Price (USD)", value: price,                              inline: true  },
          { name: "👤 User ID",     value: String(payload.PurchaserId || "—"), inline: true  },
          { name: "🔢 Order ID",    value: String(payload.OrderId     || "—"), inline: true  },
          { name: "📦 Quantity",    value: String(payload.Quantity    || 1),   inline: true  },
        ],
        footer:    { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });

    // ── CommerceProductOrderRefunded ──────────────────────────────────────
    } else if (eventType === "CommerceProductOrderRefunded") {
      await sendToDiscord(DISCORD.roblox, {
        title:  "↩️ Refund — Roblox Commerce",
        color:  COLOR.refund,
        fields: [
          { name: "🔢 Order ID", value: String(payload.OrderId     || "—"), inline: true },
          { name: "👤 User ID",  value: String(payload.PurchaserId || "—"), inline: true },
        ],
        footer:    { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });

    // ── SubscriptionPurchased ─────────────────────────────────────────────
    } else if (eventType === "SubscriptionPurchased") {
      await sendToDiscord(DISCORD.roblox, {
        title:  "🔔 New Subscription — Roblox",
        color:  COLOR.success,
        fields: [
          { name: "📦 Subscription ID", value: String(payload.SubscriptionId || "—"), inline: true },
          { name: "👤 Subscriber ID",   value: String(payload.SubscriberId   || "—"), inline: true },
        ],
        footer:    { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });

    // ── SubscriptionRenewed ───────────────────────────────────────────────
    } else if (eventType === "SubscriptionRenewed") {
      await sendToDiscord(DISCORD.roblox, {
        title:  "🔄 Subscription Renewed — Roblox",
        color:  COLOR.success,
        fields: [
          { name: "📦 Subscription ID", value: String(payload.SubscriptionId || "—"), inline: true },
          { name: "👤 Subscriber ID",   value: String(payload.SubscriberId   || "—"), inline: true },
        ],
        footer:    { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });

    // ── SubscriptionCancelled ─────────────────────────────────────────────
    } else if (eventType === "SubscriptionCancelled") {
      await sendToDiscord(DISCORD.roblox, {
        title:  "❌ Subscription Cancelled — Roblox",
        color:  COLOR.refund,
        fields: [
          { name: "📦 Subscription ID", value: String(payload.SubscriptionId || "—"), inline: true },
          { name: "👤 Subscriber ID",   value: String(payload.SubscriberId   || "—"), inline: true },
          { name: "📝 Reason",          value: payload.CancellationReason    || "—", inline: false },
        ],
        footer:    { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });

    // ── SampleNotification (test ping from dashboard) ──────────────────────
    } else if (eventType === "SampleNotification") {
      await sendToDiscord(DISCORD.roblox, {
        title:       "🔧 Test Webhook — Roblox",
        color:       COLOR.neutral,
        description: "SampleNotification received successfully ✅\nYour Roblox webhook is configured correctly.",
        footer:      { text: "Roblox Creator • Sami Production" },
        timestamp:   eventTime,
      });
    }

    console.log(`[Roblox] Event: ${eventType}`);
  } catch (err) {
    console.error("[Roblox] Handler error:", err.message);
  }
});

// ════════════════════════════════════════════════════════════════════════════
// 5. BUILTBYBIT
//    POST /webhook/builtbybit
//
//    Format:  application/json  (or application/x-www-form-urlencoded)
//             BuiltByBit uses a placeholder-based body system. You define
//             the JSON body in their dashboard using their placeholders.
//             This server expects the JSON body defined in the README.
//    Auth:    No built-in HMAC. Recommended: include a secret field in the
//             body via a static placeholder, and check it here.
//    Docs:    https://builtbybit.com/wiki/webhooks/
//
//    Expected body (set this as your webhook body in BBB dashboard):
//    {
//      "event":        "{trigger}",
//      "resource_id":  "{resource_id}",
//      "resource_name":"{resource_name}",
//      "buyer_id":     "{member_id}",
//      "buyer_name":   "{member_name}",
//      "price":        "{price}",
//      "currency":     "USD",
//      "secret":       "YOUR_SECRET_HERE"
//    }
// ════════════════════════════════════════════════════════════════════════════

const BBB_SECRET = process.env.BBB_SECRET; // optional — match with body.secret

app.post("/webhook/builtbybit", async (req, res) => {
  res.sendStatus(200);

  try {
    const d = req.body;

    // Optional secret check
    if (BBB_SECRET && d.secret !== BBB_SECRET) {
      console.warn("[BuiltByBit] Invalid secret — request ignored.");
      return;
    }

    const event        = (d.event || "purchase").toLowerCase();
    const resourceName = d.resource_name || "Unknown resource";
    const resourceId   = d.resource_id   || "—";
    const buyerName    = d.buyer_name    || "Unknown buyer";
    const buyerId      = d.buyer_id      || "—";
    const price        = d.price ? `${parseFloat(d.price).toFixed(2)} ${(d.currency || "USD").toUpperCase()}` : "—";

    let title, color;

    if (event.includes("purchase")) {
      title = "🛒 New Purchase — BuiltByBit";
      color = COLOR.builtbybit;
    } else if (event.includes("review")) {
      title = "⭐ New Review — BuiltByBit";
      color = COLOR.builtbybit;
    } else if (event.includes("update")) {
      title = "🔄 Resource Updated — BuiltByBit";
      color = COLOR.neutral;
    } else {
      title = `📢 Event: ${event} — BuiltByBit`;
      color = COLOR.builtbybit;
    }

    await sendToDiscord(DISCORD.builtbybit, {
      title,
      color,
      fields: [
        { name: "📦 Resource",    value: resourceName,      inline: true  },
        { name: "🔢 Resource ID", value: String(resourceId), inline: true  },
        { name: "💰 Price",       value: price,             inline: true  },
        { name: "👤 Buyer",       value: `${buyerName} (ID: ${buyerId})`, inline: false },
      ],
      footer:    { text: "BuiltByBit • Sami Production" },
      timestamp: new Date().toISOString(),
    });

    console.log(`[BuiltByBit] Event: ${event} — ${resourceName}`);
  } catch (err) {
    console.error("[BuiltByBit] Handler error:", err.message);
  }
});

// ════════════════════════════════════════════════════════════════════════════
// HEALTH CHECK
// ════════════════════════════════════════════════════════════════════════════

app.get("/", (_req, res) => {
  res.json({
    status:    "online",
    service:   "Sami Production Webhook Bridge",
    version:   "2.0.0",
    endpoints: [
      "POST /webhook/gumroad",
      "POST /webhook/payhip",
      "POST /webhook/kofi",
      "POST /webhook/roblox",
      "POST /webhook/builtbybit",
    ],
    unsupported: [
      "Envato Market — no webhook/API for sales notifications",
      "itch.io — no webhook for sales (open feature request since 2015)",
    ],
  });
});

// ════════════════════════════════════════════════════════════════════════════
// START
// ════════════════════════════════════════════════════════════════════════════
app.listen(PORT, () => {
  console.log(`[Sami Production Webhook Bridge] Running on port ${PORT}`);
});
