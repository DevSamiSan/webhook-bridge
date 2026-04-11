/**
 * Sami Production - Webhook Bridge
 * Receives webhooks from e-commerce platforms and forwards them to Discord.
 *
 * Supported platforms:
 *   - Gumroad       -> POST /webhook/gumroad
 *   - Payhip        -> POST /webhook/payhip
 *   - Ko-fi         -> POST /webhook/kofi
 *   - Roblox        -> POST /webhook/roblox
 *   - BuiltByBit    -> POST /webhook/builtbybit
 *   - Lemon Squeezy -> POST /webhook/lemonsqueezy
 *   - SellApp       -> POST /webhook/sellapp
 *   - RoMarkets     -> POST /webhook/romarkets
 *   - ClearlyDev    -> POST /webhook/clearlydev
 *   - ParcelRoblox  -> POST /webhook/parcelroblox
 *   - Veinyard      -> POST /webhook/veinyard
 */

const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({
  verify: (req, _res, buf) => { req.rawBody = buf; }
}));
app.use(express.urlencoded({
  extended: true,
  verify: (req, _res, buf) => { req.rawBody = buf; }
}));

const DISCORD = {
  gumroad: process.env.DISCORD_GUMROAD_URL,
  payhip: process.env.DISCORD_PAYHIP_URL,
  kofi: process.env.DISCORD_KOFI_URL,
  roblox: process.env.DISCORD_ROBLOX_URL,
  builtbybit: process.env.DISCORD_BUILTBYBIT_URL,
  lemonsqueezy: process.env.DISCORD_LEMONSQUEEZY_URL,
  sellapp: process.env.DISCORD_SELLAPP_URL,
  romarkets: process.env.DISCORD_ROMARKETS_URL,
  clearlydev: process.env.DISCORD_CLEARLYDEV_URL,
  parcelroblox: process.env.DISCORD_PARCELROBLOX_URL,
  veinyard: process.env.DISCORD_VEINYARD_URL,
};

const PAYHIP_API_KEY = process.env.PAYHIP_API_KEY;
const KOFI_TOKEN = process.env.KOFI_TOKEN;
const ROBLOX_SECRET = process.env.ROBLOX_SECRET;
const BBB_SECRET = process.env.BBB_SECRET;
const LEMONSQUEEZY_SECRET = process.env.LEMONSQUEEZY_SECRET;
const SELLAPP_SECRET = process.env.SELLAPP_SECRET;
const ROMARKETS_SECRET = process.env.ROMARKETS_SECRET;
const CLEARLYDEV_SECRET = process.env.CLEARLYDEV_SECRET;
const PARCELROBLOX_SECRET = process.env.PARCELROBLOX_SECRET;
const VEINYARD_SECRET = process.env.VEINYARD_SECRET;

const COLOR = {
  gumroad: 0xFF90E8,
  payhip: 0x36A3F7,
  kofi: 0xFF5E5B,
  roblox: 0x00A2FF,
  builtbybit: 0xF5A623,
  lemonsqueezy: 0xF5C542,
  sellapp: 0x6C5CE7,
  romarkets: 0x3B82F6,
  clearlydev: 0x14B8A6,
  parcelroblox: 0x2563EB,
  veinyard: 0x7C3AED,
  refund: 0xFF4444,
  success: 0x00CC88,
  neutral: 0x888888,
};

async function sendToDiscord(url, embed) {
  if (!url) {
    console.error("[Discord] Webhook URL is not configured.");
    return;
  }

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ embeds: [embed] }),
    });

    if (!res.ok) {
      const text = await res.text();
      console.error(`[Discord] Error ${res.status}: ${text}`);
    }
  } catch (err) {
    console.error("[Discord] Fetch failed:", err.message);
  }
}

function formatCents(cents, currency = "USD") {
  return `${(Number(cents || 0) / 100).toFixed(2)} ${String(currency || "USD").toUpperCase()}`;
}

function formatAmount(amount, currency = "USD") {
  return `${Number(amount || 0).toFixed(2)} ${String(currency || "USD").toUpperCase()}`;
}

function pickFirst(...values) {
  for (const value of values) {
    if (value !== undefined && value !== null && value !== "") return value;
  }
  return null;
}

function timingSafeTextEqual(left, right) {
  if (!left || !right) return false;

  const a = Buffer.from(String(left), "utf8");
  const b = Buffer.from(String(right), "utf8");

  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function verifyHmacHexSignature(rawBody, secret, signature) {
  if (!secret) return true;
  if (!rawBody || !signature) return false;

  const expected = crypto
    .createHmac("sha256", secret)
    .update(rawBody)
    .digest("hex");

  return timingSafeTextEqual(expected, String(signature).trim());
}

function verifyGenericSecret(req, expectedSecret) {
  if (!expectedSecret) return true;

  const auth = req.headers.authorization || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const provided = pickFirst(
    req.headers["x-webhook-secret"],
    req.headers["x-platform-secret"],
    req.headers["x-signature"],
    bearer,
    req.body && req.body.secret
  );

  return String(provided || "") === expectedSecret;
}

function formatGenericMoney(value, currency) {
  if (value === undefined || value === null || value === "") return null;

  const numeric = Number(value);
  if (Number.isNaN(numeric)) {
    return currency ? `${value} ${String(currency).toUpperCase()}` : String(value);
  }

  return `${numeric.toFixed(2)} ${String(currency || "USD").toUpperCase()}`;
}

function buildGenericDiscordFields(payload) {
  const buyerName = pickFirst(
    payload.buyer_name,
    payload.customer_name,
    payload.customer,
    payload.username,
    payload.user_name,
    payload.user,
    payload.from_name
  );
  const buyerEmail = pickFirst(
    payload.email,
    payload.customer_email,
    payload.user_email,
    payload.buyer_email
  );
  const itemName = pickFirst(
    payload.product_name,
    payload.resource_name,
    payload.item_name,
    payload.title,
    payload.name,
    payload.product,
    payload.resource
  );
  const reference = pickFirst(
    payload.order_id,
    payload.transaction_id,
    payload.invoice_id,
    payload.id,
    payload.reference
  );
  const eventName = pickFirst(payload.event, payload.type, payload.status);
  const amount = formatGenericMoney(
    pickFirst(payload.price, payload.amount, payload.total, payload.value),
    payload.currency
  );

  const fields = [];

  if (itemName) fields.push({ name: "Item", value: String(itemName), inline: true });
  if (amount) fields.push({ name: "Amount", value: amount, inline: true });
  if (buyerName || buyerEmail) {
    fields.push({
      name: "Buyer",
      value: buyerName && buyerEmail ? `${buyerName} (${buyerEmail})` : String(buyerName || buyerEmail),
      inline: false,
    });
  }
  if (reference) fields.push({ name: "Reference", value: String(reference), inline: true });
  if (eventName) fields.push({ name: "Event", value: String(eventName), inline: true });

  return fields;
}

async function sendGenericPlatformWebhook(platformKey, displayName, req, secret) {
  if (!verifyGenericSecret(req, secret)) {
    console.warn(`[${displayName}] Invalid secret - request ignored.`);
    return;
  }

  const payload = req.body || {};
  const eventName = pickFirst(payload.event, payload.type, payload.status, "received");
  const fields = buildGenericDiscordFields(payload);

  if (!fields.length) {
    fields.push({
      name: "Payload",
      value: `\`\`\`json\n${JSON.stringify(payload, null, 2).slice(0, 900)}\n\`\`\``,
      inline: false,
    });
  }

  await sendToDiscord(DISCORD[platformKey], {
    title: `${displayName} - ${eventName}`,
    color: COLOR[platformKey] || COLOR.neutral,
    fields,
    footer: { text: `${displayName} • Sami Production` },
    timestamp: new Date().toISOString(),
  });

  console.log(`[${displayName}] Event: ${eventName}`);
}

app.post("/webhook/gumroad", async (req, res) => {
  res.sendStatus(200);

  try {
    const d = req.body;
    const refunded = d.refunded === "true";

    await sendToDiscord(DISCORD.gumroad, {
      title: refunded ? "Refund - Gumroad" : "New Sale - Gumroad",
      color: refunded ? COLOR.refund : COLOR.gumroad,
      fields: [
        { name: "Product", value: d.product_name || "Unknown product", inline: true },
        { name: "Price", value: formatCents(d.price || 0, d.currency), inline: true },
        { name: "Quantity", value: String(d.quantity || 1), inline: true },
        {
          name: "Buyer",
          value: `${d.full_name || "Unknown buyer"} (${d.email || "-"})`,
          inline: false,
        },
        { name: "Order ID", value: d.sale_id || d.order_id || "-", inline: true },
      ],
      footer: { text: "Gumroad • Sami Production" },
      timestamp: new Date().toISOString(),
    });

    console.log(`[Gumroad] ${refunded ? "Refund" : "Sale"}: ${d.product_name || "Unknown product"}`);
  } catch (err) {
    console.error("[Gumroad] Handler error:", err.message);
  }
});

app.post("/webhook/payhip", async (req, res) => {
  res.sendStatus(200);

  try {
    const d = req.body;

    if (PAYHIP_API_KEY) {
      const expected = crypto.createHash("sha256").update(PAYHIP_API_KEY).digest("hex");
      if (!timingSafeTextEqual(expected, d.signature)) {
        console.warn("[Payhip] Invalid signature - request ignored.");
        return;
      }
    }

    const eventType = d.type || "paid";

    if (eventType === "paid") {
      const items = Array.isArray(d.items) ? d.items : [];
      const productNames = items.map((item) => item.product_name).filter(Boolean).join(", ") || "Unknown product";

      await sendToDiscord(DISCORD.payhip, {
        title: "New Sale - Payhip",
        color: COLOR.payhip,
        fields: [
          { name: "Product", value: productNames, inline: true },
          { name: "Price", value: formatCents(d.price || 0, d.currency), inline: true },
          { name: "Buyer", value: d.email || "-", inline: false },
          { name: "Transaction", value: d.id || "-", inline: true },
          { name: "Payment Type", value: d.payment_type || "-", inline: true },
        ],
        footer: { text: "Payhip • Sami Production" },
        timestamp: new Date().toISOString(),
      });
    } else if (eventType === "refunded") {
      await sendToDiscord(DISCORD.payhip, {
        title: "Refund - Payhip",
        color: COLOR.refund,
        fields: [
          { name: "Original Price", value: formatCents(d.price || 0, d.currency), inline: true },
          { name: "Refunded", value: formatCents(d.amount_refunded || 0, d.currency), inline: true },
          { name: "Customer", value: d.email || "-", inline: false },
          { name: "Transaction", value: d.id || "-", inline: true },
        ],
        footer: { text: "Payhip • Sami Production" },
        timestamp: new Date().toISOString(),
      });
    } else if (eventType === "subscription.created") {
      const customer = [d.customer_first_name, d.customer_last_name].filter(Boolean).join(" ") || d.customer_email || "-";

      await sendToDiscord(DISCORD.payhip, {
        title: "New Subscription - Payhip",
        color: COLOR.success,
        fields: [
          { name: "Product", value: d.product_name || "-", inline: true },
          { name: "Plan", value: d.plan_name || "-", inline: true },
          { name: "Customer", value: customer, inline: false },
        ],
        footer: { text: "Payhip • Sami Production" },
        timestamp: new Date().toISOString(),
      });
    } else if (eventType === "subscription.deleted") {
      const customer = [d.customer_first_name, d.customer_last_name].filter(Boolean).join(" ") || d.customer_email || "-";

      await sendToDiscord(DISCORD.payhip, {
        title: "Subscription Cancelled - Payhip",
        color: COLOR.refund,
        fields: [
          { name: "Product", value: d.product_name || "-", inline: true },
          { name: "Plan", value: d.plan_name || "-", inline: true },
          { name: "Customer", value: customer, inline: false },
        ],
        footer: { text: "Payhip • Sami Production" },
        timestamp: new Date().toISOString(),
      });
    }

    console.log(`[Payhip] Event: ${eventType}`);
  } catch (err) {
    console.error("[Payhip] Handler error:", err.message);
  }
});

app.post("/webhook/kofi", async (req, res) => {
  res.sendStatus(200);

  try {
    const raw = req.body.data;
    if (!raw) return;

    const d = JSON.parse(raw);

    if (KOFI_TOKEN && d.verification_token !== KOFI_TOKEN) {
      console.warn("[Ko-fi] Invalid token - request ignored.");
      return;
    }

    const type = d.type || "Donation";
    const fields = [
      { name: "Amount", value: formatAmount(d.amount, d.currency), inline: true },
      { name: "From", value: d.from_name || "Anonymous", inline: true },
      { name: "ID", value: d.kofi_transaction_id || "-", inline: true },
    ];

    if (type === "Shop Order") {
      const itemList = (d.shop_items || []).map((item) => {
        const name = item.direct_link_code || item.variation_name || "Item";
        return `${name} x ${item.quantity || 1}`;
      }).join("\n") || "-";
      fields.splice(2, 0, { name: "Items", value: itemList, inline: false });
    } else if (type === "Subscription") {
      fields.splice(2, 0,
        { name: "Tier", value: d.tier_name || "Default", inline: true },
        { name: "First Payment", value: d.is_first_subscription_payment ? "Yes" : "No", inline: true }
      );
    } else if (d.message) {
      fields.splice(2, 0, { name: "Message", value: d.message, inline: false });
    }

    await sendToDiscord(DISCORD.kofi, {
      title: `${type} - Ko-fi`,
      color: COLOR.kofi,
      fields,
      footer: { text: "Ko-fi • Sami Production" },
      timestamp: new Date().toISOString(),
    });

    console.log(`[Ko-fi] Event: ${type}`);
  } catch (err) {
    console.error("[Ko-fi] Handler error:", err.message);
  }
});

function verifyRobloxSignature(req) {
  if (!ROBLOX_SECRET) return true;

  const header = req.headers["roblox-signature"] || "";
  const parts = header.split(",");
  const tPart = parts.find((part) => part.startsWith("t="));
  const v1Part = parts.find((part) => part.startsWith("v1="));

  if (!tPart || !v1Part || !req.rawBody) return false;

  const ts = tPart.slice(2);
  const signature = v1Part.slice(3);
  const ageMs = Date.now() - Number(ts) * 1000;

  if (!Number.isFinite(ageMs) || ageMs > 5 * 60 * 1000) return false;

  const expected = crypto
    .createHmac("sha256", ROBLOX_SECRET)
    .update(`${ts}.${req.rawBody.toString()}`)
    .digest("base64");

  return signature === expected;
}

app.post("/webhook/roblox", async (req, res) => {
  res.sendStatus(200);

  try {
    if (!verifyRobloxSignature(req)) {
      console.warn("[Roblox] Signature verification failed - request ignored.");
      return;
    }

    const body = req.body || {};
    const eventType = body.EventType || "";
    const payload = body.EventPayload || {};
    const eventTime = body.EventTime || new Date().toISOString();

    if (eventType === "CommerceProductOrderPaid") {
      await sendToDiscord(DISCORD.roblox, {
        title: "New Sale - Roblox Commerce",
        color: COLOR.roblox,
        fields: [
          { name: "Product ID", value: String(payload.ProductId || "-"), inline: true },
          { name: "Price", value: payload.TotalPrice != null ? formatCents(payload.TotalPrice, "USD") : "-", inline: true },
          { name: "User ID", value: String(payload.PurchaserId || "-"), inline: true },
          { name: "Order ID", value: String(payload.OrderId || "-"), inline: true },
          { name: "Quantity", value: String(payload.Quantity || 1), inline: true },
        ],
        footer: { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });
    } else if (eventType === "CommerceProductOrderRefunded") {
      await sendToDiscord(DISCORD.roblox, {
        title: "Refund - Roblox Commerce",
        color: COLOR.refund,
        fields: [
          { name: "Order ID", value: String(payload.OrderId || "-"), inline: true },
          { name: "User ID", value: String(payload.PurchaserId || "-"), inline: true },
        ],
        footer: { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });
    } else if (eventType === "SubscriptionPurchased") {
      await sendToDiscord(DISCORD.roblox, {
        title: "New Subscription - Roblox",
        color: COLOR.success,
        fields: [
          { name: "Subscription ID", value: String(payload.SubscriptionId || "-"), inline: true },
          { name: "Subscriber ID", value: String(payload.SubscriberId || "-"), inline: true },
        ],
        footer: { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });
    } else if (eventType === "SubscriptionRenewed") {
      await sendToDiscord(DISCORD.roblox, {
        title: "Subscription Renewed - Roblox",
        color: COLOR.success,
        fields: [
          { name: "Subscription ID", value: String(payload.SubscriptionId || "-"), inline: true },
          { name: "Subscriber ID", value: String(payload.SubscriberId || "-"), inline: true },
        ],
        footer: { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });
    } else if (eventType === "SubscriptionCancelled") {
      await sendToDiscord(DISCORD.roblox, {
        title: "Subscription Cancelled - Roblox",
        color: COLOR.refund,
        fields: [
          { name: "Subscription ID", value: String(payload.SubscriptionId || "-"), inline: true },
          { name: "Subscriber ID", value: String(payload.SubscriberId || "-"), inline: true },
          { name: "Reason", value: payload.CancellationReason || "-", inline: false },
        ],
        footer: { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });
    } else if (eventType === "SampleNotification") {
      await sendToDiscord(DISCORD.roblox, {
        title: "Test Webhook - Roblox",
        color: COLOR.neutral,
        description: "SampleNotification received successfully.",
        footer: { text: "Roblox Creator • Sami Production" },
        timestamp: eventTime,
      });
    }

    console.log(`[Roblox] Event: ${eventType}`);
  } catch (err) {
    console.error("[Roblox] Handler error:", err.message);
  }
});

app.post("/webhook/builtbybit", async (req, res) => {
  res.sendStatus(200);

  try {
    const d = req.body || {};

    if (BBB_SECRET && d.secret !== BBB_SECRET) {
      console.warn("[BuiltByBit] Invalid secret - request ignored.");
      return;
    }

    const event = String(d.event || "purchase").toLowerCase();
    let title = `Event: ${event} - BuiltByBit`;
    let color = COLOR.builtbybit;

    if (event.includes("purchase")) {
      title = "New Purchase - BuiltByBit";
    } else if (event.includes("review")) {
      title = "New Review - BuiltByBit";
    } else if (event.includes("update")) {
      title = "Resource Updated - BuiltByBit";
      color = COLOR.neutral;
    }

    await sendToDiscord(DISCORD.builtbybit, {
      title,
      color,
      fields: [
        { name: "Resource", value: d.resource_name || "Unknown resource", inline: true },
        { name: "Resource ID", value: String(d.resource_id || "-"), inline: true },
        { name: "Price", value: d.price ? formatAmount(d.price, d.currency || "USD") : "-", inline: true },
        { name: "Buyer", value: `${d.buyer_name || "Unknown buyer"} (ID: ${d.buyer_id || "-"})`, inline: false },
      ],
      footer: { text: "BuiltByBit • Sami Production" },
      timestamp: new Date().toISOString(),
    });

    console.log(`[BuiltByBit] Event: ${event}`);
  } catch (err) {
    console.error("[BuiltByBit] Handler error:", err.message);
  }
});

app.post("/webhook/lemonsqueezy", async (req, res) => {
  res.sendStatus(200);

  try {
    const signature = req.headers["x-signature"];
    if (!verifyHmacHexSignature(req.rawBody, LEMONSQUEEZY_SECRET, signature)) {
      console.warn("[Lemon Squeezy] Invalid signature - request ignored.");
      return;
    }

    const body = req.body || {};
    const meta = body.meta || {};
    const data = body.data || {};
    const attrs = data.attributes || {};
    const eventName = meta.event_name || req.headers["x-event-name"] || "unknown";

    const amount = pickFirst(
      attrs.total_formatted,
      attrs.subtotal_formatted,
      attrs.total != null ? formatAmount(attrs.total, attrs.currency) : null,
      attrs.total_usd != null ? formatCents(attrs.total_usd, "USD") : null
    ) || "-";

    const productName = pickFirst(
      attrs.product_name,
      attrs.first_order_item && attrs.first_order_item.product_name,
      attrs.variant_name,
      attrs.name
    ) || "Unknown product";

    const customer = [attrs.user_name, attrs.user_email].filter(Boolean).join(" ") ||
      attrs.customer_name ||
      attrs.customer_email ||
      "-";

    const titleMap = {
      order_created: "New Order - Lemon Squeezy",
      order_refunded: "Refund - Lemon Squeezy",
      subscription_created: "Subscription Started - Lemon Squeezy",
      subscription_cancelled: "Subscription Cancelled - Lemon Squeezy",
      subscription_resumed: "Subscription Resumed - Lemon Squeezy",
      subscription_expired: "Subscription Expired - Lemon Squeezy",
      subscription_paused: "Subscription Paused - Lemon Squeezy",
      subscription_unpaused: "Subscription Unpaused - Lemon Squeezy",
      subscription_payment_success: "Subscription Payment - Lemon Squeezy",
      subscription_payment_failed: "Payment Failed - Lemon Squeezy",
      subscription_payment_recovered: "Payment Recovered - Lemon Squeezy",
      license_key_created: "License Created - Lemon Squeezy",
      license_key_updated: "License Updated - Lemon Squeezy",
    };

    const color = /refunded|cancelled|failed|expired/i.test(eventName)
      ? COLOR.refund
      : /created|success|recovered|resumed|unpaused/i.test(eventName)
        ? COLOR.success
        : COLOR.lemonsqueezy;

    const fields = [
      { name: "Event", value: String(eventName), inline: true },
      { name: "Item", value: String(productName), inline: true },
      { name: "Amount", value: String(amount), inline: true },
      { name: "Customer", value: customer, inline: false },
      { name: "Reference", value: String(pickFirst(attrs.identifier, attrs.order_number, attrs.subscription_id, data.id, "-")), inline: true },
    ];

    if (attrs.status || attrs.status_formatted) {
      fields.push({ name: "Status", value: String(attrs.status_formatted || attrs.status), inline: true });
    }

    await sendToDiscord(DISCORD.lemonsqueezy, {
      title: titleMap[eventName] || `Event: ${eventName} - Lemon Squeezy`,
      color,
      fields,
      footer: { text: "Lemon Squeezy • Sami Production" },
      timestamp: attrs.created_at || attrs.updated_at || new Date().toISOString(),
    });

    console.log(`[Lemon Squeezy] Event: ${eventName}`);
  } catch (err) {
    console.error("[Lemon Squeezy] Handler error:", err.message);
  }
});

app.post("/webhook/sellapp", async (req, res) => {
  res.sendStatus(200);

  try {
    const signature = req.headers.signature;
    if (!verifyHmacHexSignature(req.rawBody, SELLAPP_SECRET, signature)) {
      console.warn("[SellApp] Invalid signature - request ignored.");
      return;
    }

    const body = req.body || {};
    const eventName = body.event || "unknown";
    const data = body.data || {};
    const paymentData = (((data.payment || {}).gateway || {}).data) || {};
    const totalData = (paymentData.total || {});
    const inclusiveTotal = pickFirst(totalData.inclusive, totalData.base, data.total, data.price);
    const currency = pickFirst(totalData.currency, paymentData.currency, data.currency, "USD");

    const titleMap = {
      "order.created": "Order Created - SellApp",
      "order.completed": "Order Completed - SellApp",
      "order.disputed": "Order Disputed - SellApp",
      "feedback.created": "Feedback Created - SellApp",
      "ticket_message.created": "Ticket Message - SellApp",
      "cash_app.payment_requires_attention": "Payment Requires Attention - SellApp",
    };

    const itemName = pickFirst(
      data.product_title,
      data.title,
      data.product && data.product.title,
      paymentData.product_title
    ) || "Unknown product";

    const buyer = pickFirst(
      data.customer_email,
      paymentData.customer_email,
      data.email
    ) || "-";

    const fields = [
      { name: "Event", value: String(eventName), inline: true },
      { name: "Item", value: String(itemName), inline: true },
      {
        name: "Amount",
        value: inclusiveTotal != null ? formatCents(inclusiveTotal, currency) : "-",
        inline: true,
      },
      { name: "Buyer", value: String(buyer), inline: false },
      {
        name: "Reference",
        value: String(pickFirst(paymentData.transaction_id, data.uniqid, data.id, "-")),
        inline: true,
      },
    ];

    if (data.status) {
      fields.push({ name: "Status", value: String(data.status), inline: true });
    }

    await sendToDiscord(DISCORD.sellapp, {
      title: titleMap[eventName] || `Event: ${eventName} - SellApp`,
      color: /disputed|attention/i.test(eventName) ? COLOR.refund : COLOR.sellapp,
      fields,
      footer: { text: "SellApp • Sami Production" },
      timestamp: data.created_at || data.updated_at || new Date().toISOString(),
    });

    console.log(`[SellApp] Event: ${eventName}`);
  } catch (err) {
    console.error("[SellApp] Handler error:", err.message);
  }
});

app.post("/webhook/romarkets", async (req, res) => {
  res.sendStatus(200);

  try {
    await sendGenericPlatformWebhook("romarkets", "RoMarkets", req, ROMARKETS_SECRET);
  } catch (err) {
    console.error("[RoMarkets] Handler error:", err.message);
  }
});

app.post("/webhook/clearlydev", async (req, res) => {
  res.sendStatus(200);

  try {
    await sendGenericPlatformWebhook("clearlydev", "ClearlyDev", req, CLEARLYDEV_SECRET);
  } catch (err) {
    console.error("[ClearlyDev] Handler error:", err.message);
  }
});

app.post("/webhook/parcelroblox", async (req, res) => {
  res.sendStatus(200);

  try {
    await sendGenericPlatformWebhook("parcelroblox", "ParcelRoblox", req, PARCELROBLOX_SECRET);
  } catch (err) {
    console.error("[ParcelRoblox] Handler error:", err.message);
  }
});

app.post("/webhook/veinyard", async (req, res) => {
  res.sendStatus(200);

  try {
    await sendGenericPlatformWebhook("veinyard", "Veinyard", req, VEINYARD_SECRET);
  } catch (err) {
    console.error("[Veinyard] Handler error:", err.message);
  }
});

app.get("/", (_req, res) => {
  res.json({
    status: "online",
    service: "Sami Production Webhook Bridge",
    version: "2.1.0",
    endpoints: [
      "POST /webhook/gumroad",
      "POST /webhook/payhip",
      "POST /webhook/kofi",
      "POST /webhook/roblox",
      "POST /webhook/builtbybit",
      "POST /webhook/lemonsqueezy",
      "POST /webhook/sellapp",
      "POST /webhook/romarkets",
      "POST /webhook/clearlydev",
      "POST /webhook/parcelroblox",
      "POST /webhook/veinyard",
    ],
    notes: [
      "Lemon Squeezy and SellApp are implemented with official webhook signature checks.",
      "RoMarkets, ClearlyDev, ParcelRoblox, and Veinyard are flexible generic receivers with optional shared secrets.",
    ],
    unsupported: [
      "Envato Market - no webhook/API for sales notifications",
      "itch.io - no webhook for sales",
    ],
  });
});

app.listen(PORT, () => {
  console.log(`[Sami Production Webhook Bridge] Running on port ${PORT}`);
});
