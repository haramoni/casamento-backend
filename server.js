import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import dotenv from "dotenv";
import express from "express";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..");
const frontendRoot = path.join(projectRoot, "casamento-frontend");

const app = express();
const port = Number(process.env.PORT || 3000);
const giftsPath = path.join(frontendRoot, "gifts.json");
const eventLogPath = path.join(__dirname, "data", "payment-events.jsonl");

app.disable("x-powered-by");

function getEnv(name) {
  return process.env[name]?.trim();
}

function getAllowedOrigins() {
  const configured = getEnv("FRONTEND_ORIGINS");

  if (!configured) {
    return new Set([
      "https://casamentojuliaguilherme.com",
      "https://www.casamentojuliaguilherme.com",
      "http://localhost:3000",
      "http://127.0.0.1:3000",
      "http://localhost:5500",
      "http://127.0.0.1:5500",
    ]);
  }

  return new Set(
    configured
      .split(",")
      .map((origin) => origin.trim())
      .filter(Boolean),
  );
}

function corsMiddleware(req, res, next) {
  const allowedOrigins = getAllowedOrigins();
  const requestOrigin = req.get("origin");

  if (requestOrigin && allowedOrigins.has(requestOrigin)) {
    res.setHeader("Access-Control-Allow-Origin", requestOrigin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization",
    );
  }

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  return next();
}

app.use(corsMiddleware);
app.use(express.json({ limit: "20kb" }));
app.use(express.static(frontendRoot, { extensions: ["html"] }));

function ensureEventLogDir() {
  fs.mkdirSync(path.dirname(eventLogPath), { recursive: true });
}

function readGiftData() {
  return JSON.parse(fs.readFileSync(giftsPath, "utf8"));
}

function appendEventLog(payload) {
  ensureEventLogDir();
  fs.appendFileSync(eventLogPath, `${JSON.stringify(payload)}\n`, "utf8");
}

function getBaseUrl(req) {
  const configured = getEnv("PUBLIC_BASE_URL");
  if (configured) return configured.replace(/\/$/, "");

  return `${req.protocol}://${req.get("host")}`;
}

function requireMercadoPagoToken(res) {
  const accessToken = getEnv("MERCADO_PAGO_ACCESS_TOKEN");

  if (!accessToken) {
    res.status(500).json({
      error:
        "MERCADO_PAGO_ACCESS_TOKEN não configurado. Preencha o arquivo .env antes de testar o checkout.",
    });
    return null;
  }

  return accessToken;
}

function normalizeInstallmentsLabel(gift) {
  const match = gift.installments?.match(/(\d+)/);
  return match ? Number(match[1]) : undefined;
}

function buildPreferencePayload({ gift, baseUrl }) {
  const maxInstallments = normalizeInstallmentsLabel(gift);

  return {
    items: [
      {
        id: gift.id,
        title: gift.name,
        description: gift.description,
        quantity: 1,
        currency_id: "BRL",
        unit_price: gift.price,
      },
    ],
    external_reference: `gift:${gift.id}`,
    statement_descriptor: "CASAMENTO JG",
    back_urls: {
      success: `${baseUrl}/obrigado.html?status=success&gift=${encodeURIComponent(
        gift.id,
      )}`,
      failure: `${baseUrl}/obrigado.html?status=failure&gift=${encodeURIComponent(
        gift.id,
      )}`,
      pending: `${baseUrl}/obrigado.html?status=pending&gift=${encodeURIComponent(
        gift.id,
      )}`,
    },
    auto_return: "approved",
    notification_url: `${baseUrl}/api/mercado-pago/webhook`,
    payment_methods: {
      installments: maxInstallments,
    },
    metadata: {
      gift_id: gift.id,
      gift_name: gift.name,
      source: "site-casamento",
    },
  };
}

function parseSignatureHeader(signatureHeader) {
  if (!signatureHeader) return {};

  return signatureHeader.split(",").reduce((accumulator, part) => {
    const [key, value] = part.split("=");
    if (key && value) accumulator[key.trim()] = value.trim();
    return accumulator;
  }, {});
}

function verifyMercadoPagoWebhook(req) {
  const secret = getEnv("MERCADO_PAGO_WEBHOOK_SECRET");
  if (!secret) return true;

  const signatureHeader = req.get("x-signature");
  const requestId = req.get("x-request-id");
  const { ts, v1 } = parseSignatureHeader(signatureHeader);
  const bodyId = req.body?.data?.id;
  const queryId = req.query["data.id"] || req.query.id;
  const dataId = bodyId || queryId;

  if (!ts || !v1 || !requestId || !dataId) {
    return false;
  }

  const manifest = `id:${dataId};request-id:${requestId};ts:${ts};`;
  const expected = crypto
    .createHmac("sha256", secret)
    .update(manifest)
    .digest("hex");

  return expected === v1;
}

async function fetchMercadoPagoPayment({ paymentId, accessToken }) {
  const response = await fetch(
    `https://api.mercadopago.com/v1/payments/${paymentId}`,
    {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    },
  );

  if (!response.ok) {
    throw new Error(`Falha ao consultar pagamento ${paymentId}.`);
  }

  return response.json();
}

app.post("/api/mercado-pago/checkout", async (req, res) => {
  const accessToken = requireMercadoPagoToken(res);
  if (!accessToken) return;

  const { giftId } = req.body ?? {};

  if (!giftId || typeof giftId !== "string") {
    return res.status(400).json({ error: "giftId é obrigatório." });
  }

  const giftData = readGiftData();
  const gift = giftData.gifts.find((item) => item.id === giftId);

  if (!gift) {
    return res.status(404).json({ error: "Presente não encontrado." });
  }

  const baseUrl = getBaseUrl(req);
  const payload = buildPreferencePayload({ gift, baseUrl });

  try {
    const response = await fetch(
      "https://api.mercadopago.com/checkout/preferences",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      },
    );

    const data = await response.json();

    if (!response.ok) {
      return res.status(502).json({
        error: "Mercado Pago recusou a criação da preferência.",
        details: data,
      });
    }

    return res.json({
      preferenceId: data.id,
      checkoutUrl: data.init_point,
      sandboxCheckoutUrl: data.sandbox_init_point,
    });
  } catch (error) {
    return res.status(500).json({
      error: "Não foi possível iniciar o checkout do Mercado Pago.",
    });
  }
});

app.post("/api/mercado-pago/webhook", async (req, res) => {
  const accessToken = requireMercadoPagoToken(res);
  if (!accessToken) return;

  const topic = req.body?.type || req.query.topic || req.query.type;
  const paymentId = req.body?.data?.id || req.query["data.id"] || req.query.id;

  appendEventLog({
    receivedAt: new Date().toISOString(),
    topic,
    paymentId,
    body: req.body,
    query: req.query,
  });

  if (topic !== "payment" || !paymentId) {
    return res.status(200).json({ ok: true });
  }

  try {
    const payment = await fetchMercadoPagoPayment({ paymentId, accessToken });

    appendEventLog({
      processedAt: new Date().toISOString(),
      paymentId,
      status: payment.status,
      statusDetail: payment.status_detail,
      externalReference: payment.external_reference,
      transactionAmount: payment.transaction_amount,
    });

    return res.status(200).json({ ok: true });
  } catch (error) {
    appendEventLog({
      processedAt: new Date().toISOString(),
      paymentId,
      error: error.message,
    });

    return res.status(200).json({ ok: true });
  }
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true });
});

app.listen(port, () => {
  console.log(`Servidor rodando em http://localhost:${port}`);
});
