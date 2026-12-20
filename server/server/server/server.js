
import express from "express";
import crypto from "node:crypto";

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET;
const SIGNING_SECRET = process.env.SIGNING_SECRET;

if (!ADMIN_SECRET || !SIGNING_SECRET) {
  throw new Error("Configurare ADMIN_SECRET e SIGNING_SECRET");
}

const licenses = new Map();

function authenticate(req, res, next) {
  if (req.get("authorization") !== `Bearer ${ADMIN_SECRET}`) {
    return res.status(401).json({ error: "Non autorizzato" });
  }
  next();
}

app.get("/health", (_req, res) => {
  res.json({ status: "ok", service: "CineSearch PRO" });
});

app.post("/admin/licenses", authenticate, (req, res) => {
  const key = crypto.randomBytes(24).toString("hex").toUpperCase();
  licenses.set(key, { active: true, device: null });

  res.json({ key });
});

app.post("/activate", (req, res) => {
  const { key, deviceId } = req.body || {};

  if (typeof key !== "string" ||
      typeof deviceId !== "string" ||
      deviceId.length < 16 ||
      deviceId.length > 128) {
    return res.status(400).json({ error: "Dati non validi" });
  }

  const license = licenses.get(key);

  if (!license || !license.active) {
    return res.status(403).json({ error: "Licenza non valida" });
  }

  if (license.device && license.device !== deviceId) {
    return res.status(403).json({ error: "Licenza già associata a un altro PC" });
  }

  license.device = deviceId;

  const payload = JSON.stringify({
    key,
    deviceId,
    activatedAt: Date.now()
  });

  const signature = crypto
    .createHmac("sha256", SIGNING_SECRET)
    .update(payload)
    .digest("hex");

  res.json({ activated: true, payload, signature });
});

app.listen(PORT, () => {
  console.log(`CineSearch PRO server on port ${PORT}`);
});
