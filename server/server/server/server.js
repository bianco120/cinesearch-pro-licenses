

import express from "express";
import crypto from "node:crypto";
import { createClient } from "@supabase/supabase-js";

const app = express();
app.use(express.json({ limit: "10kb" }));

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SECRET_KEY
);

const ADMIN_SECRET = process.env.ADMIN_SECRET;

if (!ADMIN_SECRET) {
  throw new Error("ADMIN_SECRET mancante");
}

function adminAuth(req, res, next) {
  if (req.get("authorization") !== `Bearer ${ADMIN_SECRET}`) {
    return res.status(401).json({ error: "Non autorizzato" });
  }
  next();
}

function hash(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

// Generazione di una nuova licenza
app.post("/admin/licenses", adminAuth, async (_req, res) => {
  try {
    const key = crypto.randomBytes(24).toString("hex").toUpperCase();

    const { error } = await supabase
      .from("licenses")
      .insert({ key_hash: hash(key) });

    if (error) throw error;

    res.json({ key });
  } catch {
    res.status(500).json({ error: "Errore nella creazione della licenza" });
  }
});

// Verifica e attivazione della licenza
app.post("/activate", async (req, res) => {
  const { key, deviceId } = req.body || {};

  if (
    typeof key !== "string" ||
    typeof deviceId !== "string" ||
    key.length > 128 ||
    deviceId.length < 16 ||
    deviceId.length > 128
  ) {
    return res.status(400).json({ error: "Dati non validi" });
  }

  try {
    const { data, error } = await supabase
      .from("licenses")
      .select("id, device_hash, active")
      .eq("key_hash", hash(key))
      .maybeSingle();

    if (error) throw error;

    if (!data || !data.active) {
      return res.status(403).json({ error: "Licenza non valida" });
    }

    const deviceHash = hash(deviceId);

    if (data.device_hash && data.device_hash !== deviceHash) {
      return res.status(403).json({
        error: "Licenza già utilizzata su un altro PC"
      });
    }

    if (!data.device_hash) {
      const result = await supabase
        .from("licenses")
        .update({
          device_hash: deviceHash,
          activated_at: new Date().toISOString()
        })
        .eq("id", data.id)
        .is("device_hash", null)
        .select("id");

      if (result.error) throw result.error;

      if (!result.data?.length) {
        return res.status(403).json({ error: "Attivazione non riuscita" });
      }
    }

    res.json({ activated: true });
  } catch {
    res.status(500).json({ error: "Errore di verifica" });
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log("CineSearch PRO server avviato");
});
