
const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const assetService = require("../db/assetService");
const { initializeApp, cert } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { rateLimit } = require("express-rate-limit");
const path = require("path");

const app = express();
const PORT = 3001;
const apiRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Demasiadas solicitudes. Intenta de nuevo más tarde." },
});

app.use(cors({
  origin: ["http://localhost:5173", "http://127.0.0.1:5173"],
}));

app.use(express.json());

// PostgreSQL connection
const pool = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 5432),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
});

// Firebase Admin initialization
const serviceAccountPath = path.resolve(
  process.cwd(),
  process.env.FIREBASE_SERVICE_ACCOUNT_PATH
);

const serviceAccount = require(serviceAccountPath);

initializeApp({
  credential: cert(serviceAccount),
});

// Firebase authentication middleware
async function authenticateFirebase(req, res, next) {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({
        error: "Missing authentication token",
      });
    }

    const token = authHeader.split(" ")[1];
    const decodedToken = await getAuth().verifyIdToken(token);

    if (!decodedToken.email) {
      return res.status(401).json({
        error: "Firebase account has no email",
      });
    }

    const result = await pool.query(
      `SELECT user_id, name, email, role
       FROM context.app_user
       WHERE LOWER(email) = LOWER($1)`,
      [decodedToken.email]
    );

    if (result.rowCount === 0) {
      return res.status(403).json({
        error: "User not registered in ThreatSignal",
      });
    }

    req.user = {
      ...result.rows[0],
      firebaseUid: decodedToken.uid,
    };

    next();
  } catch (error) {
    console.error("Firebase authentication:", error.message);

    return res.status(401).json({
      error: "Invalid or expired authentication token",
    });
  }
}

// Health check
app.get("/api/health", apiRateLimit, async (req, res) => {
  try {
    const result = await pool.query("SELECT NOW() AS database_time");

    res.json({
      status: "ok",
      database: "connected",
      time: result.rows[0].database_time,
    });
  } catch (error) {
    console.error("Health check:", error.message);
    res.status(500).json({
      status: "error",
      database: "disconnected",
    });
  }
});

// Dashboard summary
app.get("/api/dashboard/summary", apiRateLimit, async (req, res) => {
  try {
    const [findings, assets, risks] = await Promise.all([
      pool.query(`
        SELECT
          COUNT(*)::int AS total_findings,
          COUNT(*) FILTER (WHERE sla_overdue IS TRUE)::int AS overdue_findings
        FROM findings.v_current_risk
      `),
      pool.query(`
        SELECT COUNT(*)::int AS total_assets
        FROM context.asset
      `),
      pool.query(`
        SELECT risk_label, COUNT(*)::int AS total
        FROM findings.v_current_risk
        GROUP BY risk_label
        ORDER BY total DESC
      `),
    ]);

    res.json({
      findings: findings.rows[0],
      assets: assets.rows[0],
      risks: risks.rows,
    });
  } catch (error) {
    console.error("Dashboard summary:", error.message);
    res.status(500).json({
      error: "Could not load dashboard summary",
    });
  }
});

// Risk distribution: final effective stage
app.get("/api/dashboard/distribution", apiRateLimit, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT level, findings
      FROM findings.v_risk_distribution
      WHERE stage = '4. Después (efectivo)'
      ORDER BY
        CASE level
          WHEN 'P1' THEN 1
          WHEN 'P2' THEN 2
          WHEN 'P3' THEN 3
          WHEN 'P4' THEN 4
          ELSE 5
        END
    `);

    res.json(result.rows);
  } catch (error) {
    console.error("Risk distribution:", error.message);
    res.status(500).json({
      error: "Could not load risk distribution",
    });
  }
});

// Before / Now findings table
app.get("/api/findings", apiRateLimit, async (req, res) => {
  try {
    const allFindings = String(req.query.limit || "").toLowerCase() === "all";
    const parsedLimit = Number.parseInt(req.query.limit, 10) || 50;
    const limit = allFindings ? null : Math.min(Math.max(parsedLimit, 1), 200);

    const result = await pool.query(`
      SELECT
        f.finding_id,
        f.status,
        f.detected_by,
        f.asset_id,
        f.asset_name,
        f.environment,
        f.environment_level,
        f.criticality,
        f.internet_exposed,
        f.cve_id,
        f.cvss_score,
        f.cvss_severity,
        f.before_level,
        f.calculated_level,
        f.residual_level,
        f.after_level,
        f.override_applied,
        f.probability,
        f.impact,
        f.risk_product,
        f.kev_listed,
        f.epss_score,
        f.verification,
        f.days_open,
        f.sla_overdue,
        f.calculated_at,
        f.levels_moved,
        f.direction,
        n.summary,
        rs.review_state
      FROM findings.v_risk_before_after f
      LEFT JOIN findings.v_risk_narrative n
        ON n.finding_id = f.finding_id
      LEFT JOIN findings.v_risk_review_status rs
        ON rs.finding_id = f.finding_id
      ORDER BY f.calculated_at DESC NULLS LAST, f.finding_id DESC
      ${allFindings ? "" : "LIMIT $1"}
    `, allFindings ? [] : [limit]);

    res.json(result.rows);
  } catch (error) {
    console.error("Findings:", error.message);
    res.status(500).json({
      error: "Could not load findings",
    });
  }
});

// Full explanation for one finding
app.get("/api/findings/:id/details", apiRateLimit, async (req, res) => {
  try {
    const findingId = Number.parseInt(req.params.id, 10);

    if (!Number.isInteger(findingId) || findingId <= 0) {
      return res.status(400).json({
        error: "Invalid finding ID",
      });
    }

    const [finding, narrative, drivers, trace, review] = await Promise.all([
      pool.query(`
        SELECT *
        FROM findings.v_risk_before_after
        WHERE finding_id = $1
      `, [findingId]),

      pool.query(`
        SELECT
          feed_level,
          analyzer_level,
          final_level,
          direction,
          summary,
          narrative,
          review_hint
        FROM findings.v_risk_narrative
        WHERE finding_id = $1
      `, [findingId]),

      pool.query(`
        SELECT section, factor, detail, points, effect
        FROM findings.v_risk_drivers
        WHERE finding_id = $1
        ORDER BY section, factor
      `, [findingId]),

      pool.query(`
        SELECT
          step_order,
          stage,
          level_before,
          level_after,
          changed,
          direction,
          why
        FROM findings.v_risk_trace
        WHERE finding_id = $1
        ORDER BY step_order
      `, [findingId]),

      pool.query(`
        SELECT
          review_id,
          reviewed_by,
          reviewed_by_name,
          reviewed_at,
          agrees,
          comment,
          level_at_review,
          current_level,
          review_state
        FROM findings.v_risk_review_status
        WHERE finding_id = $1
      `, [findingId]),
    ]);

    if (finding.rows.length === 0) {
      return res.status(404).json({
        error: "Finding not found",
      });
    }

    res.json({
      finding: finding.rows[0],
      explanation: narrative.rows[0] || null,
      drivers: drivers.rows,
      trace: trace.rows,
      review: review.rows[0] || null,
    });
  } catch (error) {
    console.error("Finding details:", error.message);
    res.status(500).json({
      error: "Could not load finding details",
    });
  }
});

// Record an immutable SOC review for a finding.
app.post("/api/findings/:id/review", apiRateLimit, authenticateFirebase, async (req, res) => {
  const findingId = Number.parseInt(req.params.id, 10);
  const { agrees, comment } = req.body || {};
  const normalizedComment = typeof comment === "string" ? comment.trim() : "";

  if (!Number.isInteger(findingId) || findingId <= 0) {
    return res.status(400).json({ error: "Invalid finding ID" });
  }

  if (typeof agrees !== "boolean") {
    return res.status(400).json({ error: "Choose agree or disagree before submitting the review" });
  }

  if (comment != null && typeof comment !== "string") {
    return res.status(400).json({ error: "Comment must be text" });
  }

  if (!agrees && normalizedComment.length < 10) {
    return res.status(422).json({ error: "Add at least 10 characters explaining why you disagree" });
  }

  try {
    const finding = await pool.query(
      "SELECT 1 FROM findings.finding WHERE finding_id = $1",
      [findingId]
    );

    if (finding.rowCount === 0) {
      return res.status(404).json({ error: "Finding not found" });
    }

    await pool.query(
      `INSERT INTO findings.risk_review (finding_id, reviewed_by, agrees, comment)
       VALUES ($1, $2, $3, $4)`,
      [findingId, req.user.user_id, agrees, normalizedComment || null]
    );

    const review = await pool.query(
      `SELECT review_id, reviewed_by, reviewed_by_name, reviewed_at, agrees,
              comment, level_at_review, current_level, review_state
       FROM findings.v_risk_review_status
       WHERE finding_id = $1`,
      [findingId]
    );

    return res.status(201).json(review.rows[0]);
  } catch (error) {
    console.error("SOC review:", error.message);

    if (error.code === "P0001" && error.message.includes("Solo un usuario")) {
      return res.status(403).json({ error: error.message });
    }

    if (error.code === "P0001") {
      return res.status(409).json({ error: error.message });
    }

    return res.status(500).json({ error: "Could not save SOC review" });
  }
});

// Assets
app.get("/api/assets", apiRateLimit, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT *
      FROM context.asset
      LIMIT 100
    `);

    res.json(result.rows);
  } catch (error) {
    console.error("Assets:", error.message);
    res.status(500).json({
      error: "Could not load assets",
    });
  }
});

// Get CIA configuration of assets
app.get("/api/assets/cia", apiRateLimit, authenticateFirebase, async (req, res) => {
  try {
    const userId = req.user.user_id;

    const assets = await assetService.listAssetsCIA(userId);

    res.json(assets);
  } catch (error) {
    console.error("Assets CIA:", error.message);

    const status = {
      FORBIDDEN: 403,
      VALIDATION: 422,
    }[error.code] || 500;

    res.status(status).json({
      error: error.message,
    });
  }
});

// Update CIA configuration of an asset
app.patch("/api/assets/:id/cia", apiRateLimit, authenticateFirebase, async (req, res) => {
  try {
    const userId = req.user.user_id;
    const assetId = Number(req.params.id);

    if (!Number.isInteger(assetId) || assetId <= 0) {
      return res.status(400).json({
        error: "Invalid asset ID",
      });
    }

    const updatedAsset = await assetService.updateAssetCIA(
      assetId,
      req.body,
      userId
    );

    res.json(updatedAsset);
  } catch (error) {
    console.error("Update asset CIA:", error.message);

    const status = {
      VALIDATION: 422,
      NOT_FOUND: 404,
      FORBIDDEN: 403,
      CONFLICT: 409,
    }[error.code] || 500;

    res.status(status).json({
      error: error.message,
    });
  }
});

// Start server
app.listen(PORT, () => {
  console.log(`ThreatSignal API running at http://localhost:${PORT}`);
});
