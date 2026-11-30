const net = require('node:net');
const { pool } = require('./pool');
const jira = require('./jiraAssets');

// Alta, edición y baja de activos desde la aplicación (la API del backend usa estas funciones).
//
// Jira Assets es el inventario oficial, así que cada cambio se hace PRIMERO en Jira y después en nuestra base.
// Si Jira falla, no se toca la base. Si la base falla después de que Jira ya cambió, el siguiente
// `jira:pull` del scheduler deja todo igual (se corrige solo).
//
// "Quitar" un activo = marcarlo RETIRED. Nunca se borra: borrarlo eliminaría sus hallazgos y su historial.
// El activo retirado deja de generar hallazgos nuevos y sus hallazgos de feed se cierran en el siguiente ciclo.
//
// Solo un usuario con rol editor (risk_config -> roles.editor: SOC, Admin) puede usar estas funciones.
//
// Funciones (todas reciben el user_id de quien hace el cambio):
//   listOptions()                       valores para los menús del formulario
//   createAsset(input, userId)          da de alta un activo
//   updateAsset(assetId, changes, userId)
//   retireAsset(assetId, userId)        lo marca RETIRED
//   activateAsset(assetId, userId)      lo regresa a IN_USE
//
// Los errores son AssetError con un code: VALIDATION (422), NOT_FOUND (404), CONFLICT (409),
// FORBIDDEN (403) y JIRA (502).
class AssetError extends Error {
  constructor(code, message, details) {
    super(message);
    this.name = 'AssetError';
    this.code = code;
    this.details = details || null;
  }
}

const norm = jira.norm;
const FIELDS = ['name', 'description', 'asset_type', 'hostname', 'ip', 'architecture', 'technology',
  'environment', 'criticality', 'internet_exposed', 'status'];

// La conexión con Jira (esquema, tipo y atributos) se guarda 10 minutos
let ctxCache = null;
async function jiraContext() {
  if (ctxCache && Date.now() - ctxCache.at < 10 * 60 * 1000) return ctxCache.ctx;
  try {
    const ctx = await jira.connect({ quiet: true });
    ctxCache = { ctx, at: Date.now() };
    return ctx;
  } catch (err) {
    throw new AssetError('JIRA', `No se pudo conectar con Jira: ${err.message}`);
  }
}

async function assertEditor(client, userId) {
  const { rows } = await client.query(`
    SELECT u.user_id FROM context.app_user u, findings.risk_config c
    WHERE u.user_id = $1 AND c.key = 'model'
      AND u.role IN (SELECT jsonb_array_elements_text(c.value -> 'roles' -> 'editor'))`, [userId]);
  if (!rows.length) throw new AssetError('FORBIDDEN', 'Solo un usuario con rol editor puede agregar, cambiar o retirar activos');
}

async function loadCatalog(client) {
  const arch = (await client.query('SELECT architecture_id, name FROM context.architecture ORDER BY name')).rows;
  const tech = (await client.query('SELECT technology_id, name, version FROM context.technology ORDER BY name, version')).rows
    .map((t) => ({ id: t.technology_id, label: `${t.name} ${t.version}`, name: t.name }));
  return { arch, tech };
}

async function listOptions() {
  const client = await pool.connect();
  try {
    const { arch, tech } = await loadCatalog(client);
    return {
      architectures: arch.map((a) => a.name),
      technologies: tech.map((t) => t.label),
      environments: jira.ENVIRONMENTS,
      criticalities: jira.CRITICALITIES,
      statuses: jira.STATUSES,
    };
  } finally {
    client.release();
  }
}

async function loadAsset(client, assetId) {
  const { rows } = await client.query(`
    SELECT a.asset_id, a.name, a.description, a.asset_type, a.hostname, host(a.ip_address) AS ip,
           a.environment, a.criticality, a.internet_exposed, a.status,
           ar.name AS architecture, t.name || ' ' || t.version AS technology
    FROM context.asset a
    JOIN context.architecture ar ON ar.architecture_id = a.architecture_id
    JOIN context.technology t ON t.technology_id = a.technology_id
    WHERE a.asset_id = $1`, [assetId]);
  return rows[0] || null;
}

const clean = (v) => {
  const s = v === null || v === undefined ? '' : String(v).trim();
  return s === '' ? null : s;
};

// Valida y normaliza. Con partial=true solo revisa los campos que vienen.
function validate(input, catalog, { partial }) {
  const out = {};
  const problems = [];
  const has = (k) => Object.prototype.hasOwnProperty.call(input, k);

  const text = (k, required) => {
    if (!has(k)) { if (required && !partial) problems.push(`Falta ${k}`); return; }
    const v = clean(input[k]);
    if (required && !v) problems.push(`${k} no puede ir vacío`);
    out[k] = v;
  };
  text('name', true);
  text('asset_type', true);
  text('description', false);
  text('hostname', false);

  if (has('ip')) {
    const ip = clean(input.ip);
    if (ip && !net.isIP(ip)) problems.push(`La IP "${ip}" no es válida`);
    out.ip = ip;
  }
  const oneOf = (k, list, required) => {
    if (!has(k)) { if (required && !partial) problems.push(`Falta ${k}`); return; }
    const v = clean(input[k]);
    if (!list.includes(v)) problems.push(`${k} debe ser uno de: ${list.join(', ')}`);
    out[k] = v;
  };
  oneOf('environment', jira.ENVIRONMENTS, true);
  oneOf('criticality', jira.CRITICALITIES, true);
  oneOf('status', jira.STATUSES, false);

  if (has('internet_exposed')) {
    const v = input.internet_exposed;
    out.internet_exposed = v === true || ['true', 'si', 'sí', '1'].includes(String(v).trim().toLowerCase());
  }

  if (has('architecture') || (!partial)) {
    const found = catalog.arch.find((a) => norm(a.name) === norm(input.architecture));
    if (!found) problems.push(`La arquitectura "${input.architecture ?? ''}" no existe. Opciones: ${catalog.arch.map((a) => a.name).join(', ')}`);
    else { out.architecture = found.name; out.architecture_id = found.architecture_id; }
  }
  if (has('technology') || (!partial)) {
    const want = norm(input.technology);
    let found = catalog.tech.find((t) => norm(t.label) === want);
    if (!found) {
      const byName = catalog.tech.filter((t) => norm(t.name) === want);
      if (byName.length === 1) [found] = byName;
    }
    if (!found) problems.push(`La tecnología "${input.technology ?? ''}" no existe. Debe ser como "Redis 7.2.0". Opciones: ${catalog.tech.map((t) => t.label).join(', ')}`);
    else { out.technology = found.label; out.technology_id = found.id; }
  }

  if (problems.length) throw new AssetError('VALIDATION', problems.join('. '), problems);
  return out;
}

async function findJiraObject(ctx, name) {
  const objects = await jira.fetchObjects(ctx);
  return objects.find((o) => norm(jira.readObject(o, ctx.map).name) === norm(name)) || null;
}

async function inTransaction(client, userId, fn) {
  await client.query('BEGIN');
  try {
    await client.query(`SELECT set_config('app.user_id', $1, true)`, [String(userId)]);
    const result = await fn();
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  }
}

function jiraValues(a) {
  return {
    name: a.name, description: a.description, asset_type: a.asset_type, hostname: a.hostname, ip: a.ip,
    architecture: a.architecture, technology: a.technology, environment: a.environment,
    criticality: a.criticality, internet_exposed: a.internet_exposed ? 'true' : 'false', status: a.status,
  };
}

async function jiraCall(fn) {
  try {
    return await fn();
  } catch (err) {
    throw new AssetError('JIRA', `Jira rechazó el cambio: ${err.message}`);
  }
}

async function createAsset(input, userId) {
  const client = await pool.connect();
  try {
    await assertEditor(client, userId);
    const catalog = await loadCatalog(client);
    const v = validate(input || {}, catalog, { partial: false });
    v.status = v.status || 'IN_USE';
    v.internet_exposed = !!v.internet_exposed;

    const dup = await client.query('SELECT 1 FROM context.asset WHERE lower(name) = lower($1)', [v.name]);
    if (dup.rowCount) throw new AssetError('CONFLICT', `Ya existe un activo llamado "${v.name}"`);

    const ctx = await jiraContext();
    if (await jiraCall(() => findJiraObject(ctx, v.name))) {
      throw new AssetError('CONFLICT', `Ya existe "${v.name}" en Jira (se verá en la base en la próxima sincronización)`);
    }
    await jiraCall(() => jira.http('POST', `${ctx.base}/object/create`, jira.toPayload(jiraValues(v), ctx)));

    return await inTransaction(client, userId, async () => {
      const { rows } = await client.query(`
        INSERT INTO context.asset (name, description, asset_type, hostname, ip_address, environment, criticality,
                                   internet_exposed, status, architecture_id, technology_id)
        VALUES ($1, $2, $3, $4, $5::inet, $6, $7, $8, $9, $10, $11) RETURNING asset_id`,
      [v.name, v.description ?? null, v.asset_type, v.hostname ?? null, v.ip ?? null, v.environment, v.criticality,
        v.internet_exposed, v.status, v.architecture_id, v.technology_id]);
      return loadAsset(client, rows[0].asset_id);
    });
  } finally {
    client.release();
  }
}

async function updateAsset(assetId, changes, userId) {
  const client = await pool.connect();
  try {
    await assertEditor(client, userId);
    const current = await loadAsset(client, assetId);
    if (!current) throw new AssetError('NOT_FOUND', `No existe el activo ${assetId}`);
    const catalog = await loadCatalog(client);

    const allowed = Object.fromEntries(Object.entries(changes || {}).filter(([k]) => FIELDS.includes(k)));
    if (!Object.keys(allowed).length) throw new AssetError('VALIDATION', `No hay campos para cambiar. Se pueden cambiar: ${FIELDS.join(', ')}`);
    const v = validate(allowed, catalog, { partial: true });

    if (v.name && norm(v.name) !== norm(current.name)) {
      const dup = await client.query('SELECT 1 FROM context.asset WHERE lower(name) = lower($1) AND asset_id <> $2', [v.name, assetId]);
      if (dup.rowCount) throw new AssetError('CONFLICT', `Ya existe un activo llamado "${v.name}"`);
    }
    const next = { ...current, ...v };
    delete next.architecture_id;
    delete next.technology_id;

    const ctx = await jiraContext();
    const existing = await jiraCall(() => findJiraObject(ctx, current.name));
    const payload = jira.toPayload(jiraValues(next), ctx, { clearEmpty: true });
    if (existing) await jiraCall(() => jira.http('PUT', `${ctx.base}/object/${existing.id}`, payload));
    else await jiraCall(() => jira.http('POST', `${ctx.base}/object/create`, payload)); // faltaba en Jira: se crea

    return await inTransaction(client, userId, async () => {
      const arch = catalog.arch.find((a) => a.name === next.architecture);
      const tech = catalog.tech.find((t) => t.label === next.technology);
      await client.query(`
        UPDATE context.asset SET name = $2, description = $3, asset_type = $4, hostname = $5, ip_address = $6::inet,
               environment = $7, criticality = $8, internet_exposed = $9, status = $10,
               architecture_id = $11, technology_id = $12
        WHERE asset_id = $1`,
      [assetId, next.name, next.description, next.asset_type, next.hostname, next.ip, next.environment,
        next.criticality, next.internet_exposed, next.status, arch.architecture_id, tech.id]);
      return loadAsset(client, assetId);
    });
  } finally {
    client.release();
  }
}


// Consulta de activos con sus valores CIA y criticidad calculada.
async function listAssetsCIA(userId) {
  const client = await pool.connect();

  try {
    await assertEditor(client, userId);

    const { rows } = await client.query(`
      SELECT
        a.asset_id,
        a.name,
        a.environment,
        a.confidentiality,
        a.integrity,
        a.availability,
        a.criticality,
        CASE
          WHEN a.confidentiality IS NULL
            OR a.integrity IS NULL
            OR a.availability IS NULL THEN NULL
          WHEN a.confidentiality + a.integrity + a.availability >= 8 THEN 'Critical'
          WHEN a.confidentiality + a.integrity + a.availability >= 6 THEN 'High'
          WHEN a.confidentiality + a.integrity + a.availability >= 4 THEN 'Medium'
          ELSE 'Low'
        END AS criticality_from_cia
      FROM context.asset a
      ORDER BY a.name;
    `);

    return rows;
  } finally {
    client.release();
  }
}

// Actualiza CIA y recalcula la criticidad del activo.
async function updateAssetCIA(assetId, changes, userId) {
  const client = await pool.connect();

  try {
    await assertEditor(client, userId);

    const allowed = [
      'confidentiality',
      'integrity',
      'availability'
    ];

    const entries = Object.entries(changes || {})
      .filter(([key]) => allowed.includes(key));

    if (!entries.length) {
      throw new AssetError(
        'VALIDATION',
        'Debes proporcionar al menos un valor CIA.'
      );
    }

    for (const [key, value] of entries) {
      if (!Number.isInteger(value) || value < 1 || value > 3) {
        throw new AssetError(
          'VALIDATION',
          `${key} debe ser un número entero entre 1 y 3.`
        );
      }
    }

    return await inTransaction(client, userId, async () => {
      const current = await client.query(
        `SELECT asset_id, confidentiality, integrity, availability
         FROM context.asset
         WHERE asset_id = $1
         FOR UPDATE`,
        [assetId]
      );

      if (!current.rowCount) {
        throw new AssetError(
          'NOT_FOUND',
          `No existe el activo ${assetId}.`
        );
      }

      const values = {
        confidentiality: current.rows[0].confidentiality,
        integrity: current.rows[0].integrity,
        availability: current.rows[0].availability
      };

      for (const [key, value] of entries) {
        values[key] = value;
      }

      const total =
        values.confidentiality +
        values.integrity +
        values.availability;

      // No calcular criticidad hasta que estén completos los tres valores.
      const criticality =
        values.confidentiality === null ||
        values.integrity === null ||
        values.availability === null
          ? null
          : total >= 8 ? 'Critical'
          : total >= 6 ? 'High'
          : total >= 4 ? 'Medium'
          : 'Low';

      const result = await client.query(`
        UPDATE context.asset
        SET
          confidentiality = $2,
          integrity = $3,
          availability = $4,
          criticality = COALESCE($5, criticality)
        WHERE asset_id = $1
        RETURNING
          asset_id,
          name,
          confidentiality,
          integrity,
          availability,
          criticality;
      `, [
        assetId,
        values.confidentiality,
        values.integrity,
        values.availability,
        criticality
      ]);

      return result.rows[0];
    });
  } finally {
    client.release();
  }
}

const retireAsset = (assetId, userId) => updateAsset(assetId, { status: 'RETIRED' }, userId);
const activateAsset = (assetId, userId) => updateAsset(assetId, { status: 'IN_USE' }, userId);

module.exports = { AssetError, listOptions, createAsset, updateAsset, retireAsset, activateAsset, listAssetsCIA, updateAssetCIA };