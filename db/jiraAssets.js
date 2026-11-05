const net = require('node:net');
const { pool } = require('./pool');

// Sincroniza el inventario de activos entre nuestra base y Jira Assets.
//
//   --push   Base -> Jira. Crea en Jira los activos que aún no existen (se usa una sola vez para la carga inicial).
//            Con --update también actualiza los que ya existen en Jira.
//   --pull   Jira -> Base. Jira es el inventario oficial: crea y actualiza activos en context.asset.
//            Con --retire-missing marca como RETIRED los activos de la base que ya no están en Jira.
//   --dry-run  Muestra lo que haría, sin cambiar nada.
//
// Los activos se emparejan por nombre (sin importar mayúsculas). Los atributos se emparejan por nombre
// de atributo en Jira (sin importar tildes ni espacios), así que no importa cómo los escribiste.
//
// Variables en .env: JIRA_SITE, JIRA_EMAIL, JIRA_API_TOKEN
// Opcionales: JIRA_SCHEMA_NAME (por defecto Inventario), JIRA_TYPE_NAME (por defecto Activo)
const args = process.argv.slice(2);
const mode = args.includes('--push') ? 'push' : args.includes('--pull') ? 'pull' : null;
const dryRun = args.includes('--dry-run');
const updateExisting = args.includes('--update');
const retireMissing = args.includes('--retire-missing');

const SCHEMA_NAME = process.env.JIRA_SCHEMA_NAME || 'Inventario';
const TYPE_NAME = process.env.JIRA_TYPE_NAME || 'Activo';
const ENVIRONMENTS = ['PRD', 'QAS', 'DEV'];
const CRITICALITIES = ['Critical', 'High', 'Medium', 'Low'];
const STATUSES = ['IN_USE', 'RETIRED'];

// Nombres que se aceptan para cada campo (ya normalizados: minúsculas, sin tildes ni símbolos)
const ALIASES = {
  name: ['name', 'nombre'],
  description: ['descripcion', 'descripcin', 'description'],
  asset_type: ['tipodeactivo', 'tipoactivo', 'assettype', 'tipo'],
  hostname: ['hostname', 'host'],
  ip: ['ip', 'direccionip', 'ipaddress'],
  architecture: ['arquitectura', 'architecture'],
  technology: ['tecnologia', 'tecnologa', 'technology'],
  environment: ['ambiente', 'environment'],
  criticality: ['criticidad', 'criticality'],
  internet_exposed: ['expuestoainternet', 'expuestointernet', 'expuesto', 'internetexposed'],
  status: ['estado', 'status'],
};
const REQUIRED = ['name', 'environment', 'criticality', 'status'];

const norm = (s) => String(s ?? '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]/g, '');
const clean = (v) => {
  const s = v === null || v === undefined ? '' : String(v).trim();
  return s === '' ? null : s;
};
const isTrue = (v) => v === true || String(v).trim().toLowerCase() === 'true' || String(v).trim().toLowerCase() === 'sí' || String(v).trim().toLowerCase() === 'si';

// ---------- Conexión a Jira ----------
let site = (process.env.JIRA_SITE || '').trim().replace(/\/+$/, '');
if (site && !/^https?:\/\//.test(site)) site = `https://${site}`;
// Solo importa el dominio: si pegaste la URL completa de una página de Jira, se recorta
try { if (site) site = new URL(site).origin; } catch { /* se avisa más abajo */ }
const email = process.env.JIRA_EMAIL;
const token = process.env.JIRA_API_TOKEN;
const API_ROOT = (process.env.JIRA_API_BASE || 'https://api.atlassian.com').replace(/\/+$/, '');

async function http(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: {
      Authorization: `Basic ${Buffer.from(`${email}:${token}`).toString('base64')}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) {
    const hint = res.status === 401 || res.status === 403 ? ' (revisa JIRA_EMAIL y JIRA_API_TOKEN, y que tu usuario tenga acceso a Activos)' : '';
    throw new Error(`${method} ${url.replace(API_ROOT, '')} -> ${res.status}${hint}: ${text.slice(0, 300)}`);
  }
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${method} ${url.replace(API_ROOT, '')} no devolvió datos sino una página web. ` +
      'Revisa que JIRA_SITE sea solo el dominio (https://ithreat.atlassian.net) y que el correo y el token sean correctos.');
  }
}

async function connect({ quiet = false } = {}) {
  const missing = ['JIRA_SITE', 'JIRA_EMAIL', 'JIRA_API_TOKEN'].filter((k) => !process.env[k]);
  if (missing.length) throw new Error(`Faltan en el .env: ${missing.join(', ')}`);

  const ws = await http('GET', `${site}/rest/servicedeskapi/assets/workspace`);
  const workspaceId = ws && ws.values && ws.values[0] && ws.values[0].workspaceId;
  if (!workspaceId) throw new Error('No se encontró el workspace de Activos. ¿Tu usuario tiene acceso a Activos y está activa la prueba?');
  const base = `${API_ROOT}/jsm/assets/workspace/${workspaceId}/v1`;

  const schemas = await http('GET', `${base}/objectschema/list`);
  const schemaList = schemas.values || schemas.objectschemas || [];
  const schema = schemaList.find((s) => norm(s.name) === norm(SCHEMA_NAME));
  if (!schema) throw new Error(`No encontré el esquema "${SCHEMA_NAME}". Esquemas disponibles: ${schemaList.map((s) => s.name).join(', ') || '(ninguno)'}`);

  const types = await http('GET', `${base}/objectschema/${schema.id}/objecttypes/flat`);
  const typeList = Array.isArray(types) ? types : types.values || [];
  const type = typeList.find((t) => norm(t.name) === norm(TYPE_NAME));
  if (!type) throw new Error(`No encontré el tipo de objeto "${TYPE_NAME}". Disponibles: ${typeList.map((t) => t.name).join(', ') || '(ninguno)'}`);

  const attrs = await http('GET', `${base}/objecttype/${type.id}/attributes`);
  const attrList = Array.isArray(attrs) ? attrs : attrs.values || [];
  const map = {};
  for (const [field, aliases] of Object.entries(ALIASES)) {
    const found = attrList.find((a) => {
      const names = [a.name, a.displayName, a.label].filter((x) => typeof x === 'string').map(norm);
      return names.some((n) => aliases.includes(n));
    }) || (field === 'name' ? attrList.find((a) => a.label === true) : null);
    if (found) map[field] = found;
  }
  const lacking = REQUIRED.filter((f) => !map[f]);
  if (lacking.length) {
    throw new Error(`En Jira faltan atributos necesarios: ${lacking.join(', ')}. Atributos que veo: ${attrList.map((a) => a.name).join(', ')}`);
  }
  const optionalMissing = Object.keys(ALIASES).filter((f) => !map[f]);
  if (!quiet) {
    console.log(`Jira: esquema "${schema.name}", tipo "${type.name}", ${Object.keys(map).length} atributos emparejados` +
      (optionalMissing.length ? ` (sin emparejar, se ignoran: ${optionalMissing.join(', ')})` : ''));
  }
  return { base, type, map };
}

// Lee todos los objetos del tipo, ya con sus atributos
async function fetchObjects(ctx) {
  const items = [];
  let startAt = 0;
  const pageSize = 100;
  for (;;) {
    let page;
    try {
      page = await http('POST', `${ctx.base}/object/aql?startAt=${startAt}&maxResults=${pageSize}&includeAttributes=true`,
        { qlQuery: `objectTypeId = ${ctx.type.id}` });
    } catch (err) {
      // Respaldo para versiones anteriores de la API
      page = await http('GET', `${ctx.base}/aql/objects?qlQuery=${encodeURIComponent(`objectTypeId = ${ctx.type.id}`)}&startAt=${startAt}&maxResults=${pageSize}&includeAttributes=true`)
        .catch(() => { throw err; });
    }
    const batch = page.values || page.objectEntries || [];
    items.push(...batch);
    if (page.isLast === true || batch.length < pageSize) break;
    startAt += batch.length;
  }
  for (let i = 0; i < items.length; i += 1) {
    if (!items[i].attributes) items[i] = await http('GET', `${ctx.base}/object/${items[i].id}`);
  }
  return items;
}

function readObject(obj, map) {
  const get = (field) => {
    if (!map[field]) return null;
    const a = (obj.attributes || []).find((x) => String(x.objectTypeAttributeId) === String(map[field].id));
    const v = a && a.objectAttributeValues && a.objectAttributeValues[0];
    if (!v) return null;
    return v.value !== undefined && v.value !== null ? v.value : v.displayValue ?? null;
  };
  return {
    jiraId: obj.id,
    key: obj.objectKey,
    name: clean(get('name')),
    description: clean(get('description')),
    asset_type: clean(get('asset_type')),
    hostname: clean(get('hostname')),
    ip: clean(get('ip')),
    architecture: clean(get('architecture')),
    technology: clean(get('technology')),
    environment: clean(get('environment')),
    criticality: clean(get('criticality')),
    internet_exposed: map.internet_exposed ? isTrue(get('internet_exposed')) : false,
    status: clean(get('status')),
  };
}

function toPayload(values, ctx, { clearEmpty = false } = {}) {
  const attributes = [];
  for (const [field, attr] of Object.entries(ctx.map)) {
    const v = values[field];
    if (v === null || v === undefined || v === '') {
      // Al actualizar, un campo vacío se limpia en Jira; al crear simplemente no se manda
      if (clearEmpty && field in values) attributes.push({ objectTypeAttributeId: String(attr.id), objectAttributeValues: [] });
      continue;
    }
    attributes.push({ objectTypeAttributeId: String(attr.id), objectAttributeValues: [{ value: String(v) }] });
  }
  return { objectTypeId: String(ctx.type.id), attributes };
}

// ---------- Base -> Jira ----------
async function push(ctx) {
  const { rows } = await pool.query(`
    SELECT a.name, a.description, a.asset_type, a.hostname, host(a.ip_address) AS ip,
           a.environment, a.criticality, a.internet_exposed, a.status,
           ar.name AS architecture, t.name || ' ' || t.version AS technology
    FROM context.asset a
    JOIN context.architecture ar ON ar.architecture_id = a.architecture_id
    JOIN context.technology t ON t.technology_id = a.technology_id
    ORDER BY a.asset_id`);
  const existing = new Map((await fetchObjects(ctx)).map((o) => [norm(readObject(o, ctx.map).name), o]));

  const out = { creados: 0, actualizados: 0, ya_existian: 0, errores: 0 };
  for (const row of rows) {
    const found = existing.get(norm(row.name));
    const payload = toPayload({ ...row, internet_exposed: row.internet_exposed ? 'true' : 'false' }, ctx);
    try {
      if (!found) {
        if (!dryRun) await http('POST', `${ctx.base}/object/create`, payload);
        out.creados += 1;
        console.log(`${dryRun ? '[prueba] ' : ''}crear: ${row.name}`);
      } else if (updateExisting) {
        if (!dryRun) await http('PUT', `${ctx.base}/object/${found.id}`, payload);
        out.actualizados += 1;
        console.log(`${dryRun ? '[prueba] ' : ''}actualizar: ${row.name}`);
      } else {
        out.ya_existian += 1;
      }
    } catch (err) {
      out.errores += 1;
      console.error(`ERROR con "${row.name}": ${err.message}`);
    }
  }
  console.log(`\n${dryRun ? '[SIN CAMBIOS] ' : ''}Base -> Jira`);
  console.table([out]);
  if (out.errores) process.exitCode = 1;
}

// ---------- Jira -> Base ----------
async function pull(ctx) {
  const objects = (await fetchObjects(ctx)).map((o) => readObject(o, ctx.map));
  if (!objects.length) {
    console.log('Jira no devolvió ningún activo. No se cambia nada en la base.');
    return;
  }
  const client = await pool.connect();
  const out = { creados: 0, actualizados: 0, sin_cambios: 0, omitidos: 0, retirados: 0 };
  const warnings = [];
  try {
    await client.query('BEGIN');
    const arch = new Map((await client.query('SELECT architecture_id, name FROM context.architecture')).rows.map((r) => [norm(r.name), r.architecture_id]));
    const tech = new Map();
    const techByName = new Map();
    for (const t of (await client.query('SELECT technology_id, name, version FROM context.technology')).rows) {
      tech.set(norm(`${t.name} ${t.version}`), t.technology_id);
      techByName.set(norm(t.name), [...(techByName.get(norm(t.name)) || []), t.technology_id]);
    }
    const resolveTech = (text) => {
      if (!text) return null;
      if (tech.has(norm(text))) return tech.get(norm(text));
      const byName = techByName.get(norm(text));
      return byName && byName.length === 1 ? byName[0] : null;
    };
    const dbAssets = new Map();
    for (const a of (await client.query(`
      SELECT asset_id, name, description, asset_type, hostname, host(ip_address) AS ip, environment, criticality,
             internet_exposed, status, architecture_id, technology_id FROM context.asset`)).rows) {
      dbAssets.set(norm(a.name), [...(dbAssets.get(norm(a.name)) || []), a]);
    }

    const seen = new Set();
    for (const o of objects) {
      const label = o.name || `(sin nombre, ${o.key || o.jiraId})`;
      const skip = (why) => { out.omitidos += 1; warnings.push(`${label}: ${why}`); };
      if (!o.name) { skip('no tiene nombre'); continue; }
      seen.add(norm(o.name));
      if (!ENVIRONMENTS.includes(o.environment)) { skip(`Ambiente "${o.environment}" no es PRD, QAS ni DEV`); continue; }
      if (!CRITICALITIES.includes(o.criticality)) { skip(`Criticidad "${o.criticality}" no es Critical, High, Medium ni Low`); continue; }
      const status = o.status || 'IN_USE';
      if (!STATUSES.includes(status)) { skip(`Estado "${o.status}" no es IN_USE ni RETIRED`); continue; }
      if (o.ip && !net.isIP(o.ip)) { skip(`IP "${o.ip}" no es válida`); continue; }

      const archId = o.architecture ? arch.get(norm(o.architecture)) : undefined;
      const techId = resolveTech(o.technology);
      const matches = dbAssets.get(norm(o.name)) || [];
      if (matches.length > 1) { skip('hay varios activos con ese nombre en la base; renombra uno'); continue; }
      const cur = matches[0];

      if (!cur) {
        if (!archId) { skip(`la arquitectura "${o.architecture}" no existe en la base`); continue; }
        if (!techId) { skip(`la tecnología "${o.technology}" no existe en la base (debe ser como "Redis 7.2.0")`); continue; }
        if (!o.asset_type) { skip('falta el tipo de activo'); continue; }
        await client.query(`
          INSERT INTO context.asset (name, description, asset_type, hostname, ip_address, environment, criticality,
                                     internet_exposed, status, architecture_id, technology_id)
          VALUES ($1, $2, $3, $4, $5::inet, $6, $7, $8, $9, $10, $11)`,
        [o.name, o.description, o.asset_type, o.hostname, o.ip, o.environment, o.criticality, o.internet_exposed, status, archId, techId]);
        out.creados += 1;
        console.log(`${dryRun ? '[prueba] ' : ''}nuevo: ${o.name}`);
        continue;
      }

      // Existe: solo se tocan campos que cambiaron; arquitectura y tecnología solo si se resuelven
      if (o.architecture && !archId) warnings.push(`${label}: la arquitectura "${o.architecture}" no existe en la base; se deja la actual`);
      if (o.technology && !techId) warnings.push(`${label}: la tecnología "${o.technology}" no existe en la base; se deja la actual`);
      const next = {
        description: ctxVal(ctx, 'description', o.description, cur.description),
        asset_type: o.asset_type || cur.asset_type,
        hostname: ctxVal(ctx, 'hostname', o.hostname, cur.hostname),
        ip: ctxVal(ctx, 'ip', o.ip, cur.ip),
        environment: o.environment,
        criticality: o.criticality,
        internet_exposed: ctx.map.internet_exposed ? o.internet_exposed : cur.internet_exposed,
        status,
        architecture_id: archId || cur.architecture_id,
        technology_id: techId || cur.technology_id,
      };
      const changed = Object.keys(next).filter((k) => {
        const before = k === 'ip' ? cur.ip : cur[k];
        return (before ?? null) !== (next[k] ?? null);
      });
      if (!changed.length) { out.sin_cambios += 1; continue; }
      await client.query(`
        UPDATE context.asset SET description = $2, asset_type = $3, hostname = $4, ip_address = $5::inet,
               environment = $6, criticality = $7, internet_exposed = $8, status = $9,
               architecture_id = $10, technology_id = $11
        WHERE asset_id = $1`,
      [cur.asset_id, next.description, next.asset_type, next.hostname, next.ip, next.environment, next.criticality,
        next.internet_exposed, next.status, next.architecture_id, next.technology_id]);
      out.actualizados += 1;
      console.log(`${dryRun ? '[prueba] ' : ''}actualizado: ${o.name} (${changed.join(', ')})`);
    }

    if (retireMissing) {
      for (const [key, list] of dbAssets) {
        if (seen.has(key)) continue;
        for (const a of list) {
          if (a.status === 'RETIRED') continue;
          await client.query(`UPDATE context.asset SET status = 'RETIRED' WHERE asset_id = $1`, [a.asset_id]);
          out.retirados += 1;
          console.log(`${dryRun ? '[prueba] ' : ''}retirado (ya no está en Jira): ${a.name}`);
        }
      }
    }

    if (dryRun) await client.query('ROLLBACK');
    else await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }

  console.log(`\n${dryRun ? '[SIN CAMBIOS] ' : ''}Jira -> Base`);
  console.table([out]);
  if (warnings.length) {
    console.log('Avisos:');
    warnings.forEach((w) => console.log(`  - ${w}`));
  }
  if (!dryRun && (out.creados || out.actualizados || out.retirados)) {
    console.log('\nCambiaron activos: corre `npm run db:findings` y luego `npm run db:risk` para actualizar hallazgos y riesgo.');
  }
}

// Si el atributo no existe en Jira, no se toca el valor que ya hay en la base
function ctxVal(ctx, field, jiraValue, current) {
  return ctx.map[field] ? jiraValue : current;
}

async function main() {
  if (!mode) {
    console.error('Uso: node db/jiraAssets.js --push|--pull [--dry-run] [--update] [--retire-missing]');
    process.exitCode = 1;
    return;
  }
  try {
    const ctx = await connect();
    if (mode === 'push') await push(ctx);
    else await pull(ctx);
  } catch (err) {
    console.error(`Falló la sincronización con Jira: ${err.message}`);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
}

if (require.main === module) main();

// Para que otros módulos (assetService.js) reutilicen la conexión y el armado de objetos de Jira
module.exports = {
  connect, fetchObjects, readObject, toPayload, http, norm, clean, ENVIRONMENTS, CRITICALITIES, STATUSES,
};