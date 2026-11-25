const fs = require('fs');
const path = require('path');
const { pool } = require('./pool');
const { parseCsv } = require('../utils/csv');

// Carpeta de los CSV: por defecto data/inventory; se puede pasar otra como argumento
const DIR = path.resolve(process.argv[2] || path.join(__dirname, '..', 'data', 'inventory'));

const norm = (s) =>
  String(s ?? '').trim().toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\s+/g, ' ');
const slug = (s) => norm(s).replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');

const ARCH = {
  transporte: ['Transporte', 'Critical'],
  analitica: ['Analítica', 'Analytics'],
  erp: ['ERP', 'Support'],
  crm: ['CRM', 'Support'],
};
const TIPOS = {
  computo: 'Cómputo', 'base de datos': 'Base de datos', cache: 'Caché', mensajeria: 'Mensajería',
  red: 'Red', saas: 'SaaS', almacenamiento: 'Almacenamiento',
};
const AMBIENTES = { prd: 'PRD', qas: 'QAS', dev: 'DEV' };
const CRITICIDAD = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const REL_TIPOS = ['data_flow', 'data_replication', 'ha_replica', 'network_traffic'];
// Confidencialidad, integridad y disponibilidad (1 a 3): la suma define la criticidad
// 8-9 Critical, 6-7 High, 4-5 Medium, 3 Low
const criticidadDesdeCid = (c, i, d) => {
  const t = c + i + d;
  return t >= 8 ? 'Critical' : t >= 6 ? 'High' : t >= 4 ? 'Medium' : 'Low';
};
const CID_COLS = ['confidencialidad', 'integridad', 'disponibilidad'];
const BOOL = { true: true, si: true, 1: true, verdadero: true, false: false, no: false, 0: false, falso: false };

function readCsv(name, required) {
  const file = path.join(DIR, name);
  if (!fs.existsSync(file)) throw new Error(`No se encontró ${file}`);
  const { header, rows } = parseCsv(fs.readFileSync(file, 'utf8'));
  const missing = required.filter((c) => !header.includes(c));
  if (missing.length) throw new Error(`${name}: faltan las columnas ${missing.join(', ')}`);
  return rows;
}

// ---------- validación (no toca la base de datos) ----------
function validate(activos, servicios, relaciones) {
  const errors = [];
  const warnings = [];
  const err = (file, line, msg) => errors.push(`${file} línea ${line}: ${msg}`);
  const names = new Map(); // nombre normalizado -> línea

  for (const r of activos) {
    const L = r._line;
    for (const c of ['nombre', 'arquitectura', 'tecnologia', 'tipo', 'ambiente', 'criticidad', 'expuesto_internet', 'responsable', 'custodio']) {
      if (!r[c]) err('activos.csv', L, `falta "${c}"`);
    }
    if (r.nombre) {
      const k = norm(r.nombre);
      if (names.has(k)) err('activos.csv', L, `el nombre "${r.nombre}" está repetido (también en la línea ${names.get(k)})`);
      else names.set(k, L);
    }
    if (r.arquitectura && !ARCH[norm(r.arquitectura)]) err('activos.csv', L, `arquitectura "${r.arquitectura}" no válida (usa Transporte, Analítica, ERP o CRM)`);
    if (r.tipo && !TIPOS[norm(r.tipo)]) err('activos.csv', L, `tipo "${r.tipo}" no válido (usa ${Object.values(TIPOS).join(', ')})`);
    if (r.ambiente && !AMBIENTES[norm(r.ambiente)]) err('activos.csv', L, `ambiente "${r.ambiente}" no válido (usa PRD, QAS o DEV)`);
    if (r.criticidad && !CRITICIDAD[norm(r.criticidad)]) err('activos.csv', L, `criticidad "${r.criticidad}" no válida (usa Critical, High, Medium o Low)`);
    if (r.expuesto_internet && !(norm(r.expuesto_internet) in BOOL)) err('activos.csv', L, `expuesto_internet "${r.expuesto_internet}" debe ser true o false`);

    // C, I y D son opcionales; si se llena una, deben llenarse las tres (1 a 3) y la criticidad debe coincidir con la suma
    const filled = CID_COLS.filter((c) => r[c] !== undefined && r[c] !== '');
    if (filled.length > 0 && filled.length < 3) {
      err('activos.csv', L, `confidencialidad, integridad y disponibilidad deben venir las tres juntas (faltan ${CID_COLS.filter((c) => !filled.includes(c)).join(', ')})`);
    } else if (filled.length === 3) {
      const v = CID_COLS.map((c) => Number(r[c]));
      if (!v.every((n) => Number.isInteger(n) && n >= 1 && n <= 3)) {
        err('activos.csv', L, `confidencialidad, integridad y disponibilidad deben ser 1, 2 o 3 (llegaron ${CID_COLS.map((c) => r[c]).join(', ')})`);
      } else if (CRITICIDAD[norm(r.criticidad)] && CRITICIDAD[norm(r.criticidad)] !== criticidadDesdeCid(...v)) {
        err('activos.csv', L, `"${r.nombre}": C+I+D = ${v.reduce((a, b) => a + b, 0)} corresponde a ${criticidadDesdeCid(...v)}, pero la criticidad dice ${r.criticidad}`);
      }
    }
  }

  const principal = new Map();
  const withServices = new Set();
  for (const r of servicios) {
    const L = r._line;
    if (!r.activo || !r.servicio) { err('servicios.csv', L, 'faltan "activo" o "servicio"'); continue; }
    const k = norm(r.activo);
    if (!names.has(k)) err('servicios.csv', L, `el activo "${r.activo}" no existe en activos.csv (revisa que esté escrito igual)`);
    withServices.add(k);
    if (!(norm(r.es_principal) in BOOL)) err('servicios.csv', L, `es_principal "${r.es_principal}" debe ser true o false`);
    else if (BOOL[norm(r.es_principal)]) principal.set(k, (principal.get(k) || 0) + 1);
  }
  for (const k of withServices) {
    if (names.has(k) && (principal.get(k) || 0) !== 1) {
      errors.push(`servicios.csv: el activo "${activos.find((a) => norm(a.nombre) === k)?.nombre}" debe tener exactamente un servicio con es_principal en true (tiene ${principal.get(k) || 0})`);
    }
  }
  for (const r of activos) {
    if (r.nombre && !withServices.has(norm(r.nombre))) warnings.push(`"${r.nombre}" no aparece en servicios.csv`);
  }

  for (const r of relaciones) {
    const L = r._line;
    if (!names.has(norm(r.origen))) err('relaciones.csv', L, `el origen "${r.origen}" no existe en activos.csv`);
    if (!names.has(norm(r.destino))) err('relaciones.csv', L, `el destino "${r.destino}" no existe en activos.csv`);
    if (norm(r.origen) === norm(r.destino)) err('relaciones.csv', L, 'origen y destino son el mismo activo');
    if (!REL_TIPOS.includes(norm(r.tipo))) err('relaciones.csv', L, `tipo "${r.tipo}" no válido (usa ${REL_TIPOS.join(', ')})`);
  }
  return { errors, warnings };
}

// ---------- carga ----------
async function main() {
  console.log(`Leyendo inventario de: ${DIR}`);
  const activos = readCsv('activos.csv', ['nombre', 'arquitectura', 'tecnologia', 'tipo', 'ambiente', 'criticidad', 'expuesto_internet', 'responsable', 'custodio']);
  const servicios = readCsv('servicios.csv', ['activo', 'servicio', 'es_principal']);
  const relaciones = readCsv('relaciones.csv', ['origen', 'destino', 'tipo']);

  const { errors, warnings } = validate(activos, servicios, relaciones);

  const client = await pool.connect();
  try {
    // Resolver tecnologías contra la base de datos
    const techRows = (await client.query('SELECT technology_id, code, name, version FROM context.technology')).rows;
    const techMap = new Map();
    for (const t of techRows) {
      techMap.set(norm(`${t.name} ${t.version}`), t.technology_id);
      if (t.version === 'N/A') techMap.set(norm(t.name), t.technology_id);
    }
    const toCreate = new Map();
    for (const r of activos) {
      if (!r.tecnologia) continue;
      const k = norm(r.tecnologia);
      if (techMap.has(k) || toCreate.has(k)) continue;
      if (norm(r.nueva_tecnologia) === 'si') {
        // La versión solo se separa si tiene punto (15.10, 7.2.0); si no, queda en el nombre
        const m = r.tecnologia.match(/^(.*\S)\s+(\d+(?:\.\d+)+[\w.\-]*)$/);
        toCreate.set(k, { name: m ? m[1] : r.tecnologia, version: m ? m[2] : 'N/A' });
      } else {
        errors.push(`activos.csv línea ${r._line}: la tecnología "${r.tecnologia}" no existe en la base. Usa una de: ${techRows.map((t) => `${t.name} ${t.version}`).join(', ')}; o pon "sí" en nueva_tecnologia`);
      }
    }

    if (warnings.length) { console.log('\nAvisos:'); warnings.forEach((w) => console.log(`  - ${w}`)); }
    if (errors.length) {
      console.error(`\nSe encontraron ${errors.length} errores. No se cargó nada:`);
      errors.forEach((e) => console.error(`  - ${e}`));
      process.exitCode = 1;
      return;
    }

    await client.query('BEGIN');
    // Columnas de C, I y D (misma sentencia que db/017_asset_cia.sql; se puede repetir sin problema)
    for (const col of ['confidentiality', 'integrity', 'availability']) {
      await client.query(`ALTER TABLE context.asset ADD COLUMN IF NOT EXISTS ${col} SMALLINT CHECK (${col} BETWEEN 1 AND 3)`);
    }
    // Índices que hacen la carga repetible sin duplicados
    await client.query('CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_arch_name ON context.asset (architecture_id, name)');
    await client.query('CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_relation ON context.asset_relation (source_asset_id, target_asset_id, relation_type)');

    // Tecnologías nuevas
    let nextCode = Math.max(0, ...techRows.map((t) => parseInt((t.code.match(/^TECH-(\d+)$/) || [])[1] || 0, 10)));
    for (const [k, t] of toCreate) {
      nextCode++;
      const code = `TECH-${String(nextCode).padStart(3, '0')}`;
      const { rows } = await client.query(
        "INSERT INTO context.technology (code, name, version, version_source) VALUES ($1, $2, $3, 'Supuesto') RETURNING technology_id",
        [code, t.name, t.version]
      );
      techMap.set(k, rows[0].technology_id);
    }

    // Usuarios provisionales por equipo (se reemplazan por personas reales más adelante)
    const userCache = new Map();
    const getUser = async (name, role) => {
      const key = `${norm(name)}|${role}`;
      if (userCache.has(key)) return userCache.get(key);
      const email = `${slug(name)}.${role.toLowerCase()}@example.invalid`;
      const { rows } = await client.query(
        `INSERT INTO context.app_user (name, email, role) VALUES ($1, $2, $3)
         ON CONFLICT (email) DO UPDATE SET name = EXCLUDED.name RETURNING user_id`,
        [name, email, role]
      );
      userCache.set(key, rows[0].user_id);
      return rows[0].user_id;
    };

    // Arquitecturas
    const archIds = new Map();
    for (const r of activos) {
      const [archName, category] = ARCH[norm(r.arquitectura)];
      if (archIds.has(archName)) continue;
      const { rows } = await client.query(
        `INSERT INTO context.architecture (name, business_category) VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE SET business_category = EXCLUDED.business_category RETURNING architecture_id`,
        [archName, category]
      );
      archIds.set(archName, rows[0].architecture_id);
    }

    // Activos
    const assetIds = new Map(); // nombre normalizado -> asset_id
    const assetArch = new Map(); // asset_id -> architecture_id
    for (const r of activos) {
      const archId = archIds.get(ARCH[norm(r.arquitectura)][0]);
      const ownerId = await getUser(r.responsable, 'Owner');
      const custodianId = await getUser(r.custodio, 'Custodian');
      const { rows } = await client.query(
        `INSERT INTO context.asset
           (name, architecture_id, technology_id, asset_type, environment, criticality, owner_id, custodian_id, internet_exposed, hostname,
            confidentiality, integrity, availability)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (architecture_id, name) DO UPDATE SET
           technology_id = EXCLUDED.technology_id, asset_type = EXCLUDED.asset_type, environment = EXCLUDED.environment,
           criticality = EXCLUDED.criticality, owner_id = EXCLUDED.owner_id, custodian_id = EXCLUDED.custodian_id,
           internet_exposed = EXCLUDED.internet_exposed, hostname = EXCLUDED.hostname,
           confidentiality = COALESCE(EXCLUDED.confidentiality, context.asset.confidentiality),
           integrity = COALESCE(EXCLUDED.integrity, context.asset.integrity),
           availability = COALESCE(EXCLUDED.availability, context.asset.availability)
         RETURNING asset_id`,
        [
          r.nombre, archId, techMap.get(norm(r.tecnologia)), TIPOS[norm(r.tipo)], AMBIENTES[norm(r.ambiente)],
          CRITICIDAD[norm(r.criticidad)], ownerId, custodianId, BOOL[norm(r.expuesto_internet)], r.hostname || null,
          ...CID_COLS.map((c) => (r[c] ? Number(r[c]) : null)),
        ]
      );
      assetIds.set(norm(r.nombre), rows[0].asset_id);
      assetArch.set(rows[0].asset_id, archId);
    }

    // Servicios y su relación con los activos
    let links = 0;
    for (const r of servicios) {
      const assetId = assetIds.get(norm(r.activo));
      const { rows } = await client.query(
        `INSERT INTO context.service (name, architecture_id) VALUES ($1, $2)
         ON CONFLICT (architecture_id, name) DO UPDATE SET name = EXCLUDED.name RETURNING service_id`,
        [r.servicio, assetArch.get(assetId)]
      );
      await client.query(
        `INSERT INTO context.asset_service (asset_id, service_id, is_primary) VALUES ($1, $2, $3)
         ON CONFLICT (asset_id, service_id) DO UPDATE SET is_primary = EXCLUDED.is_primary`,
        [assetId, rows[0].service_id, BOOL[norm(r.es_principal)]]
      );
      links++;
    }

    // Relaciones entre activos
    for (const r of relaciones) {
      await client.query(
        `INSERT INTO context.asset_relation (source_asset_id, target_asset_id, relation_type, protocol_port, description)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (source_asset_id, target_asset_id, relation_type) DO UPDATE SET
           protocol_port = EXCLUDED.protocol_port, description = EXCLUDED.description`,
        [assetIds.get(norm(r.origen)), assetIds.get(norm(r.destino)), norm(r.tipo), r.puerto_protocolo || null, r.descripcion || null]
      );
    }

    await client.query('COMMIT');

    const { rows: counts } = await client.query(`
      SELECT 'architecture' AS tabla, count(*)::int AS filas FROM context.architecture
      UNION ALL SELECT 'technology', count(*)::int FROM context.technology
      UNION ALL SELECT 'asset', count(*)::int FROM context.asset
      UNION ALL SELECT 'service', count(*)::int FROM context.service
      UNION ALL SELECT 'asset_service', count(*)::int FROM context.asset_service
      UNION ALL SELECT 'asset_relation', count(*)::int FROM context.asset_relation
      UNION ALL SELECT 'app_user', count(*)::int FROM context.app_user`);
    console.table(counts);
    console.log(`Tecnologías nuevas creadas: ${toCreate.size}`);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(`Falló la carga: ${err.message}`);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

main().catch((err) => { console.error(err.message); process.exitCode = 1; });