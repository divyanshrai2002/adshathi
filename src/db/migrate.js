import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pool } from './index.js';
const here = path.dirname(fileURLToPath(import.meta.url));
const migrationPath = path.resolve(here, '../../database/migrations/001_initial_schema.sql');
try {
  const sql = await fs.readFile(migrationPath, 'utf8');
  await pool.query(sql);
  console.log('AD SHATHI database schema applied successfully.');
} catch (error) {
  console.error('Database migration failed:', error.message);
  process.exitCode = 1;
} finally { await pool.end(); }
