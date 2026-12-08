import bcrypt from 'bcryptjs';
import { pool, query } from './db/index.js';
const { ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_NAME = 'AD SHATHI Master Admin' } = process.env;
if (!ADMIN_EMAIL || !ADMIN_PASSWORD || ADMIN_PASSWORD.length < 16) {
  console.error('Set ADMIN_EMAIL and ADMIN_PASSWORD (at least 16 characters) in the backend .env before running admin:create.');
  process.exitCode = 1;
} else {
  try {
    const existing = await query("SELECT id FROM users WHERE lower(email)=lower($1) AND account_type='MASTER_ADMIN'", [ADMIN_EMAIL]);
    if (existing.rowCount) {
      console.log('A Master Admin with this email already exists. No changes made.');
    } else {
      const hash = await bcrypt.hash(ADMIN_PASSWORD, 12);
      const created = await query("INSERT INTO users(email,full_name,password_hash,account_type,account_status,email_verified) VALUES($1,$2,$3,'MASTER_ADMIN','ACTIVE',TRUE) RETURNING id,email", [ADMIN_EMAIL.toLowerCase(), ADMIN_NAME, hash]);
      await query('INSERT INTO audit_logs(actor_user_id,action_code,entity_type,entity_id) VALUES($1,$2,$3,$4)', [created.rows[0].id, 'MASTER_ADMIN_BOOTSTRAPPED', 'USER', created.rows[0].id]);
      console.log('Master Admin created:', created.rows[0].email);
    }
  } catch (error) {
    console.error('Admin creation failed:', error.message);
    process.exitCode = 1;
  } finally { await pool.end(); }
}
