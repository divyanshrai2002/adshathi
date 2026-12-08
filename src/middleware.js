import jwt from 'jsonwebtoken';
import { timingSafeEqual, randomBytes } from 'node:crypto';
import { config } from './config.js';
import { query } from './db/index.js';

export function csrfProtection(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const cookieToken = req.cookies?.['XSRF-TOKEN'];
  const headerToken = req.get('X-XSRF-TOKEN');
  if (!cookieToken || !headerToken) return res.status(403).json({ error: { code: 'CSRF_MISSING', message: 'Security token missing. Refresh the page and try again.' } });
  const a = Buffer.from(cookieToken);
  const b = Buffer.from(headerToken);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return res.status(403).json({ error: { code: 'CSRF_INVALID', message: 'Security token invalid. Refresh the page and try again.' } });
  next();
}

export function issueCsrf(req, res) {
  const token = randomBytes(32).toString('hex');
  res.cookie('XSRF-TOKEN', token, {
    httpOnly: false, secure: config.cookieSecure, sameSite: config.cookieSameSite,
    path: '/', maxAge: 8 * 60 * 60 * 1000
  });
  return res.json({ data: { token } });
}

export async function optionalAuth(req, _res, next) {
  try {
    const token = req.cookies?.adshathi_session;
    if (token) {
      const claims = jwt.verify(token, config.jwtSecret);
      const result = await query(
        `SELECT u.id, u.email, u.phone, u.full_name, u.account_type, u.account_status,
                s.id AS session_id
         FROM auth_sessions s JOIN users u ON u.id=s.user_id
         WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at > NOW()`,
        [claims.sid, claims.sub]
      );
      if (result.rowCount) req.user = result.rows[0];
    }
  } catch { /* Invalid sessions remain anonymous. */ }
  next();
}

export function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: { code: 'AUTH_REQUIRED', message: 'Please sign in to continue.' } });
  if (req.user.account_status === 'SUSPENDED' || req.user.account_status === 'CLOSED') return res.status(403).json({ error: { code: 'ACCOUNT_BLOCKED', message: 'This account is not active.' } });
  next();
}

export function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: { code: 'AUTH_REQUIRED', message: 'Please sign in.' } });
    if (!roles.includes(req.user.account_type)) return res.status(403).json({ error: { code: 'ROLE_FORBIDDEN', message: 'Your account does not have permission for this action.' } });
    next();
  };
}
