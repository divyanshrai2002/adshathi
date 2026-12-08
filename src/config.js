import dotenv from 'dotenv';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(here, '../.env') });

const required = ['DATABASE_URL', 'JWT_SECRET'];
for (const key of required) {
  if (!process.env[key] || process.env[key].startsWith('CHANGE_ME')) {
    throw new Error(`Missing configuration: ${key}. Copy .env.example to .env in the backend folder and configure it.`);
  }
}
if (process.env.JWT_SECRET.length < 48) throw new Error('JWT_SECRET must be at least 48 characters.');
export const config = {
  nodeEnv: process.env.NODE_ENV || 'development',
  port: Number(process.env.API_PORT || 4000),
  webOrigin: process.env.WEB_ORIGIN || 'http://localhost:3000',
  databaseUrl: process.env.DATABASE_URL,
  jwtSecret: process.env.JWT_SECRET,
  cookieSecure: process.env.COOKIE_SECURE === 'true',
  cookieSameSite: process.env.COOKIE_SAME_SITE || 'lax',
  sessionDays: Number(process.env.SESSION_DAYS || 7),
  paymentMode: process.env.PAYMENT_MODE || 'disabled'
};
