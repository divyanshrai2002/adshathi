import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { config } from './config.js';
import { pool, query, withTransaction } from './db/index.js';
import { csrfProtection, issueCsrf, optionalAuth, requireAuth, requireRole } from './middleware.js';

const app = express();
app.disable('x-powered-by');
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin: config.webOrigin, credentials: true }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(rateLimit({ windowMs: 60_000, limit: 180, standardHeaders: 'draft-8', legacyHeaders: false }));
app.use(optionalAuth);
app.use(csrfProtection);

const api = express.Router();
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: { code: 'AUTH_RATE_LIMIT', message: 'Too many authentication attempts. Try again later.' } } });
const send = (res, data, status = 200) => res.status(status).json({ data });
const fail = (res, status, code, message) => res.status(status).json({ error: { code, message } });
const emailSchema = z.string().trim().email().max(320);
const passwordSchema = z.string().min(12).max(128);
const money = (value) => Math.round(Number(value) * 100);
const publicUser = (u) => ({ id: u.id, email: u.email, phone: u.phone, fullName: u.full_name, accountType: u.account_type, accountStatus: u.account_status });

api.get('/health', (_req, res) => send(res, { status: 'UP', service: 'AD SHATHI API' }));
api.get('/auth/csrf', issueCsrf);

// Authentication: public registration is open for Business, Creator and Agency.
api.post('/auth/register', authLimiter, async (req, res, next) => {
  try {
    const schema = z.object({
      email: emailSchema, password: passwordSchema,
      fullName: z.string().trim().min(2).max(160), phone: z.string().trim().min(8).max(32),
      accountType: z.enum(['BUSINESS', 'CREATOR', 'AGENCY']),
      profileName: z.string().trim().min(2).max(180).optional(), city: z.string().trim().max(100).optional(),
      state: z.string().trim().max(100).optional()
    });
    const input = schema.parse(req.body);
    const hash = await bcrypt.hash(input.password, 12);
    const userId = randomUUID();
    await withTransaction(async (db) => {
      await db.query(
        `INSERT INTO users(id,email,phone,full_name,password_hash,account_type,account_status)
         VALUES($1,$2,$3,$4,$5,$6,'ACTIVE')`,
        [userId, input.email.toLowerCase(), input.phone, input.fullName, hash, input.accountType]
      );
      if (input.accountType === 'CREATOR') {
        await db.query('INSERT INTO creator_profiles(user_id,display_name,city,state) VALUES($1,$2,$3,$4)', [userId, input.profileName || input.fullName, input.city || null, input.state || null]);
      } else if (input.accountType === 'BUSINESS') {
        await db.query('INSERT INTO business_profiles(user_id,business_name,city,state) VALUES($1,$2,$3,$4)', [userId, input.profileName || input.fullName, input.city || null, input.state || null]);
      } else {
        await db.query('INSERT INTO agency_profiles(user_id,agency_name,city,state) VALUES($1,$2,$3,$4)', [userId, input.profileName || input.fullName, input.city || null, input.state || null]);
      }
      await db.query('INSERT INTO audit_logs(actor_user_id,action_code,entity_type,entity_id) VALUES($1,$2,$3,$4)', [userId, 'USER_REGISTERED', 'USER', userId]);
    });
    return send(res, { userId, accountType: input.accountType, message: 'Registration successful. Add email/phone verification before public production launch.' }, 201);
  } catch (error) { next(error); }
});

api.post('/auth/login', authLimiter, async (req, res, next) => {
  try {
    const input = z.object({ email: emailSchema, password: z.string().min(1), accountType: z.enum(['BUSINESS','CREATOR','AGENCY','MASTER_ADMIN','STAFF']) }).parse(req.body);
    const result = await query('SELECT * FROM users WHERE lower(email)=lower($1) AND account_type=$2', [input.email, input.accountType]);
    if (!result.rowCount || !(await bcrypt.compare(input.password, result.rows[0].password_hash))) return fail(res, 401, 'INVALID_CREDENTIALS', 'Email or password is incorrect.');
    const user = result.rows[0];
    if (['SUSPENDED','CLOSED'].includes(user.account_status)) return fail(res, 403, 'ACCOUNT_BLOCKED', 'Your account is not active.');
    const sid = randomUUID();
    const expiresAt = new Date(Date.now() + config.sessionDays * 86400000);
    await query('INSERT INTO auth_sessions(id,user_id,expires_at,user_agent,ip_address) VALUES($1,$2,$3,$4,$5)', [sid, user.id, expiresAt, req.get('user-agent') || null, req.ip]);
    const token = jwt.sign({ sub: user.id, sid, typ: user.account_type }, config.jwtSecret, { expiresIn: `${config.sessionDays}d`, issuer: 'ad-shathi' });
    res.cookie('adshathi_session', token, { httpOnly: true, secure: config.cookieSecure, sameSite: config.cookieSameSite, path: '/', maxAge: config.sessionDays * 86400000 });
    return send(res, { user: publicUser(user) });
  } catch (error) { next(error); }
});

api.post('/auth/logout', requireAuth, async (req, res, next) => {
  try {
    await query('UPDATE auth_sessions SET revoked_at=NOW() WHERE id=$1', [req.user.session_id]);
    res.clearCookie('adshathi_session', { path: '/' });
    return send(res, { message: 'Signed out.' });
  } catch (error) { next(error); }
});
api.get('/auth/me', requireAuth, async (req, res) => send(res, { user: publicUser(req.user) }));

api.get('/profile/me', requireAuth, async (req, res, next) => {
  try {
    const table = { BUSINESS: 'business_profiles', CREATOR: 'creator_profiles', AGENCY: 'agency_profiles' }[req.user.account_type];
    if (!table) return send(res, { profile: null });
    const result = await query(`SELECT * FROM ${table} WHERE user_id=$1`, [req.user.id]);
    return send(res, { profile: result.rows[0] || null });
  } catch (error) { next(error); }
});

api.put('/profile/me', requireAuth, async (req, res, next) => {
  try {
    const data = z.object({
      displayName: z.string().trim().min(2).max(180).optional(), businessName: z.string().trim().min(2).max(180).optional(), agencyName: z.string().trim().min(2).max(180).optional(),
      description: z.string().max(3000).optional(), category: z.string().max(100).optional(), city: z.string().max(100).optional(), state: z.string().max(100).optional(),
      niches: z.array(z.string().max(50)).max(30).optional(), languages: z.array(z.string().max(50)).max(20).optional(), socialLinks: z.record(z.string(), z.string().url()).optional(),
      startingPriceRupees: z.number().min(0).max(10_000_000).optional(), barterAvailable: z.boolean().optional(), serviceRadiusKm: z.number().int().min(1).max(500).optional(), locationDiscoveryEnabled: z.boolean().optional()
    }).parse(req.body);
    let table, columns, values;
    if (req.user.account_type === 'CREATOR') {
      table = 'creator_profiles';
      columns = ['display_name','description','city','state','niches','languages','social_links','starting_price_paise','barter_available','service_radius_km','location_discovery_enabled'];
      values = [data.displayName,data.description,data.city,data.state,data.niches,data.languages,data.socialLinks,data.startingPriceRupees == null ? null : money(data.startingPriceRupees),data.barterAvailable,data.serviceRadiusKm,data.locationDiscoveryEnabled];
    } else if (req.user.account_type === 'BUSINESS') {
      table = 'business_profiles'; columns = ['business_name','description','category','city','state']; values = [data.businessName,data.description,data.category,data.city,data.state];
    } else if (req.user.account_type === 'AGENCY') {
      table = 'agency_profiles'; columns = ['agency_name','description','category','city','state']; values = [data.agencyName,data.description,data.category,data.city,data.state];
    } else return fail(res, 403, 'PROFILE_ROLE', 'This account cannot edit a marketplace profile.');
    const sets = [];
    const params = [req.user.id];
    for (let i = 0; i < columns.length; i++) if (values[i] !== undefined && values[i] !== null) { params.push(values[i]); sets.push(`${columns[i]}=$${params.length}`); }
    if (sets.length) await query(`UPDATE ${table} SET ${sets.join(', ')}, updated_at=NOW() WHERE user_id=$1`, params);
    return send(res, { message: 'Profile updated.' });
  } catch (error) { next(error); }
});

// Marketplace discovery and campaigns.
api.get('/creators', async (req, res, next) => {
  try {
    const city = req.query.city ? String(req.query.city) : null;
    const niche = req.query.niche ? String(req.query.niche) : null;
    const result = await query(
      `SELECT u.id, cp.display_name, cp.bio, cp.city, cp.state, cp.niches, cp.languages, cp.follower_count, cp.starting_price_paise, cp.barter_available, cp.verification_status
       FROM creator_profiles cp JOIN users u ON u.id=cp.user_id WHERE u.account_status='ACTIVE'
       AND ($1::text IS NULL OR lower(cp.city)=lower($1)) AND ($2::text IS NULL OR $2=ANY(cp.niches)) ORDER BY cp.created_at DESC LIMIT 100`, [city,niche]);
    return send(res, { creators: result.rows });
  } catch (error) { next(error); }
});
api.get('/agencies', async (req, res, next) => {
  try {
    const city = req.query.city ? String(req.query.city) : null;
    const result = await query(`SELECT u.id, ap.agency_name, ap.description, ap.category, ap.services, ap.city, ap.state, ap.verification_status FROM agency_profiles ap JOIN users u ON u.id=ap.user_id WHERE u.account_status='ACTIVE' AND ($1::text IS NULL OR lower(ap.city)=lower($1)) ORDER BY ap.created_at DESC LIMIT 100`, [city]);
    return send(res, { agencies: result.rows });
  } catch (error) { next(error); }
});

api.get('/campaigns', async (req, res, next) => {
  try {
    const params = [];
    let visibility = "c.status='PUBLISHED'";
    if (req.user?.account_type === 'CREATOR') visibility += " AND c.target_type IN ('CREATOR','BOTH')";
    if (req.user?.account_type === 'AGENCY') visibility += " AND c.target_type IN ('AGENCY','BOTH')";
    if (req.user?.account_type === 'BUSINESS') { params.push(req.user.id); visibility += ` AND c.business_id=$${params.length}`; }
    const result = await query(`SELECT c.*, bp.business_name FROM campaigns c JOIN business_profiles bp ON bp.user_id=c.business_id WHERE ${visibility} ORDER BY c.created_at DESC LIMIT 100`, params);
    return send(res, { campaigns: result.rows });
  } catch (error) { next(error); }
});

api.post('/campaigns', requireAuth, requireRole('BUSINESS'), async (req, res, next) => {
  try {
    const v = z.object({ title: z.string().trim().min(4).max(200), description: z.string().trim().min(20).max(6000), targetType: z.enum(['CREATOR','AGENCY','BOTH']), budgetMinRupees: z.number().min(0), budgetMaxRupees: z.number().positive(), category: z.string().max(100).optional(), city: z.string().max(100).optional(), state: z.string().max(100).optional(), radiusKm: z.number().int().min(1).max(500).default(25), niches: z.array(z.string()).max(30).default([]), platforms: z.array(z.string()).max(15).default([]), deliverables: z.array(z.string()).max(30).default([]), publish: z.boolean().default(true) }).parse(req.body);
    if (v.budgetMaxRupees < v.budgetMinRupees) return fail(res, 400, 'BUDGET_INVALID', 'Maximum budget must be greater than or equal to minimum budget.');
    const result = await query(`INSERT INTO campaigns(business_id,title,description,target_type,budget_min_paise,budget_max_paise,category,city,state,radius_km,niches,platforms,deliverables,status)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *`,
      [req.user.id,v.title,v.description,v.targetType,money(v.budgetMinRupees),money(v.budgetMaxRupees),v.category||null,v.city||null,v.state||null,v.radiusKm,v.niches,v.platforms,JSON.stringify(v.deliverables),v.publish?'PUBLISHED':'DRAFT']);
    await query('INSERT INTO audit_logs(actor_user_id,action_code,entity_type,entity_id) VALUES($1,$2,$3,$4)', [req.user.id,'CAMPAIGN_CREATED','CAMPAIGN',result.rows[0].id]);
    return send(res, { campaign: result.rows[0] }, 201);
  } catch (error) { next(error); }
});

api.get('/campaigns/:id', async (req, res, next) => {
  try {
    const result = await query("SELECT c.*, bp.business_name FROM campaigns c JOIN business_profiles bp ON bp.user_id=c.business_id WHERE c.id=$1 AND (c.status='PUBLISHED' OR c.business_id=$2)", [req.params.id, req.user?.id || null]);
    if (!result.rowCount) return fail(res, 404, 'NOT_FOUND', 'Campaign not found.');
    return send(res, { campaign: result.rows[0] });
  } catch (error) { next(error); }
});

api.post('/campaigns/:id/applications', requireAuth, requireRole('CREATOR','AGENCY'), async (req, res, next) => {
  try {
    const v = z.object({ proposal: z.string().max(4000).optional(), proposedAmountRupees: z.number().min(1).max(10_000_000), proposedCreatorId: z.string().uuid().optional() }).parse(req.body);
    const c = await query('SELECT * FROM campaigns WHERE id=$1 AND status=$2', [req.params.id,'PUBLISHED']);
    if (!c.rowCount) return fail(res, 404, 'CAMPAIGN_NOT_FOUND', 'Published campaign not found.');
    const type = req.user.account_type;
    if (type === 'CREATOR' && !['CREATOR','BOTH'].includes(c.rows[0].target_type)) return fail(res, 403, 'CAMPAIGN_TARGET', 'This campaign is not open to direct creator applications.');
    if (type === 'AGENCY' && !['AGENCY','BOTH'].includes(c.rows[0].target_type)) return fail(res, 403, 'CAMPAIGN_TARGET', 'This campaign is not open to agency proposals.');
    let creatorId = null;
    if (type === 'CREATOR') creatorId = req.user.id;
    else if (v.proposedCreatorId) {
      const rel = await query("SELECT id FROM agency_creator_relationships WHERE agency_id=$1 AND creator_id=$2 AND status='ACTIVE' AND permissions->>'submit_proposals'='true'", [req.user.id,v.proposedCreatorId]);
      if (!rel.rowCount) return fail(res, 403, 'CREATOR_NOT_AUTHORIZED', 'This creator has not authorized your agency to submit proposals.');
      creatorId = v.proposedCreatorId;
    } else return fail(res, 400, 'CREATOR_REQUIRED', 'Select an authorized creator for this agency proposal.');
    const result = await query(`INSERT INTO campaign_applications(campaign_id,applicant_user_id,application_type,agency_id,proposed_creator_id,proposal,proposed_amount_paise)
      VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *`, [req.params.id,req.user.id,type,type==='AGENCY'?req.user.id:null,creatorId,v.proposal||null,money(v.proposedAmountRupees)]);
    return send(res, { application: result.rows[0] }, 201);
  } catch (error) { next(error); }
});

api.get('/campaigns/:id/applications', requireAuth, requireRole('BUSINESS'), async (req, res, next) => {
  try {
    const owner = await query('SELECT id FROM campaigns WHERE id=$1 AND business_id=$2', [req.params.id,req.user.id]);
    if (!owner.rowCount) return fail(res, 404, 'CAMPAIGN_NOT_FOUND', 'Campaign not found.');
    const result = await query(`SELECT a.*, u.full_name AS applicant_name, cp.display_name AS proposed_creator_name, ap.agency_name
      FROM campaign_applications a JOIN users u ON u.id=a.applicant_user_id
      LEFT JOIN creator_profiles cp ON cp.user_id=a.proposed_creator_id LEFT JOIN agency_profiles ap ON ap.user_id=a.agency_id
      WHERE a.campaign_id=$1 ORDER BY a.created_at DESC`, [req.params.id]);
    return send(res, { applications: result.rows });
  } catch (error) { next(error); }
});

api.post('/applications/:id/accept', requireAuth, requireRole('BUSINESS'), async (req, res, next) => {
  try {
    const created = await withTransaction(async (db) => {
      const a = await db.query(`SELECT a.*, c.business_id, c.id AS campaign_id FROM campaign_applications a JOIN campaigns c ON c.id=a.campaign_id WHERE a.id=$1 FOR UPDATE`, [req.params.id]);
      if (!a.rowCount || a.rows[0].business_id !== req.user.id) throw Object.assign(new Error('Application not found for your business.'), { status: 404, code: 'APPLICATION_NOT_FOUND' });
      const appRow = a.rows[0];
      if (appRow.status === 'ACCEPTED') throw Object.assign(new Error('Application has already been accepted.'), { status: 409, code: 'ALREADY_ACCEPTED' });
      const creatorId = appRow.proposed_creator_id || (appRow.application_type === 'CREATOR' ? appRow.applicant_user_id : null);
      if (!creatorId) throw Object.assign(new Error('Agency proposal must identify an authorized creator.'), { status: 400, code: 'CREATOR_REQUIRED' });
      const feeSetting = await db.query("SELECT value::text AS value FROM app_settings WHERE key='platform_fee_percent'");
      const minSetting = await db.query("SELECT value::text AS value FROM app_settings WHERE key='platform_fee_min_paise'");
      const amount = Number(appRow.proposed_amount_paise);
      const percent = Number(feeSetting.rows[0]?.value || 3);
      const minimum = Number(minSetting.rows[0]?.value || 4900);
      const fee = Math.max(Math.round(amount * percent / 100), minimum);
      const sequence = await db.query("SELECT nextval('deal_number_seq') AS n");
      const code = `ADSH-DEAL-${new Date().getFullYear()}-${String(sequence.rows[0].n).padStart(6,'0')}`;
      const deal = await db.query(`INSERT INTO deals(deal_code,campaign_id,application_id,business_id,creator_id,agency_id,collaboration_amount_paise,platform_fee_paise,agency_fee_paise,total_business_amount_paise,status)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,0,$9,'PAYMENT_PENDING') RETURNING *`, [code,appRow.campaign_id,appRow.id,req.user.id,creatorId,appRow.agency_id,amount,fee,amount+fee]);
      await db.query("UPDATE campaign_applications SET status='ACCEPTED',updated_at=NOW() WHERE id=$1", [appRow.id]);
      await db.query('INSERT INTO agreements(deal_id,terms,status) VALUES($1,$2::jsonb,\'PENDING_SIGNATURE\')', [deal.rows[0].id, JSON.stringify({ deliverable: 'Confirm deliverables in the deal workspace', collaborationAmountPaise: amount, platformFeePaise: fee, platformFeePayer: 'BUSINESS', note: 'Template only. Obtain legal review before production use.' })]);
      await db.query('INSERT INTO audit_logs(actor_user_id,action_code,entity_type,entity_id) VALUES($1,$2,$3,$4)', [req.user.id,'APPLICATION_ACCEPTED','DEAL',deal.rows[0].id]);
      return deal.rows[0];
    });
    return send(res, { deal: created }, 201);
  } catch (error) { next(error); }
});

api.get('/deals', requireAuth, async (req, res, next) => {
  try {
    const col = { BUSINESS: 'business_id', CREATOR: 'creator_id', AGENCY: 'agency_id', MASTER_ADMIN: null, STAFF: null }[req.user.account_type];
    const result = col ? await query(`SELECT d.*, c.title AS campaign_title FROM deals d JOIN campaigns c ON c.id=d.campaign_id WHERE d.${col}=$1 ORDER BY d.created_at DESC`, [req.user.id]) : await query('SELECT d.*, c.title AS campaign_title FROM deals d JOIN campaigns c ON c.id=d.campaign_id ORDER BY d.created_at DESC LIMIT 300');
    return send(res, { deals: result.rows });
  } catch (error) { next(error); }
});

// Immutable, append-only wallet view. Demo payment endpoints never move real funds.
api.get('/wallet', requireAuth, async (req, res, next) => {
  try {
    const result = await query(`SELECT COALESCE(SUM(CASE WHEN direction='CREDIT' THEN amount_paise ELSE -amount_paise END),0)::bigint AS balance_paise,
      COUNT(*)::int AS entry_count FROM wallet_ledger_entries WHERE owner_user_id=$1`, [req.user.id]);
    const entries = await query('SELECT id,account_code,entry_type,direction,amount_paise,currency,description,created_at FROM wallet_ledger_entries WHERE owner_user_id=$1 ORDER BY created_at DESC LIMIT 100', [req.user.id]);
    return send(res, { balancePaise: Number(result.rows[0].balance_paise), entryCount: result.rows[0].entry_count, entries: entries.rows, mode: config.paymentMode === 'mock' ? 'DEMO_ONLY_NO_REAL_MONEY' : 'PROVIDER_NOT_CONFIGURED' });
  } catch (error) { next(error); }
});

api.post('/deals/:id/demo-payment', requireAuth, requireRole('BUSINESS'), async (req, res, next) => {
  try {
    if (config.nodeEnv !== 'development' || config.paymentMode !== 'mock') return fail(res, 501, 'PAYMENT_PROVIDER_REQUIRED', 'Connect an approved marketplace payment provider before collecting money.');
    const deal = await query("SELECT * FROM deals WHERE id=$1 AND business_id=$2 AND status='PAYMENT_PENDING'", [req.params.id,req.user.id]);
    if (!deal.rowCount) return fail(res,404,'DEAL_NOT_PAYABLE','Payable deal not found.');
    const idempotencyKey = `demo_${deal.rows[0].id}`;
    const result = await query(`INSERT INTO payment_transactions(deal_id,payer_user_id,amount_paise,provider,status,idempotency_key,metadata)
      VALUES($1,$2,$3,'MOCK_DEMO','PENDING',$4,'{"demo":true,"noRealMoney":true}'::jsonb)
      ON CONFLICT(idempotency_key) DO UPDATE SET idempotency_key=EXCLUDED.idempotency_key RETURNING *`, [deal.rows[0].id,req.user.id,deal.rows[0].total_business_amount_paise,idempotencyKey]);
    return send(res, { payment: result.rows[0], notice: 'DEMO ONLY: no real payment is collected or transferred.' }, 201);
  } catch (error) { next(error); }
});

api.post('/payments/:id/demo-complete', requireAuth, requireRole('BUSINESS'), async (req, res, next) => {
  try {
    if (config.nodeEnv !== 'development' || config.paymentMode !== 'mock') return fail(res, 501, 'PAYMENT_PROVIDER_REQUIRED', 'A compliant payment provider is not configured.');
    const result = await withTransaction(async (db) => {
      const p = await db.query('SELECT p.*,d.creator_id,d.collaboration_amount_paise,d.platform_fee_paise,d.id AS deal_id FROM payment_transactions p JOIN deals d ON d.id=p.deal_id WHERE p.id=$1 AND p.payer_user_id=$2 FOR UPDATE', [req.params.id,req.user.id]);
      if (!p.rowCount) throw Object.assign(new Error('Payment record not found.'), { status: 404, code: 'PAYMENT_NOT_FOUND' });
      const payment = p.rows[0];
      if (payment.status === 'DEMO_SUCCEEDED') return payment;
      await db.query("UPDATE payment_transactions SET status='DEMO_SUCCEEDED',updated_at=NOW() WHERE id=$1", [payment.id]);
      await db.query("UPDATE deals SET status='IN_PROGRESS',updated_at=NOW() WHERE id=$1", [payment.deal_id]);
      const rows = [
        [req.user.id,'BUSINESS_WALLET','CAMPAIGN_PAYMENT','DEBIT',Number(payment.amount_paise),`demo_${payment.id}_business`,'Demo business payment (no real money)'],
        [payment.creator_id,'CREATOR_WALLET','CREATOR_EARNING','CREDIT',Number(payment.collaboration_amount_paise),`demo_${payment.id}_creator`,'Demo creator earning (not withdrawable)'],
        [null,'PLATFORM_REVENUE','PLATFORM_FEE','CREDIT',Number(payment.platform_fee_paise),`demo_${payment.id}_platform`,'Demo platform fee (no real revenue)']
      ];
      for (const r of rows) await db.query('INSERT INTO wallet_ledger_entries(owner_user_id,account_code,deal_id,payment_transaction_id,entry_type,direction,amount_paise,idempotency_key,description) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(idempotency_key) DO NOTHING', [r[0],r[1],payment.deal_id,payment.id,r[2],r[3],r[4],r[5],r[6]]);
      return { ...payment, status: 'DEMO_SUCCEEDED' };
    });
    return send(res, { payment: result, notice: 'DEMO ONLY: this does not represent a real charge, payout or settlement.' });
  } catch (error) { next(error); }
});

// Creator authorizes agency representation; agency cannot add creators unilaterally.
api.post('/agency/creators/invite', requireAuth, requireRole('AGENCY'), async (req, res, next) => {
  try {
    const v = z.object({ creatorId: z.string().uuid(), submitProposals: z.boolean().default(false), manageRates: z.boolean().default(false) }).parse(req.body);
    const creator = await query("SELECT id FROM users WHERE id=$1 AND account_type='CREATOR'", [v.creatorId]);
    if (!creator.rowCount) return fail(res,404,'CREATOR_NOT_FOUND','Creator not found.');
    const result = await query(`INSERT INTO agency_creator_relationships(agency_id,creator_id,status,permissions,invited_by)
      VALUES($1,$2,'INVITED',$3::jsonb,$1) ON CONFLICT(agency_id,creator_id) DO UPDATE SET status='INVITED',permissions=EXCLUDED.permissions,updated_at=NOW() RETURNING *`, [req.user.id,v.creatorId,JSON.stringify({view_profile:true,submit_proposals:v.submitProposals,manage_rates:v.manageRates})]);
    return send(res,{ invitation:result.rows[0] },201);
  } catch(error){ next(error); }
});
api.get('/agency/relationships', requireAuth, async (req,res,next)=>{
  try {
    let result;
    if(req.user.account_type==='AGENCY') result=await query('SELECT r.*,u.full_name,cp.display_name FROM agency_creator_relationships r JOIN users u ON u.id=r.creator_id JOIN creator_profiles cp ON cp.user_id=u.id WHERE r.agency_id=$1 ORDER BY r.created_at DESC',[req.user.id]);
    else if(req.user.account_type==='CREATOR') result=await query('SELECT r.*,u.full_name,ap.agency_name FROM agency_creator_relationships r JOIN users u ON u.id=r.agency_id JOIN agency_profiles ap ON ap.user_id=u.id WHERE r.creator_id=$1 ORDER BY r.created_at DESC',[req.user.id]);
    else return fail(res,403,'ROLE_FORBIDDEN','Only creators and agencies can view representation requests.');
    return send(res,{relationships:result.rows});
  }catch(error){next(error);}
});
api.post('/agency/relationships/:id/respond', requireAuth, requireRole('CREATOR'), async(req,res,next)=>{
  try{
    const status=z.enum(['ACTIVE','REJECTED','REVOKED']).parse(req.body.status);
    const result=await query("UPDATE agency_creator_relationships SET status=$1,updated_at=NOW() WHERE id=$2 AND creator_id=$3 AND status IN ('INVITED','ACTIVE') RETURNING *",[status,req.params.id,req.user.id]);
    if(!result.rowCount)return fail(res,404,'INVITATION_NOT_FOUND','Invitation not found or already processed.');
    return send(res,{relationship:result.rows[0]});
  }catch(error){next(error);}
});

api.post('/support/tickets',requireAuth,async(req,res,next)=>{
  try{
    const v=z.object({subject:z.string().min(4).max(200),category:z.string().min(2).max(60),description:z.string().min(10).max(5000),priority:z.enum(['LOW','NORMAL','HIGH','URGENT']).default('NORMAL')}).parse(req.body);
    const result=await query('INSERT INTO support_tickets(user_id,subject,category,description,priority) VALUES($1,$2,$3,$4,$5) RETURNING *',[req.user.id,v.subject,v.category,v.description,v.priority]);
    return send(res,{ticket:result.rows[0]},201);
  }catch(error){next(error);}
});
api.get('/support/tickets',requireAuth,async(req,res,next)=>{
  try{const result=await query('SELECT * FROM support_tickets WHERE user_id=$1 ORDER BY created_at DESC',[req.user.id]);return send(res,{tickets:result.rows});}catch(error){next(error);}
});

api.get('/ads',async(_req,res,next)=>{try{const result=await query("SELECT id,brand_name,title,creative_url,destination_url,placement,target_city,starts_at,ends_at FROM ad_campaigns WHERE status='ACTIVE' AND (starts_at IS NULL OR starts_at<=NOW()) AND (ends_at IS NULL OR ends_at>NOW()) ORDER BY created_at DESC LIMIT 30");return send(res,{ads:result.rows});}catch(error){next(error);}});
api.post('/admin/ads',requireAuth,requireRole('MASTER_ADMIN','STAFF'),async(req,res,next)=>{
  try{const v=z.object({brandName:z.string().min(2).max(180),title:z.string().min(2).max(200),creativeUrl:z.string().url().optional(),destinationUrl:z.string().url().optional(),placement:z.string().min(2).max(50),targetCity:z.string().max(100).optional(),budgetRupees:z.number().min(0)}).parse(req.body);const a=await query("INSERT INTO ad_campaigns(advertiser_user_id,brand_name,title,creative_url,destination_url,placement,target_city,budget_paise) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *",[req.user.id,v.brandName,v.title,v.creativeUrl||null,v.destinationUrl||null,v.placement,v.targetCity||null,money(v.budgetRupees)]);return send(res,{ad:a.rows[0]},201);}catch(error){next(error);}
});
api.patch('/admin/ads/:id/status',requireAuth,requireRole('MASTER_ADMIN','STAFF'),async(req,res,next)=>{
 try{const status=z.enum(['APPROVED','REJECTED','SCHEDULED','ACTIVE','PAUSED','EXPIRED']).parse(req.body.status);const a=await query('UPDATE ad_campaigns SET status=$1 WHERE id=$2 RETURNING *',[status,req.params.id]);if(!a.rowCount)return fail(res,404,'AD_NOT_FOUND','Advertisement not found.');return send(res,{ad:a.rows[0]});}catch(error){next(error);}
});

api.get('/dashboard/summary',requireAuth,async(req,res,next)=>{
 try{
  const type=req.user.account_type;let summary={account:publicUser(req.user)};
  if(type==='BUSINESS'){
   const [c,d,a]=await Promise.all([query('SELECT COUNT(*)::int AS count FROM campaigns WHERE business_id=$1',[req.user.id]),query('SELECT COUNT(*)::int AS count FROM deals WHERE business_id=$1',[req.user.id]),query("SELECT COUNT(*)::int AS count FROM campaign_applications a JOIN campaigns c ON c.id=a.campaign_id WHERE c.business_id=$1 AND a.status IN ('SUBMITTED','SHORTLISTED','NEGOTIATION')",[req.user.id])]);summary={...summary,campaigns:c.rows[0].count,deals:d.rows[0].count,pendingApplications:a.rows[0].count};
  }else if(type==='CREATOR'){
   const [d,a,w]=await Promise.all([query('SELECT COUNT(*)::int AS count FROM deals WHERE creator_id=$1',[req.user.id]),query('SELECT COUNT(*)::int AS count FROM campaign_applications WHERE applicant_user_id=$1',[req.user.id]),query("SELECT COALESCE(SUM(CASE WHEN direction='CREDIT' THEN amount_paise ELSE -amount_paise END),0)::bigint AS balance FROM wallet_ledger_entries WHERE owner_user_id=$1",[req.user.id])]);summary={...summary,deals:d.rows[0].count,applications:a.rows[0].count,walletBalancePaise:Number(w.rows[0].balance)};
  }else if(type==='AGENCY'){
   const [r,a,d]=await Promise.all([query("SELECT COUNT(*)::int AS count FROM agency_creator_relationships WHERE agency_id=$1 AND status='ACTIVE'",[req.user.id]),query("SELECT COUNT(*)::int AS count FROM campaign_applications WHERE applicant_user_id=$1",[req.user.id]),query('SELECT COUNT(*)::int AS count FROM deals WHERE agency_id=$1',[req.user.id])]);summary={...summary,managedCreators:r.rows[0].count,proposals:a.rows[0].count,deals:d.rows[0].count};
  }else if(type==='MASTER_ADMIN'||type==='STAFF'){
   const [u,c,d,l]=await Promise.all([query('SELECT COUNT(*)::int AS count FROM users'),query("SELECT COUNT(*)::int AS count FROM campaigns WHERE status='PUBLISHED'"),query('SELECT COUNT(*)::int AS count FROM deals'),query('SELECT COALESCE(SUM(amount_paise),0)::bigint AS volume FROM payment_transactions WHERE status IN (\'SUCCEEDED\',\'DEMO_SUCCEEDED\')')]);summary={...summary,totalUsers:u.rows[0].count,activeCampaigns:c.rows[0].count,totalDeals:d.rows[0].count,recordedPaymentVolumePaise:Number(l.rows[0].volume),paymentMode:config.paymentMode};
  }
  return send(res,summary);
 }catch(error){next(error);}
});

api.get('/admin/overview',requireAuth,requireRole('MASTER_ADMIN','STAFF'),async(req,res,next)=>{
 try{
  const [users,campaigns,deals,ledger,tickets,ads]=await Promise.all([
   query("SELECT account_type,COUNT(*)::int AS count FROM users GROUP BY account_type"),
   query("SELECT status,COUNT(*)::int AS count FROM campaigns GROUP BY status"),
   query("SELECT status,COUNT(*)::int AS count FROM deals GROUP BY status"),
   query("SELECT account_code,direction,COALESCE(SUM(amount_paise),0)::bigint AS amount_paise FROM wallet_ledger_entries GROUP BY account_code,direction"),
   query("SELECT status,COUNT(*)::int AS count FROM support_tickets GROUP BY status"),
   query("SELECT status,COUNT(*)::int AS count FROM ad_campaigns GROUP BY status")
  ]);
  return send(res,{users:users.rows,campaigns:campaigns.rows,deals:deals.rows,ledger:ledger.rows,tickets:tickets.rows,advertisements:ads.rows,paymentMode:config.paymentMode});
 }catch(error){next(error);}
});

app.use('/api/v1', api);
app.use((req,res)=>fail(res,404,'ROUTE_NOT_FOUND',`No route for ${req.method} ${req.path}`));
app.use((error,req,res,_next)=>{
  if (error?.issues) return res.status(400).json({error:{code:'VALIDATION_ERROR',message:'Please check the submitted fields.',fields:error.issues.map(i=>({field:i.path.join('.'),message:i.message}))}});
  if (error?.code==='23505') return res.status(409).json({error:{code:'DUPLICATE_RECORD',message:'An account or record with these details already exists.'}});
  if (error?.code==='23503') return res.status(400).json({error:{code:'RELATED_RECORD_MISSING',message:'A related record was not found.'}});
  console.error('API error:', { requestId: req.headers['x-request-id'], method:req.method, path:req.path, code:error.code, message:error.message, stack:config.nodeEnv==='development'?error.stack:undefined });
  const status=error.status||500;
  res.status(status).json({error:{code:error.code||'INTERNAL_ERROR',message:status<500?error.message:'An unexpected server error occurred.'}});
});

const server=app.listen(config.port,()=>console.log(`AD SHATHI API listening on http://localhost:${config.port} (${config.nodeEnv}; payments=${config.paymentMode})`));
const shutdown=async()=>{console.log('Shutting down API...');server.close(async()=>{await pool.end();process.exit(0);});};
process.on('SIGINT',shutdown);process.on('SIGTERM',shutdown);
