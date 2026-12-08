-- AD SHATHI initial PostgreSQL schema. Financial balances are derived from immutable ledger entries.
-- PostgreSQL 13+ provides gen_random_uuid() natively.
CREATE SEQUENCE IF NOT EXISTS deal_number_seq START 1;

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email VARCHAR(320) NOT NULL UNIQUE,
  phone VARCHAR(32) UNIQUE,
  full_name VARCHAR(160) NOT NULL,
  password_hash TEXT NOT NULL,
  account_type VARCHAR(24) NOT NULL CHECK (account_type IN ('BUSINESS','CREATOR','AGENCY','MASTER_ADMIN','STAFF')),
  account_status VARCHAR(32) NOT NULL DEFAULT 'PENDING_VERIFICATION' CHECK (account_status IN ('PENDING_VERIFICATION','ACTIVE','SUSPENDED','CLOSED')),
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  phone_verified BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_users_type_status ON users(account_type, account_status);

CREATE TABLE IF NOT EXISTS auth_sessions (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  user_agent TEXT,
  ip_address INET
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id, expires_at);

CREATE TABLE IF NOT EXISTS business_profiles (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  business_name VARCHAR(180) NOT NULL,
  description TEXT,
  category VARCHAR(100),
  website TEXT,
  logo_url TEXT,
  city VARCHAR(100), state VARCHAR(100), country VARCHAR(100) NOT NULL DEFAULT 'India',
  address TEXT,
  gstin VARCHAR(30),
  verification_status VARCHAR(32) NOT NULL DEFAULT 'NOT_SUBMITTED',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS creator_profiles (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  display_name VARCHAR(180) NOT NULL,
  bio TEXT,
  profile_image_url TEXT,
  city VARCHAR(100), state VARCHAR(100), country VARCHAR(100) NOT NULL DEFAULT 'India',
  niches TEXT[] NOT NULL DEFAULT '{}', languages TEXT[] NOT NULL DEFAULT '{}',
  social_links JSONB NOT NULL DEFAULT '{}'::jsonb,
  follower_count BIGINT NOT NULL DEFAULT 0 CHECK (follower_count >= 0),
  starting_price_paise BIGINT NOT NULL DEFAULT 0 CHECK (starting_price_paise >= 0),
  barter_available BOOLEAN NOT NULL DEFAULT FALSE,
  service_radius_km INTEGER NOT NULL DEFAULT 25,
  location_discovery_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  verification_status VARCHAR(32) NOT NULL DEFAULT 'NOT_SUBMITTED',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_creator_city ON creator_profiles(city, state);
CREATE INDEX IF NOT EXISTS idx_creator_niches ON creator_profiles USING GIN(niches);

CREATE TABLE IF NOT EXISTS agency_profiles (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  agency_name VARCHAR(180) NOT NULL,
  description TEXT,
  logo_url TEXT,
  website TEXT,
  category VARCHAR(100), services TEXT[] NOT NULL DEFAULT '{}',
  city VARCHAR(100), state VARCHAR(100), country VARCHAR(100) NOT NULL DEFAULT 'India',
  operating_cities TEXT[] NOT NULL DEFAULT '{}',
  pan_last4 VARCHAR(4), gstin VARCHAR(30),
  verification_status VARCHAR(32) NOT NULL DEFAULT 'NOT_SUBMITTED',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agency_city ON agency_profiles(city, state);

CREATE TABLE IF NOT EXISTS agency_creator_relationships (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  agency_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status VARCHAR(24) NOT NULL DEFAULT 'INVITED' CHECK (status IN ('INVITED','PENDING','ACTIVE','REJECTED','REVOKED')),
  permissions JSONB NOT NULL DEFAULT '{"view_profile":true,"submit_proposals":false,"manage_rates":false}'::jsonb,
  invited_by UUID NOT NULL REFERENCES users(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (agency_id, creator_id)
);

CREATE TABLE IF NOT EXISTS campaigns (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  business_id UUID NOT NULL REFERENCES users(id),
  title VARCHAR(200) NOT NULL,
  description TEXT NOT NULL,
  category VARCHAR(100), objective VARCHAR(120),
  target_type VARCHAR(16) NOT NULL CHECK (target_type IN ('CREATOR','AGENCY','BOTH')),
  budget_min_paise BIGINT NOT NULL DEFAULT 0 CHECK (budget_min_paise >= 0),
  budget_max_paise BIGINT NOT NULL CHECK (budget_max_paise > 0),
  currency CHAR(3) NOT NULL DEFAULT 'INR',
  city VARCHAR(100), state VARCHAR(100), country VARCHAR(100) NOT NULL DEFAULT 'India',
  radius_km INTEGER NOT NULL DEFAULT 25 CHECK (radius_km > 0),
  niches TEXT[] NOT NULL DEFAULT '{}', platforms TEXT[] NOT NULL DEFAULT '{}',
  deliverables JSONB NOT NULL DEFAULT '[]'::jsonb,
  start_date DATE, end_date DATE, application_deadline TIMESTAMPTZ,
  status VARCHAR(24) NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','PUBLISHED','PAUSED','CLOSED','CANCELLED','ARCHIVED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_campaigns_status_created ON campaigns(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_campaigns_location ON campaigns(city, state);

CREATE TABLE IF NOT EXISTS campaign_applications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  campaign_id UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
  applicant_user_id UUID NOT NULL REFERENCES users(id),
  application_type VARCHAR(12) NOT NULL CHECK (application_type IN ('CREATOR','AGENCY')),
  agency_id UUID REFERENCES users(id),
  proposed_creator_id UUID REFERENCES users(id),
  proposal TEXT,
  proposed_amount_paise BIGINT NOT NULL CHECK (proposed_amount_paise >= 0),
  status VARCHAR(24) NOT NULL DEFAULT 'SUBMITTED' CHECK (status IN ('SUBMITTED','SHORTLISTED','NEGOTIATION','ACCEPTED','REJECTED','WITHDRAWN')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (campaign_id, applicant_user_id)
);
CREATE INDEX IF NOT EXISTS idx_applications_campaign ON campaign_applications(campaign_id, status);

CREATE TABLE IF NOT EXISTS deals (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  deal_code VARCHAR(40) NOT NULL UNIQUE,
  campaign_id UUID NOT NULL REFERENCES campaigns(id),
  application_id UUID NOT NULL UNIQUE REFERENCES campaign_applications(id),
  business_id UUID NOT NULL REFERENCES users(id),
  creator_id UUID NOT NULL REFERENCES users(id),
  agency_id UUID REFERENCES users(id),
  collaboration_amount_paise BIGINT NOT NULL CHECK (collaboration_amount_paise > 0),
  platform_fee_paise BIGINT NOT NULL CHECK (platform_fee_paise >= 0),
  agency_fee_paise BIGINT NOT NULL DEFAULT 0 CHECK (agency_fee_paise >= 0),
  total_business_amount_paise BIGINT NOT NULL CHECK (total_business_amount_paise >= 0),
  status VARCHAR(32) NOT NULL DEFAULT 'AGREEMENT_PENDING' CHECK (status IN ('AGREEMENT_PENDING','PAYMENT_PENDING','IN_PROGRESS','SUBMITTED','REVISION_REQUESTED','APPROVED','COMPLETED','CANCELLED','DISPUTED','REFUNDED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_deals_business ON deals(business_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deals_creator ON deals(creator_id, created_at DESC);

CREATE TABLE IF NOT EXISTS agreements (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  deal_id UUID NOT NULL REFERENCES deals(id) ON DELETE CASCADE,
  agreement_type VARCHAR(40) NOT NULL DEFAULT 'CAMPAIGN_DEAL',
  version INTEGER NOT NULL DEFAULT 1,
  terms JSONB NOT NULL DEFAULT '{}'::jsonb,
  status VARCHAR(24) NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','PENDING_SIGNATURE','SIGNED','VOID')),
  business_accepted_at TIMESTAMPTZ, creator_accepted_at TIMESTAMPTZ, agency_accepted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(deal_id, version)
);

CREATE TABLE IF NOT EXISTS payment_transactions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  deal_id UUID NOT NULL REFERENCES deals(id),
  payer_user_id UUID NOT NULL REFERENCES users(id),
  amount_paise BIGINT NOT NULL CHECK (amount_paise > 0),
  currency CHAR(3) NOT NULL DEFAULT 'INR',
  provider VARCHAR(32) NOT NULL,
  provider_reference VARCHAR(160),
  status VARCHAR(24) NOT NULL DEFAULT 'CREATED' CHECK (status IN ('CREATED','PENDING','SUCCEEDED','FAILED','REFUNDED','DEMO_SUCCEEDED')),
  idempotency_key VARCHAR(120) NOT NULL UNIQUE,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS wallet_ledger_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_user_id UUID REFERENCES users(id),
  account_code VARCHAR(40) NOT NULL,
  deal_id UUID REFERENCES deals(id),
  payment_transaction_id UUID REFERENCES payment_transactions(id),
  entry_type VARCHAR(32) NOT NULL,
  direction VARCHAR(6) NOT NULL CHECK (direction IN ('DEBIT','CREDIT')),
  amount_paise BIGINT NOT NULL CHECK (amount_paise > 0),
  currency CHAR(3) NOT NULL DEFAULT 'INR',
  idempotency_key VARCHAR(140) NOT NULL UNIQUE,
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ledger_owner_date ON wallet_ledger_entries(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_deal ON wallet_ledger_entries(deal_id);

CREATE TABLE IF NOT EXISTS notifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title VARCHAR(180) NOT NULL, body TEXT NOT NULL, category VARCHAR(40) NOT NULL DEFAULT 'GENERAL',
  read_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS support_tickets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), user_id UUID NOT NULL REFERENCES users(id),
  subject VARCHAR(200) NOT NULL, category VARCHAR(60) NOT NULL, description TEXT NOT NULL,
  priority VARCHAR(16) NOT NULL DEFAULT 'NORMAL' CHECK (priority IN ('LOW','NORMAL','HIGH','URGENT')),
  status VARCHAR(20) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','IN_PROGRESS','WAITING','RESOLVED','CLOSED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ad_campaigns (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), advertiser_user_id UUID REFERENCES users(id),
  brand_name VARCHAR(180) NOT NULL, title VARCHAR(200) NOT NULL, creative_url TEXT,
  destination_url TEXT, placement VARCHAR(50) NOT NULL, target_city VARCHAR(100), target_state VARCHAR(100),
  budget_paise BIGINT NOT NULL DEFAULT 0, status VARCHAR(24) NOT NULL DEFAULT 'PENDING_REVIEW'
    CHECK (status IN ('PENDING_REVIEW','APPROVED','REJECTED','SCHEDULED','ACTIVE','PAUSED','EXPIRED')),
  starts_at TIMESTAMPTZ, ends_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS subscriptions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), user_id UUID NOT NULL REFERENCES users(id),
  plan_code VARCHAR(40) NOT NULL, status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
  starts_at TIMESTAMPTZ, ends_at TIMESTAMPTZ, provider_reference VARCHAR(160), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS reviews (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), deal_id UUID NOT NULL REFERENCES deals(id),
  reviewer_user_id UUID NOT NULL REFERENCES users(id), reviewee_user_id UUID NOT NULL REFERENCES users(id),
  rating SMALLINT NOT NULL CHECK (rating BETWEEN 1 AND 5), comment TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(deal_id, reviewer_user_id)
);

CREATE TABLE IF NOT EXISTS conversations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), deal_id UUID REFERENCES deals(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS conversation_members (
  conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY(conversation_id,user_id)
);
CREATE TABLE IF NOT EXISTS messages (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_user_id UUID NOT NULL REFERENCES users(id), body TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS content_submissions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), deal_id UUID NOT NULL REFERENCES deals(id),
  submitted_by UUID NOT NULL REFERENCES users(id), file_url TEXT, external_url TEXT, notes TEXT,
  status VARCHAR(24) NOT NULL DEFAULT 'SUBMITTED' CHECK (status IN ('SUBMITTED','REVISION_REQUESTED','APPROVED','REJECTED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), actor_user_id UUID REFERENCES users(id),
  action_code VARCHAR(100) NOT NULL, entity_type VARCHAR(80), entity_id TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb, ip_address INET, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS app_settings (
  key VARCHAR(100) PRIMARY KEY, value JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO app_settings(key, value) VALUES
 ('platform_fee_percent', '3'::jsonb),
 ('platform_fee_min_paise', '4900'::jsonb),
 ('payment_mode', '"mock"'::jsonb),
 ('brand_name', '"AD SHATHI"'::jsonb)
ON CONFLICT (key) DO NOTHING;
