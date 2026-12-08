# AD SHATHI Backend

Standalone Express API and PostgreSQL migration files for the AD SHATHI Next.js frontend.

## Local setup

1. Copy `.env.example` to `.env`, or run `.\SETUP_LOCAL_ENV.ps1` in PowerShell to generate local credentials.
2. Create the PostgreSQL database `adshathi_node` with owner `adshathi_app` and set that role's password to match `DATABASE_URL`.
3. Install backend dependencies:

   ```powershell
   npm.cmd install
   ```

4. Create/update database tables:

   ```powershell
   npm.cmd run db:migrate
   ```

5. Create the first admin account:

   ```powershell
   npm.cmd run admin:create
   ```

6. Start the API:

   ```powershell
   npm.cmd run dev
   ```

The health endpoint is `http://localhost:4000/api/v1/health`. Keep `.env` private; it is ignored by Git.

The Next.js frontend is in the sibling `AD_SHATHI_NODE_NEXTJS` folder and proxies `/api/*` to this API by default. Start the frontend separately with `npm.cmd install` and `npm.cmd run dev` from that folder.
