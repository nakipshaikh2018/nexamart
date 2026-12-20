# NexaMart — Full-stack e-commerce starter

This package contains a real server-backed starter shop:
- Admin login (credentials configured by the site owner through environment variables)
- Admin product create/edit/remove with product image upload
- Public product catalogue and search/category filters
- Customer registration/login
- Customer cart and COD order placement
- Customer order history
- Admin order list and status updates
- SQLite database persistence

## Run locally

1. Install Node.js 20 or newer.
2. Extract this ZIP and open a terminal in the project folder.
3. Install dependencies:
   `npm install`
4. Set environment variables (do not put secrets in frontend files):
   - `JWT_SECRET` = a long random secret
   - `ADMIN_EMAIL` = your admin email
   - `ADMIN_PASSWORD` = a strong unique admin password (minimum 12 characters recommended)
5. Start:
   `npm start`
6. Open `http://localhost:3000`

Example (macOS/Linux):
```bash
export JWT_SECRET='replace-with-a-long-random-secret'
export ADMIN_EMAIL='owner@example.com'
export ADMIN_PASSWORD='use-a-strong-unique-password'
npm start
```

PowerShell:
```powershell
$env:JWT_SECRET="replace-with-a-long-random-secret"
$env:ADMIN_EMAIL="owner@example.com"
$env:ADMIN_PASSWORD="use-a-strong-unique-password"
npm start
```

The first server start creates the admin account if it does not exist. The admin logs in from the same Login button on the storefront; admin accounts are redirected to the dashboard. Customers register through Create account.

## Important before public launch

- Deploy to a Node.js host (not static-only hosting). Use a persistent disk/volume for `data/nexamart.sqlite` and `public/uploads`, or replace SQLite/local uploads with managed database and object storage.
- Set environment variables in the hosting provider dashboard. Never commit `.env` or passwords.
- Use HTTPS and configure backups, email verification, password reset, privacy/terms, shipping and refund policies.
- COD ordering is implemented. Online payments (Razorpay/UPI/cards) are intentionally not enabled; add a verified server-side payment gateway integration before accepting online payments.
- Add CSRF/origin protections, monitoring, transactional email, tax/invoice logic and production security review before launch.
- Admin is not publicly sign-up-able. The initial admin is created from environment credentials.

This is a deployable starter project, not a hosted/live store. You must deploy it and configure the environment variables to make it publicly accessible.
