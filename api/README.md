# BELYON PESA Loan Management API

## Render setup
Create a Node web service from this repository with root directory `api`, build command `npm install`, start command `npm start`, region Frankfurt, free plan.

Required environment variables:
- `DATABASE_URL`: BELYON PESA Postgres **internal** connection string (same Frankfurt region).
- `JWT_SECRET`: random secret of at least 32 characters.
- `ADMIN_EMAIL`: initial admin email.
- `ADMIN_PASSWORD`: initial admin password (14+ characters).
- `ALLOWED_ORIGIN`: `https://belyon-pesa.onrender.com`

The initial admin account is seeded on first start. Changing ADMIN_PASSWORD later does not reset an existing admin password; implement a password-change flow before production use.

## API
- `GET /health`
- `POST /api/applications`
- `POST /api/admin/login`
- Authenticated: `GET /api/admin/summary`, `GET /api/admin/applications`, `PATCH /api/admin/applications/:id`, `GET /api/admin/loans`, `PATCH /api/admin/loans/:id/disbursement`, `POST /api/admin/loans/:id/repayments`, `GET /api/admin/loans/:id/repayments`, `GET /api/admin/borrowers`, `GET /api/admin/topup-eligibility/:phone`.

M-Pesa disbursements are recorded manually; this API does not send money or initiate M-Pesa transactions. Top-up eligibility is based on at least 50% of the original principal repaid; approval remains an administrator decision.
