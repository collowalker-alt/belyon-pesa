# ALPHA BROTHERS Member Savings & Lending Portal

## Render
The API runs from the `api` directory with `npm install` and `npm start`. Existing PostgreSQL data is retained; schema additions create member, deposit and reset-code tables without deleting loan records.

Required environment variables remain: `DATABASE_URL`, `JWT_SECRET` (32+ characters), `ADMIN_EMAIL`, `ADMIN_PASSWORD` (14+ characters), and `ALLOWED_ORIGIN` (set to the public ALPHA BROTHERS site URL).

## Member features
- Member self-registration with pending approval gate.
- Approved members sign in and see monthly deposits (KSh 2,100 target), deposit history, loans, repayment history, principal/interest outstanding balances and top-up eligibility.
- Top-up eligibility requires at least 50% of original principal repaid; interest payments do not count.
- Loan requests are KSh 1,000–30,000 for 1–3 months and remain subject to admin approval.
- Admin can approve/reject members, record verified deposits and generate single-use, 30-minute password reset codes.

## URLs
- Public site: /
- Member portal: /member.html
- Main admin: /admin.html
- Member administration: /admin-members.html
- Health: /health

M-Pesa transactions are recorded only after external verification. This application does not initiate deposits or send loan disbursements automatically.