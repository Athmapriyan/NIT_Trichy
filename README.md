# Factory Flow

Flask app for the internship prototype. Local runs use an empty SQLite database. Vercel runs use a hosted PostgreSQL database because Vercel Functions do not keep writes to local files as durable shared storage. The app and database connection are selected with `DATABASE_URL`.

## Run locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. On first use, visit `/setup` and create your owner/admin account. No default admin username or password is built in. Staff use the signup link; the admin reviews each request and assigns its role. Local records are kept in `factory.db`; remove that file to reset the local workspace.

## Security included

- CSRF tokens on every POST form.
- Werkzeug password hashing; passwords are never stored in plaintext. Passwords must be 12–128 characters and usernames are restricted to letters, digits, dot, dash, and underscore.
- Login and signup throttling recorded in the database: 8 attempts per username and 30 per client IP per 15 minutes for sign-in; 5 signup requests per IP per hour.
- Generic login/signup responses reduce account discovery.
- Signed session cookies are HttpOnly and SameSite=Lax, Secure on Vercel, and expire after 30 minutes without sliding renewal.
- Role checks run on the server for every protected action.
- Content Security Policy, frame denial, no-sniff, referrer and permissions headers, HSTS on HTTPS, and no-store caching for app responses.
- Vercel requires an explicit strong `FLASK_SECRET_KEY`, a remote database URL, and a one-time owner bootstrap token before deployment setup.
- Input values use parameterized SQL, bounds checks, and a 16 KB request limit.

The signup flow does not include email verification or password recovery. Multi-factor authentication, account suspension, and a professional penetration test are also not implemented. Treat this as an internship prototype, not a production accounting system, and do not enter real customer or financial data yet.

## Deploy to Vercel

Vercel detects Flask apps from the top-level `app` object in `app.py` and `requirements.txt`; the included `vercel.json` adds response security headers and explicitly includes templates. The platform runs the app as a Python Function. Its filesystem is read-only except for temporary scratch space, so production records must live in a remote database. This project uses PostgreSQL on Vercel while retaining SQLite for local learning. See [Vercel's Flask deployment guide](https://vercel.com/kb/guide/ship-a-flask-app-on-vercel), [Python runtime](https://vercel.com/docs/functions/runtimes/python), and [Marketplace storage](https://vercel.com/docs/marketplace-storage).

1. Push this project to a GitHub, GitLab, or Bitbucket repository, then import it at <https://vercel.com/new>.
2. In the Vercel Marketplace, connect a PostgreSQL provider such as Neon. Copy its pooled connection string into the Vercel project environment variable `DATABASE_URL` for Production and Preview.
3. Add `FLASK_SECRET_KEY` and `BOOTSTRAP_TOKEN`, each generated as a different random secret of at least 32 characters. For example, run `python -c "import secrets; print(secrets.token_urlsafe(48))"` twice locally. Keep the values in Vercel's private environment settings, never in Git or chat.
4. Deploy. Open `/setup`; enter the `BOOTSTRAP_TOKEN` and create your own admin account.
5. After the admin account is created, remove `BOOTSTRAP_TOKEN` from Vercel settings and redeploy. The setup route then remains closed because an admin already exists.
6. Verify signup approval, role restrictions, CSRF handling, and database persistence on the deployed URL before sharing it.

Vercel deployment requires your Vercel account and a PostgreSQL connection. I prepared the project for deployment but did not publish it or connect an account from this workspace.

## Features and remaining work

Current: role-based login, account signup requests with admin approval and role assignment, master data setup, purchases, production entry, and ledger-derived inventory balances.

Still needed for the assignment: mobile order capture, admin order approval, GST invoices, dispatch, payments, production variance/costing, auditor reports and exports, design note, and benchmark walkthrough.
