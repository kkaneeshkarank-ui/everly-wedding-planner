# Everly wedding planner

## Run locally

1. Install Node.js 22.5 or newer.
2. In this folder, run `npm install` once.
3. Run `npm start`.
4. Open <http://localhost:3000> and create an account.

The server creates `data/accounts.sqlite` for accounts and sign-in sessions. Passwords are stored as bcrypt hashes. Keep the `data` folder private and backed up; it is excluded from Git by `.gitignore`.

For a public deployment, set `NODE_ENV=production` and provide a private, persistent `SESSION_SECRET` environment variable. Serve the app over HTTPS so the session cookie is secure.

Planner content is currently saved in the browser for the signed-in device. Only account details and sign-in sessions are stored in the server database.
