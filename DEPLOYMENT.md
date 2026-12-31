# Deploying ThreatWatch Live (Free Tier Guide)

This repository includes ready-to-use deployment blueprints for **Render** (FastAPI + PostgreSQL) and **Vercel** (React + Vite frontend).

---

## Step 1 — Deploy Backend on Render (`render.yaml`)

1. Sign in to [Render](https://render.com) with your GitHub account.
2. Click **New → Blueprint** and select **`M-Nareshkumar-tech/cyber-threat-news-dashboard`**.
3. Render automatically reads `render.yaml` and creates:
   - **`threatwatch-db`** (PostgreSQL database)
   - **`threatwatch-api`** (FastAPI web service with auto-generated `SECRET_KEY` and `/api/health` check)
4. *(Optional)* Add `GEMINI_API_KEY` in **Environment** to enable live Gemini AI Copilot & MITRE/Sigma generation.
5. Once deployed, copy your backend URL (e.g., `https://threatwatch-api.onrender.com`).

> Note: `ENABLE_API_DOCS` is set to `false` in production to follow OWASP A05 hardening.

---

## Step 2 — Deploy Frontend on Vercel (`frontend/vercel.json`)

1. Sign in to [Vercel](https://vercel.com) with your GitHub account.
2. Click **Add New → Project** and import **`M-Nareshkumar-tech/cyber-threat-news-dashboard`**.
3. Set **Root Directory** to `frontend`.
4. Add environment variable:
   - **`VITE_API_BASE_URL`** = `https://threatwatch-api.onrender.com` *(your live Render URL, no trailing slash)*
5. Click **Deploy**.

---

## Step 3 — Connect CORS

Go back to **Render → `threatwatch-api` → Environment** and set:
- **`CORS_ORIGINS`** = `https://your-project.vercel.app` *(your live Vercel URL)*

Render will redeploy automatically — your live public ThreatWatch URL is now ready to share on your **GitHub README, LinkedIn, and resume**!
