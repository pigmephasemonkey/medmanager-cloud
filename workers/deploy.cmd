@echo off
rem Deploy the MedManager Cloud Connect server to Cloudflare Workers (Windows).
rem   deploy.cmd [--public-url https://your.domain] [--key-file <path for the SERVER_KEY copy>]
rem Needs Node.js 22.19 or later (what wrangler 4 asks for). Steps: see deploy.mjs.
setlocal
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed. Install Node.js 22.19 or later from https://nodejs.org, then run this again.
  exit /b 1
)
node -e "process.exit(+process.versions.node.split('.')[0]>22||(+process.versions.node.split('.')[0]===22&&+process.versions.node.split('.')[1]>=19)?0:1)"
if errorlevel 1 (
  echo Your Node.js is too old: wrangler needs 22.19 or later. Get it from https://nodejs.org
  exit /b 1
)
node deploy.mjs %*
exit /b %errorlevel%
