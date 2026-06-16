# Telegram WebApp CRM Project

A complete Telegram WebApp / Mini App project with:

- Telegram profile auto-login inside Telegram
- Secure backend verification of `Telegram.WebApp.initData`
- Polished account profile card
- Khmer + English UI
- User dashboard / CRM panel
- User settings saved to backend SQLite
- Admin CRM search/update/export
- Telegram dark/light theme support
- Haptic feedback, MainButton, BackButton, SettingsButton
- Mini App device/status checker
- Small bot launcher button

## Project structure

```text
telegram_webapp_project/
├── main.py              # FastAPI backend + Telegram initData verification
├── bot.py               # Telegram bot that opens the WebApp
├── requirements.txt
├── .env.example
├── static/
│   └── index.html       # Frontend Mini App
└── data/
    └── telegram_webapp.sqlite3  # Created automatically
```

## 1. Install

```bash
python -m venv .venv
```

Windows:

```bash
.venv\Scripts\activate
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Install packages:

```bash
pip install -r requirements.txt
```

## 2. Create `.env`

Copy:

```bash
cp .env.example .env
```

Then edit:

```env
BOT_TOKEN=your_token_from_botfather
WEBAPP_URL=https://your-public-domain.com/
ADMIN_IDS=your_telegram_numeric_id
```

Important: `BOT_TOKEN` must stay on the backend only. Never put it inside HTML or JavaScript.

## 3. Run backend

```bash
python main.py
```

Open locally:

```text
http://localhost:8000
```

Outside Telegram, the frontend uses demo mode. Inside Telegram, it sends `Telegram.WebApp.initData` to the backend for secure verification.

## 4. Run bot launcher

In another terminal:

```bash
python bot.py
```

Open your bot in Telegram and send:

```text
/start
```

Then press **Open Account CRM**.

## 5. Deploy on Render

Create a Render Web Service.

Build command:

```bash
pip install -r requirements.txt
```

Start command:

```bash
python main.py
```

Environment variables:

```env
BOT_TOKEN=your_token
WEBAPP_URL=https://your-render-service.onrender.com/
ADMIN_IDS=your_telegram_numeric_id
```

After deploy, update `WEBAPP_URL` to your public Render URL.

## 6. Configure BotFather

Open `@BotFather`:

1. `/mybots`
2. Choose your bot
3. Bot Settings
4. Menu Button
5. Set URL to your `WEBAPP_URL`

You can also use the `/start` button from `bot.py`.

## Admin mode

Admin features require your Telegram numeric ID in:

```env
ADMIN_IDS=123456789
```

Admin features:

- Search user by Telegram ID
- Add note
- Add label: Normal, VIP, Trusted, Suspicious, Blocked
- Toggle mute
- Export user list JSON

## Production notes

This project already verifies Telegram `initData` on the backend. For a larger production system, you can later add:

- Supabase/PostgreSQL instead of SQLite
- Redis cache
- Real group membership sync from your moderation bot
- Warning/mute/ban events from your Telegram bot
- Admin audit logs
- JWT/session cookie after Telegram verification
# minai
