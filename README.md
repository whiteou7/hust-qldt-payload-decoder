# hust-qldt-payload-decoder

Tool to decode HUST QLDT page's semester payload.

Keys might change in the future idk tbh.

## Setup

```bash
pip install requests
npm install
PLAYWRIGHT_BROWSERS_PATH=0 npx playwright install chromium
```

Copy `.env.example` to `.env` and fill in your values:

```
STUDENT_ID=your_student_id
SEMESTER=20252
WEBHOOK_URL=https://discord.com/api/webhooks/xxx/yyy
```

```bash
node hust_login.js --setup
```

## Usage

```bash
# print current grades once
python decode_payload.py

# print the raw decrypted API response
python decode_payload.py --json

# decrypt/encrypt a payload string without hitting the network
python decode_payload.py --decrypt <base64>
python decode_payload.py --encrypt '{"studentId":"...","semester":"..."}'

# run the watcher
python bot.py
```
