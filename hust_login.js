const path = require("path");
if (!process.env.PLAYWRIGHT_BROWSERS_PATH) process.env.PLAYWRIGHT_BROWSERS_PATH = "0";

const { chromium } = require("playwright");
const fs = require("fs");

const PROFILE_DIR = path.join(__dirname, ".pw-profile");
const COOKIE_FILE = path.join(__dirname, "cookie.txt");
const NEEDED = "x-student-portal-token";

const SETUP = process.argv.includes("--setup");
const HEADED = SETUP || process.argv.includes("--headed");
const OVERALL_TIMEOUT = Number(process.env.HUST_LOGIN_TIMEOUT_MS)   // override for testing/tuning
  || (SETUP ? 300000 : 120000);                                    // 5 min interactive / 2 min silent

function log(...a) { console.error("[hust_login]", ...a); }

async function main() {
  const ctx = await chromium.launchPersistentContext(PROFILE_DIR, {
    headless: !HEADED,
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
      "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
    viewport: { width: 1280, height: 800 },
  });
  const page = ctx.pages()[0] || (await ctx.newPage());

  try {
    await page.goto("https://qldt.hust.edu.vn/", { waitUntil: "domcontentloaded", timeout: 60000 });

    // Kick off login from the portal so the OAuth "saved request" is set.
    await page.getByRole("button", { name: "Đăng nhập" }).first().click().catch(() => {});

    // State machine: advance the flow until the portal cookie appears.
    const cookie = await driveLoginUntilCookie(ctx, page, OVERALL_TIMEOUT);
    if (!cookie) {
      if (SETUP) {
        log("setup timed out - did you finish signing in? Try again.");
      } else {
        log("silent login failed - the saved session likely expired. Re-run:  node hust_login.js --setup");
      }
      await ctx.close();
      process.exit(1);
    }

    // Harvest cookies for e.hust.edu.vn and write the header string.
    const cookies = await ctx.cookies("https://e.hust.edu.vn");
    const wanted = ["token", "JSESSIONID", "x-student-portal-token", "x-access-token"];
    const jar = new Map(cookies.map((c) => [c.name, c.value]));
    const header = wanted.filter((n) => jar.has(n)).map((n) => `${n}=${jar.get(n)}`).join("; ");

    fs.writeFileSync(COOKIE_FILE, header, "utf8");
    const exp = expOf(jar.get(NEEDED));
    log("OK - wrote cookie.txt; %s expires %s", NEEDED, exp ? new Date(exp * 1000).toISOString() : "?");
    process.stdout.write(header);
    await ctx.close();
    process.exit(0);
  } catch (e) {
    log("FAILED:", e.message);
    await ctx.close();
    process.exit(1);
  }
}

// Poll the flow: click through the SSO/Microsoft steps as they appear until the
// portal cookie is set or we run out of time. In --setup the human does the
// Microsoft sign-in; here we only nudge the deterministic hops.
async function driveLoginUntilCookie(ctx, page, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let clickedO365 = false;

  while (Date.now() < deadline) {
    const hit = (await ctx.cookies("https://e.hust.edu.vn")).find(
      (c) => c.name === NEEDED && c.value
    );
    if (hit) return hit;

    const url = page.url();

    // On the HUST SSO page: choose Office 365 (once).
    if (url.includes("e.hust.edu.vn/sso/login") && !clickedO365) {
      const o365 = page.getByRole("button", { name: "Office 365" });
      if (await o365.count().catch(() => 0)) {
        await o365.first().click().catch(() => {});
        clickedO365 = true;
      }
    }

    // On Microsoft during a silent (headless) run, advance the one
    // deterministic prompt that can appear even with a valid session:
    // "Stay signed in?" (#idSIButton9 = Yes). In --setup the human drives it.
    if (url.includes("login.microsoftonline.com") && !HEADED) {
      const yes = page.locator("#idSIButton9");
      if (await yes.count().catch(() => 0)) {
        await yes.first().click().catch(() => {});
      }
    }

    await page.waitForTimeout(1000);
  }
  return null;
}

// Decode a JWT cookie's exp claim (unix seconds), or null.
function expOf(jwt) {
  try {
    return JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString()).exp || null;
  } catch {
    return null;
  }
}

main();
