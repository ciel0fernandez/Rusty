# ferris-probe

یک MVP ایمن برای بررسی پاسخ‌های HTTP و تحلیل آفلاین قالب‌بندی درخواست خام. ابزار برای ارسال ترافیک smuggling طراحی نشده و هیچ malformed request را به مقصد زنده نمی‌فرستد.

## نصب و اجرا

```sh
cargo build --release
cargo test
cargo clippy --all-targets --all-features -- -D warnings

ferris-probe scan -u https://example.org --rate 2 --concurrency 2 --output results.jsonl
ferris-probe scan -u https://example.org -u https://www.rust-lang.org --baseline
ferris-probe scan --input urls.txt --head --max-targets 10
ferris-probe analyze -f fixtures/te-cl.txt
```

`scan` فقط GET (پیش‌فرض) یا HEAD می‌فرستد، redirect را دنبال نمی‌کند، بدنه را حداکثر تا 64 KiB می‌خواند و JSONL را علاوه بر خروجی استاندارد در فایل اختیاری می‌نویسد. نرخ درخواست بین کارهای هم‌زمان به‌صورت سراسری محدود است. پیش‌فرض نرخ 1 درخواست در ثانیه، هم‌زمانی 2، timeout برابر 10 ثانیه و حداکثر 20 هدف است. `--baseline` دو درخواست پشت سر هم برای هر هدف می‌فرستد و تغییر status/فراداده را گزارش می‌کند.

هدف‌های IP خصوصی، loopback و link-local و DNSهایی که چنین آدرس‌هایی برمی‌گردانند مسدود می‌شوند؛ برای سرویس محلی مجاز، `--allow-private` را صریحاً اضافه کنید. بررسی DNS در لحظهٔ اولیه انجام می‌شود و در برابر DNS rebinding یا تغییر پاسخ DNS پس از بررسی تضمین کامل ایجاد نمی‌کند. هیچ cookie یا اعتبارنامه‌ای به‌طور پیش‌فرض اضافه نمی‌شود؛ URLهای دارای userinfo رد می‌شوند. ابزار را فقط روی سامانه‌هایی اجرا کنید که مجاز به بررسی آن‌ها هستید.

## قابلیت‌ها و محدودیت‌ها

گزارش شامل status، عنوان HTML در صورت وجود، خطا، تعداد بایت خوانده‌شده و نشانه‌هایی از headerهای پاسخ است: Content-Length تکراری، Transfer-Encoding همراه Content-Length، headerهای امنیتی تکراری و نبود HSTS فقط برای پاسخ موفق HTTPS (اطلاعاتی، نه اثبات آسیب‌پذیری). اختلاف پاسخ‌های baseline محدود به status و فرادادهٔ قابل مشاهده است؛ این نسخه مقدار `Server` را به شکل مستقل نگه نمی‌دارد و هر تفاوت فرادادهٔ پاسخ را به‌صورت کلی گزارش می‌کند.

کتابخانهٔ HTTP headerها را نرمال می‌کند و قالب خام wire ممکن است دیگر قابل مشاهده نباشد؛ بنابراین اسکن شبکه برای کشف قطعی قالب‌بندی مبهم framing مناسب نیست. `analyze` فایل محلی با سقف 64 KiB را آفلاین بررسی می‌کند: CL تکراری/متعارض/نامعتبر، TE+CL، Transfer-Encoding غیرمنتظره، فاصله پیش از colon، obs-fold، بدنه کوتاه و پایان‌بندی chunk نامشخص. این یافته‌ها نشانگر ریسک نحوی‌اند و رفتار parser سرور یا آسیب‌پذیری را اثبات نمی‌کنند.

## نمونهٔ خروجی

```json
{"url":"https://example.org/","status":200,"title":"Example Domain","bytes_read":1256,"findings":[{"severity":"info","code":"missing_hsts","detail":"Successful HTTPS response lacks HSTS; informational observation, not a confirmed vulnerability."}],"error":null}
```

## Fixtures

فایل‌های `fixtures/` ورودی‌های کوچک برای تحلیل آفلاین هستند و exploit payload محسوب نمی‌شوند. `te-cl.txt` برای نمایش هشدار هم‌زمانی headerهاست؛ آن را فقط با `analyze` باز کنید.

## مجوز

MIT. جزئیات در `LICENSE`.
