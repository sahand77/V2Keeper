# سرویس V2Keeper

این سرویس لینوکسی از فهرست تأییدشدهٔ Free-v2ray-Configs کانفیگ می‌گیرد و روی دو پورت ثابت، پروکسی HTTP و SOCKS برای ترافیک TCP ارائه می‌دهد. ابزار sing-box با URLTest مسیرهای در دسترس را از خود میزبان می‌سنجد و برای اتصال‌های جدید مسیری با تأخیر پایین انتخاب می‌کند. پروکسی HTTP از HTTPS از طریق CONNECT پشتیبانی می‌کند و برای SOCKS می‌توانید از `socks5h` استفاده کنید تا نام مقصد از طریق پروکسی resolve شود. [ریپوی منبع](https://github.com/0xRadikal/Free-v2ray-Configs) · [مستندات URLTest](https://sing-box.sagernet.org/configuration/outbound/urltest/)

سرویس هر ۱۵ دقیقه فهرست GitHub را می‌گیرد و از آن حداکثر ۶۴ کانفیگ انتخاب می‌کند. مجموعهٔ تازه فقط وقتی فعال می‌شود که یک ریکوئست HTTPS از هر دو پروکسی پاسخ `204` بگیرد. بعد از تعویض مجموعه، اتصال‌های قبلی تا ۶۰ ثانیه فرصت دارند روی همان نمونه ادامه دهند. آخرین مجموعهٔ سالم روی دیسک ذخیره می‌شود و بعد از ری‌استارت دوباره تست می‌شود. در صورت قطع اتصال، سرویس تقریباً هر ۳۰ ثانیه دوباره تلاش می‌کند. دسترسی به مقصدهای دیگر و تداوم اتصال به وضعیت سرورهای عمومی بستگی دارد.

## نصب روی لینوکس

برای نصب به systemd، نسخهٔ ۳٫۱۱ یا جدیدتر پایتون، curl و sing-box نیاز دارید. سرویس با نسخهٔ `1.13.14` از sing-box سازگار است. باینری sing-box را در مسیر `/usr/local/bin` بگذارید یا مسیر نصب‌شده را در فایل تنظیمات وارد کنید. [نسخهٔ sing-box](https://github.com/SagerNet/sing-box/releases/tag/v1.13.14)

```sh
sudo install -D -m 0644 v2keeper.py /opt/v2keeper/v2keeper.py
sudo install -m 0644 v2keeper.service /etc/systemd/system/v2keeper.service
sudo install -m 0600 v2keeper.env.example /etc/v2keeper.env
sudoedit /etc/v2keeper.env
sudo systemctl daemon-reload
sudo systemctl enable --now v2keeper
sudo journalctl -u v2keeper -f
```

## دسترسی از دستگاه‌های دیگر

در حالت پیش‌فرض، سرویس فقط روی `127.0.0.1` گوش می‌دهد. برای اشتراک، مقدار `V2KEEPER_LISTEN` را روی IP اینترفیس شبکهٔ خصوصی یا VPN سرور بگذارید و `V2KEEPER_USERNAME` و `V2KEEPER_PASSWORD` را تنظیم کنید. بعد از تغییر تنظیمات، دستور `sudo systemctl restart v2keeper` را اجرا کنید. احراز هویت HTTP و SOCKS ارتباط کلاینت تا سرور را رمزنگاری نمی‌کند، بنابراین این پورت‌ها را در شبکهٔ خصوصی یا VPN در دسترس قرار دهید.

برای تست اتصال روی کلاینت، مقدار `SERVER` را با IP سرور و `USER:PASS` را با اطلاعات پروکسی عوض کنید. برای تست روی لوکال با تنظیمات پیش‌فرض، از `127.0.0.1` استفاده کنید و گزینهٔ `--proxy-user` را بردارید. هر دو دستور باید کد `204` چاپ کنند.

```sh
curl --proxy http://SERVER:8080 --proxy-user 'USER:PASS' -sS -o /dev/null -w '%{http_code}\n' https://www.gstatic.com/generate_204
curl --proxy socks5h://SERVER:1080 --proxy-user 'USER:PASS' -sS -o /dev/null -w '%{http_code}\n' https://www.gstatic.com/generate_204
```
