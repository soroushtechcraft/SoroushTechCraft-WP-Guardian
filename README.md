# SoroushTechCraft WP Guardian

<p align="center">
  <strong>Secure Your WordPress. Stay in Control.</strong><br>
  WordPress Security Monitoring &amp; Hardening Suite
</p>

<p align="center">
  <a href="#english">🇬🇧 English</a> ·
  <a href="#فارسی">🇮🇷 فارسی</a> ·
  <a href="#русский">🇷🇺 Русский</a>
</p>

<p align="center">
  <a href="https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian/actions"><img alt="CI" src="https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian/actions/workflows/wordpress-integration.yml/badge.svg"></a>
  <img alt="Version" src="https://img.shields.io/badge/version-0.3.0--beta.1-00a86b">
  <img alt="License" src="https://img.shields.io/badge/license-GPL--2.0--or--later-blue">
  <img alt="WordPress" src="https://img.shields.io/badge/WordPress-6.2%2B-21759b">
  <img alt="PHP" src="https://img.shields.io/badge/PHP-7.4%2B-777bb4">
</p>

---

<a id="english"></a>
## 🇬🇧 English

**SoroushTechCraft WP Guardian** is an evolving WordPress security monitoring and hardening plugin. It brings security visibility and administrator-controlled protection into one dashboard.

### Current version
**0.3.0-beta.1** — development beta. Not a feature-equivalent replacement for Wordfence or Solid Security.

### Features currently implemented
- WordPress core, plugin, theme and configuration health checks.
- Local request firewall with monitor/block modes, bounded GET/POST inspection, IP allow/deny lists, trusted-proxy parsing and optional per-path rate limiting.
- Failed-login throttling and optional XML-RPC/public-registration restrictions.
- SHA-256 integrity baseline, daily scheduled checks and official WordPress core checksum comparison.
- Local security event history.
- Optional WPScan API advisory lookups with conservative affected/not-affected/unknown applicability classification.
- Administrator-approved reversible runtime hardening with settings snapshot and rollback.
- TOTP MFA for standard WordPress password logins, encrypted secrets and one-time recovery codes.
- Optional Cloudflare Turnstile login verification.
- Bounded heuristic malware scanning of executable files and selected database content.
- Explicit file quarantine and hash-verified restore, only when an external non-web-root directory is configured.

### Installation
1. Download the installable plugin ZIP from the [latest repository source archive](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian/archive/refs/heads/main.zip).
2. In WordPress, open **Plugins → Add New → Upload Plugin**.
3. Select the ZIP, install it and activate **SoroushTechCraft WP Guardian**.
4. Open **WP Guardian → Protection & Monitoring**.
5. Start with firewall **monitor mode**. Review findings before enabling blocking or hardening.

### Optional integrations
Add only the credentials you actually use to `wp-config.php`; never commit real keys:

```php
define( 'SCWPG_WPSCAN_API_TOKEN', 'your-wpscan-token' );
define( 'SCWPG_TURNSTILE_SITE_KEY', 'your-turnstile-site-key' );
define( 'SCWPG_TURNSTILE_SECRET_KEY', 'your-turnstile-secret-key' );
define( 'SCWPG_QUARANTINE_DIR', '/absolute/path/outside/public-web-root/wp-guardian-quarantine' );
```

The quarantine directory must be writable, outside both the WordPress installation and the public document root, and not group/world writable. Quarantine refuses to operate when these conditions cannot be verified.

### Security limitations — read before testing
- The firewall is a bundled local heuristic ruleset, not a managed commercial WAF feed, IP reputation network or virtual-patching service.
- Malware detection is heuristic and bounded. Findings are indicators, not proof; false positives and false negatives are possible.
- Database indicators are not automatically remediated or quarantined.
- Integrity checks depend on a locally created baseline and do not prove that the baseline is clean. Uploads/cache are not part of the integrity baseline.
- MFA covers the standard WordPress login flow, not application passwords or external identity providers.
- WPScan depends on its API coverage, schema, availability and quota.
- No independent third-party security audit or penetration test has been completed.

**Test on staging with a verified backup.** Keep the firewall in monitor mode until you have reviewed its behavior. This is a beta security tool, not a guarantee against compromise.

### Project and security
- [Security review](SECURITY-REVIEW.md)
- [Security testing notes](SECURITY-TESTING.md)
- [Open feature-parity and independent-audit gates](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian/issues/3)
- [GitHub repository](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian)
- [LinkedIn](https://www.linkedin.com/in/soroushsoleimani/)

---

<a id="فارسی"></a>
## 🇮🇷 فارسی

**SoroushTechCraft WP Guardian** افزونه‌ای در حال توسعه برای پایش امنیت و تقویت کنترل‌شدهٔ وردپرس است. هدف آن ارائهٔ دید امنیتی و ابزارهای حفاظتی تحت کنترل مدیر، در یک پیشخوان واحد است.

### نسخهٔ فعلی
**0.3.0-beta.1** — نسخهٔ بتای توسعه. این افزونه هنوز از نظر پوشش قابلیت‌ها جایگزین هم‌سطح Wordfence یا Solid Security نیست.

### قابلیت‌های پیاده‌سازی‌شده
- بررسی وضعیت امنیتی هستهٔ وردپرس، افزونه‌ها، پوسته‌ها و تنظیمات.
- فایروال محلی با حالت پایش/مسدودسازی، بررسی محدود درخواست‌های GET/POST، فهرست مجاز و مسدود IP، تشخیص IP با درنظرگرفتن پراکسی معتمد و محدودسازی نرخ درخواست در مسیرهای انتخابی.
- محدودسازی تلاش‌های ناموفق ورود و امکان محدودسازی XML-RPC و ثبت‌نام عمومی.
- ایجاد مبنای یکپارچگی SHA-256، بررسی روزانهٔ تغییرات و مقایسهٔ checksum رسمی هستهٔ وردپرس.
- تاریخچهٔ محلی رویدادهای امنیتی.
- دریافت اختیاری هشدارهای WPScan و طبقه‌بندی محتاطانهٔ وضعیت آسیب‌پذیری به شکل affected / not affected / unknown.
- سخت‌سازی قابل بازگشت و فقط با تأیید مدیر، همراه با snapshot تنظیمات و امکان rollback.
- احراز هویت چندمرحله‌ای TOTP برای ورود استاندارد وردپرس، رمزنگاری secretها و کدهای بازیابی یک‌بارمصرف.
- CAPTCHA اختیاری Cloudflare Turnstile برای ورود.
- اسکن اکتشافی و محدود بدافزار در فایل‌های اجرایی و نمونه‌هایی از محتوای پایگاه داده.
- قرنطینهٔ صریح فایل و بازیابی با بررسی هش؛ فقط در صورت تعریف مسیر امن خارج از web root.

### نصب
1. فایل ZIP نصب را از [آرشیو سورس مخزن](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian/archive/refs/heads/main.zip) دریافت کنید.
2. در پیشخوان وردپرس به **افزونه‌ها ← افزودن افزونه ← بارگذاری افزونه** بروید.
3. ZIP را انتخاب، نصب و افزونهٔ **SoroushTechCraft WP Guardian** را فعال کنید.
4. صفحهٔ **WP Guardian → Protection & Monitoring** را باز کنید.
5. ابتدا فایروال را روی حالت **Monitor** نگه دارید و قبل از فعال‌سازی مسدودسازی یا سخت‌سازی، یافته‌ها را بررسی کنید.

### تنظیم اتصال‌های اختیاری
فقط کلیدهای موردنیاز خود را در فایل `wp-config.php` تعریف کنید. کلید واقعی را در مخزن عمومی قرار ندهید:

```php
define( 'SCWPG_WPSCAN_API_TOKEN', 'your-wpscan-token' );
define( 'SCWPG_TURNSTILE_SITE_KEY', 'your-turnstile-site-key' );
define( 'SCWPG_TURNSTILE_SECRET_KEY', 'your-turnstile-secret-key' );
define( 'SCWPG_QUARANTINE_DIR', '/absolute/path/outside/public-web-root/wp-guardian-quarantine' );
```

مسیر قرنطینه باید قابل‌نوشتن، خارج از محل نصب وردپرس و خارج از document root عمومی باشد و مجوز نوشتن گروهی/عمومی نداشته باشد. اگر افزونه نتواند این شرایط را تأیید کند، عملیات قرنطینه را متوقف می‌کند.

### محدودیت‌های امنیتی — پیش از آزمایش بخوانید
- فایروال از قواعد اکتشافی محلی استفاده می‌کند و دارای feed تجاری مدیریت‌شده، شبکهٔ اعتبارسنجی IP یا سرویس virtual patching نیست.
- تشخیص بدافزار اکتشافی و محدود است؛ یافته‌ها نشانه‌اند، نه اثبات آلودگی. احتمال خطای مثبت و منفی وجود دارد.
- نشانه‌های پایگاه داده به‌صورت خودکار پاک‌سازی یا قرنطینه نمی‌شوند.
- بررسی یکپارچگی به baseline محلی وابسته است و پاک بودن baseline را اثبات نمی‌کند. uploads و cache در baseline یکپارچگی قرار ندارند.
- MFA فقط جریان ورود استاندارد وردپرس را پوشش می‌دهد و شامل application passwordها یا سرویس‌های احراز هویت خارجی نیست.
- داده‌های WPScan به پوشش، ساختار پاسخ، دسترس‌پذیری و سهمیهٔ API آن وابسته است.
- ممیزی مستقل شخص ثالث و تست نفوذ مستقل انجام نشده است.

**حتماً ابتدا در staging و همراه با نسخهٔ پشتیبان تأییدشده آزمایش کنید.** تا زمان بررسی رفتار فایروال، آن را در حالت Monitor نگه دارید. این محصول بتا است و تضمینی در برابر نفوذ ارائه نمی‌کند.

### پروژه و امنیت
- [گزارش بازبینی امنیتی](SECURITY-REVIEW.md)
- [یادداشت‌های آزمون امنیتی](SECURITY-TESTING.md)
- [موارد باز برابری قابلیت‌ها و ممیزی مستقل](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian/issues/3)
- [مخزن GitHub](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian)
- [LinkedIn](https://www.linkedin.com/in/soroushsoleimani/)

---

<a id="русский"></a>
## 🇷🇺 Русский

**SoroushTechCraft WP Guardian** — развиваемый плагин для мониторинга безопасности WordPress и контролируемого усиления защиты. Он объединяет сведения о состоянии безопасности и инструменты защиты под управлением администратора.

### Текущая версия
**0.3.0-beta.1** — бета-версия в разработке. По полноте функций плагин пока не является равноценной заменой Wordfence или Solid Security.

### Реализованные возможности
- Проверка состояния ядра WordPress, плагинов, тем и конфигурации.
- Локальный межсетевой экран с режимами мониторинга и блокировки, ограниченной проверкой GET/POST, списками разрешённых и запрещённых IP, обработкой доверенных прокси и необязательным ограничением частоты запросов по путям.
- Ограничение неудачных попыток входа и необязательное отключение XML-RPC и публичной регистрации.
- Базовый снимок целостности SHA-256, ежедневная проверка изменений и сравнение официальных контрольных сумм ядра WordPress.
- Локальная история событий безопасности.
- Необязательные запросы к WPScan API с осторожной классификацией уязвимостей: affected / not affected / unknown.
- Обратимое усиление настроек только после подтверждения администратора, с сохранением снимка и возможностью отката.
- TOTP MFA для стандартной формы входа WordPress, шифрование секретов и одноразовые коды восстановления.
- Необязательная проверка Cloudflare Turnstile при входе.
- Ограниченное эвристическое сканирование исполняемых файлов и отдельных фрагментов содержимого базы данных.
- Явно подтверждаемая отправка файлов в карантин и восстановление с проверкой хеша; требуется безопасный каталог вне web root.

### Установка
1. Скачайте ZIP-архив исходного кода из [репозитория проекта](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian/archive/refs/heads/main.zip).
2. В панели WordPress откройте **Плагины → Добавить новый → Загрузить плагин**.
3. Выберите ZIP, установите и активируйте **SoroushTechCraft WP Guardian**.
4. Откройте **WP Guardian → Protection & Monitoring**.
5. Сначала используйте режим **Monitor**. Проверьте результаты до включения блокировки или усиления настроек.

### Необязательные интеграции
Добавляйте в `wp-config.php` только необходимые ключи. Не публикуйте реальные секреты в репозитории:

```php
define( 'SCWPG_WPSCAN_API_TOKEN', 'your-wpscan-token' );
define( 'SCWPG_TURNSTILE_SITE_KEY', 'your-turnstile-site-key' );
define( 'SCWPG_TURNSTILE_SECRET_KEY', 'your-turnstile-secret-key' );
define( 'SCWPG_QUARANTINE_DIR', '/absolute/path/outside/public-web-root/wp-guardian-quarantine' );
```

Каталог карантина должен быть доступен для записи, находиться вне установки WordPress и публичного document root, а также не иметь прав записи для группы и остальных пользователей. Если плагин не может подтвердить эти условия, карантин не выполняется.

### Ограничения безопасности — прочитайте перед тестированием
- Межсетевой экран использует локальные эвристические правила и не предоставляет управляемую коммерческую ленту WAF, сеть репутации IP или сервис virtual patching.
- Обнаружение вредоносного ПО ограничено эвристиками. Результаты являются индикаторами, а не доказательством заражения; возможны ложные срабатывания и пропуски.
- Индикаторы базы данных автоматически не исправляются и не помещаются в карантин.
- Проверка целостности зависит от локального baseline и не доказывает его чистоту. uploads и cache не входят в baseline целостности.
- MFA защищает стандартный процесс входа WordPress, но не application passwords и внешние провайдеры аутентификации.
- WPScan зависит от охвата API, схемы ответов, доступности сервиса и квот.
- Независимый сторонний аудит безопасности и независимое тестирование на проникновение не проводились.

**Сначала тестируйте на staging-среде с проверенной резервной копией.** До проверки поведения оставьте межсетевой экран в режиме Monitor. Это бета-инструмент безопасности, а не гарантия защиты от компрометации.

### Проект и безопасность
- [Внутренний обзор безопасности](SECURITY-REVIEW.md)
- [Заметки по тестированию безопасности](SECURITY-TESTING.md)
- [Открытые требования к паритету функций и независимому аудиту](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian/issues/3)
- [Репозиторий GitHub](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian)
- [LinkedIn](https://www.linkedin.com/in/soroushsoleimani/)

---

## License / مجوز / Лицензия

GPL-2.0-or-later.
