# Sahabino | سحابینو

**Mobile Application Data Collection & Network Analysis Platform**

<div dir="rtl">

سحابینو سامانه‌ای برای جمع‌آوری، پردازش، ذخیره‌سازی و تحلیل داده‌های برنامه‌های موبایل است. این سامانه با استفاده از داده‌های فروشگاه Google Play و ترافیک شبکه، امکان بررسی و مقایسه عملکرد برنامه‌ها را فراهم می‌کند.

</div>

## Features

<div dir="rtl">

- جمع‌آوری دوره‌ای اطلاعات ۱۵ برنامه موبایل در شش دسته‌بندی.
- دریافت آمار برنامه‌ها و نقدهای کاربران از Google Play.
- مدیریت خطاها، تلاش مجدد و جلوگیری از ثبت داده‌های تکراری.
- تحلیل فایل‌های PCAP و استخراج هشت شاخص عملکرد شبکه.
- ذخیره‌سازی یکپارچه داده‌ها در PostgreSQL.
- تحلیل و مصورسازی داده‌ها با Metabase.
- استقرار یکپارچه سرویس‌ها با Docker Compose.
- پشتیبانی از آزمون‌های واحد و یکپارچه.

</div>

## System Architecture

```mermaid
flowchart LR
    GP[Google Play] --> C[Python Crawler]
    PCAP[PCAP Files] --> A[Java PCAP Analyzer]
    C --> DB[(PostgreSQL)]
    A --> DB
    DB --> M[Metabase]
```

<div dir="rtl">

معماری سامانه شامل دو مسیر مستقل جمع‌آوری و پردازش داده است. هر دو مسیر نتایج خود را در پایگاه داده مشترک ذخیره می‌کنند و Metabase به‌عنوان لایه تحلیل و مصورسازی مورد استفاده قرار می‌گیرد.

</div>

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12 | Google Play Crawler |
| Java 17 | Network Traffic Analysis |
| PostgreSQL 15 | Relational Database |
| Metabase | Business Intelligence & Visualization |
| Docker & Docker Compose | Containerization & Deployment |
| Google Play Scraper | Application Data Collection |
| APScheduler | Periodic Job Scheduling |
| Pcap4J | Packet Dissection |
| Hibernate | Java Persistence |
| Maven | Java Build & Dependency Management |
| Pytest | Python Testing |
| JUnit & Testcontainers | Java Testing |

## Project Structure

```text
sahabi-no/
├── deployment/
│   ├── docker-compose.yml
│   ├── init.sql
│   └── migrate_application_activation.sql
├── services/
│   ├── crawler/
│   │   ├── src/
│   │   ├── tests/
│   │   ├── requirements.txt
│   │   └── Dockerfile
│   └── pcap_analyzer/
│       ├── src/
│       ├── pom.xml
│       └── Dockerfile
├── utils/
│   └── db/
├── docs/
│   ├── network-experiments.md
│   └── pcap-manifest.csv
├── AGENTS.md
└── README.md
```

## Getting Started

### Prerequisites

- Git
- Docker Engine or Docker Desktop
- Docker Compose
- Internet connection

### 1. Clone the Repository

```bash
git clone https://github.com/AliEs85ir/sahabi-no.git
cd sahabi-no
```

### 2. Environment Configuration

<div dir="rtl">

فایل `deployment/.env` را ایجاد کرده و متغیرهای محیطی موردنیاز را تنظیم کنید.

</div>

```dotenv
POSTGRES_DB=sahabino_db
POSTGRES_USER=sahabino_user
POSTGRES_PASSWORD=CHANGE_ME

POSTGRES_HOST_PORT=5432
DB_BIND_IP=127.0.0.1

CRAWL_INTERVAL_HOURS=1
METABASE_PORT=3000
```

<div dir="rtl">

مقدار `POSTGRES_PASSWORD` باید با یک رمز عبور مناسب جایگزین شود. فایل `.env` نباید وارد Git شود.

</div>

### 3. Start the Services

```bash
cd deployment
docker compose up -d --build
```

### 4. Check Service Status

```bash
docker compose ps
docker compose logs -f crawler
```

<div dir="rtl">

سرویس‌های PostgreSQL، Crawler و Metabase به‌صورت پیش‌فرض اجرا می‌شوند. ساختار پایگاه داده و اطلاعات اولیه برنامه‌ها در اولین راه‌اندازی PostgreSQL ایجاد خواهند شد.

</div>

### 5. Stop the Services

```bash
docker compose stop
```

<div dir="rtl">

توقف سرویس‌ها باعث حذف داده‌های ذخیره‌شده در Docker Volume نمی‌شود.

</div>

## Google Play Crawler

<div dir="rtl">

خزشگر مسئول جمع‌آوری دوره‌ای آمار برنامه‌ها و نقدهای کاربران است. فاصله پیش‌فرض اجرای چرخه‌های خزش یک ساعت است و امکان تغییر آن از طریق تنظیمات محیطی وجود دارد.

</div>

```mermaid
flowchart LR
    Scheduler --> Scraper
    Scraper --> Models
    Models --> Database
```

### Supported Application Categories

| Category | Applications |
|---|---|
| Messaging | Telegram, WhatsApp |
| Operator | Myirancell, Mymci |
| Video Streaming | Namava, Lenz, Tamashakhonehtv |
| Word Game | Fandogh, Amirza, Samavar |
| Dating & Chat | Baham, Pinno |
| Social Media | Instagram, Facebook, TikTok |

### Collection Strategy

- Periodic Scheduling
- Review Pagination
- Multi-locale Review Collection
- Retry with Exponential Backoff and Jitter
- Data Validation
- Review Deduplication
- Database Upsert

<div dir="rtl">

در هر چرخه، حداکثر ۱۰۰۰ نقد یکتا برای هر برنامه دریافت می‌شود. تعداد واقعی نقدهای قابل دریافت به داده‌های موجود در منبع وابسته است.

مشاهدات آماری برنامه‌ها به‌صورت تاریخی ذخیره می‌شوند، اما نقدهای تکراری بر اساس شناسه یکتای آن‌ها به‌روزرسانی خواهند شد.

</div>

## PCAP Analyzer

<div dir="rtl">

تحلیلگر شبکه با زبان Java توسعه یافته و مسئول خواندن فایل‌های Classic PCAP، پردازش بسته‌ها، ردیابی جریان‌های TCP و محاسبه شاخص‌های عملکرد شبکه است.

</div>

### Analysis Pipeline

```mermaid
flowchart LR
    Scan[Capture Scanner] --> Read[PCAP Reader]
    Read --> Parse[Packet Parser]
    Parse --> Track[TCP Connection Tracker]
    Track --> Metrics[Metric Accumulators]
    Metrics --> Load[PostgreSQL Loader]
```

### Network Metrics

| Metric | Description |
|---|---|
| Handshake RTT | Average SYN to SYN-ACK time |
| Retransmission Count | Estimated TCP retransmissions |
| Zero Window Event Count | Qualifying TCP zero-window announcements |
| TCP Reset Count | TCP packets carrying the RST flag |
| Total Transferred Bytes | Captured packet bytes |
| Total Payload Bytes | Observed transport-layer payload bytes |
| Overhead Ratio | Ratio of non-payload bytes to transferred bytes |
| Dominant Server Port | Server port with the highest observed TCP payload |

### Network Experiments

| Parameter | Value |
|---|---|
| Applications | Bale, Eitaa |
| Operations | Upload, Download |
| File Sizes | 1 MB, 10 MB |
| Repetitions | 3 per scenario |
| Total Captures | 24 |
| Capture Tool | PCAPdroid |

### Capture Directory

```text
data/pcap/
├── Bale/
│   ├── upload_1mb/
│   ├── upload_10mb/
│   ├── download_1mb/
│   └── download_10mb/
└── Eitaa/
    ├── upload_1mb/
    ├── upload_10mb/
    ├── download_1mb/
    └── download_10mb/
```

<div dir="rtl">

هر پوشه سناریو شامل فایل‌های PCAP مربوط به تکرارهای آزمایش است. فایل‌های خام به دلیل حجم و ملاحظات حریم خصوصی در مخزن Git نگهداری نمی‌شوند.

</div>

### Run the Analyzer

From the `deployment/` directory:

```bash
docker compose --profile analysis run --rm --build pcap_analyzer
```

<div dir="rtl">

تحلیلگر به‌صورت One-shot اجرا می‌شود. فایل‌ها به‌شکل Read-only در اختیار سرویس قرار می‌گیرند و شناسه SHA-256 برای جلوگیری از ثبت تکراری نتایج استفاده می‌شود.

</div>

### Experiment Documentation

- [Network Experiments](docs/network-experiments.md)
- [PCAP Manifest](docs/pcap-manifest.csv)

## Database

The system uses PostgreSQL as its primary database.

```mermaid
erDiagram
    APPLICATIONS ||--o{ APP_METRICS : has
    APPLICATIONS ||--o{ REVIEWS : receives
    APPLICATIONS ||--o{ NETWORK_METRICS : produces
```

| Table | Responsibility |
|---|---|
| `applications` | Application information and activation settings |
| `app_metrics` | Historical Google Play statistics |
| `reviews` | User reviews and ratings |
| `network_metrics` | Network capture analysis results |

<div dir="rtl">

فعال‌سازی خزش و تحلیل شبکه به‌صورت مستقل برای هر برنامه مدیریت می‌شود. پایگاه داده آزمایشی نیز از پایگاه داده اصلی جدا است.

</div>

## Metabase Dashboards

Metabase is available at:

http://localhost:3000

### Initial Configuration

<div dir="rtl">

در اولین اجرا، حساب مدیر Metabase را ایجاد کرده و PostgreSQL را به‌عنوان منبع داده معرفی کنید.

</div>

| Connection Parameter | Value |
|---|---|
| Database Type | PostgreSQL |
| Host | `postgres` |
| Port | `5432` |
| Database Name | Value of `POSTGRES_DB` |
| Username | Value of `POSTGRES_USER` |
| Password | Value of `POSTGRES_PASSWORD` |

### Analytical Dashboards

در جریان توسعه پروژه، هفت داشبورد شامل ۲۸ پرس‌وجوی تحلیلی طراحی شده‌اند.

| Dashboard | Questions |
|---|---:|
| Ratings & User Experience | 5 |
| Installs & App Updates | 4 |
| Network Performance | 5 |
| Review Rating Distribution | 3 |
| Rating Gap Analysis | 3 |
| Install Growth Analysis | 4 |
| Network Performance Analysis | 4 |
| **Total** | **28** |

<div dir="rtl">

تنظیمات، پرس‌وجوها و داشبوردهای Metabase در پایگاه داده داخلی آن نگهداری می‌شوند. راه‌اندازی یک محیط جدید از GitHub به‌تنهایی به معنای بازیابی داشبوردهای قبلی و داده‌های تاریخی نیست.

</div>

## Testing

### Python Tests

From the `deployment/` directory:

```bash
docker compose --profile test up -d --wait postgres_test
```

Using the example database name in the environment configuration:

```bash
docker compose --profile test run --rm --build --no-deps \
  -e POSTGRES_HOST=postgres_test \
  -e POSTGRES_DB=sahabino_db_test \
  crawler python -m pytest -q
```

> **Warning:** Never run database tests against the main application database. The test fixtures truncate database tables.

### Java Tests

Requirements: Java 17, Maven and a running Docker daemon.

From the repository root:

```bash
cd services/pcap_analyzer
mvn test
```

### Java Build

From the `services/pcap_analyzer/` directory:

```bash
mvn -DskipTests package
```

## Development Principles

- Clean Code
- Separation of Concerns
- Single Responsibility Principle
- Modular Architecture
- Maintainability
- Testability
- Configuration Management

See [AGENTS.md](AGENTS.md) for detailed development guidelines.

## Limitations

<div dir="rtl">

- نقدهای جمع‌آوری‌شده لزوماً نماینده تمام کاربران برنامه‌ها نیستند.
- دسترسی به داده‌های Google Play به شرایط شبکه و محدودیت‌های منبع وابسته است.
- تحلیلگر شبکه از Classic PCAP پشتیبانی می‌کند؛ PCAPNG و بازسازی IP Fragment خارج از محدوده فعلی آن هستند.
- شاخص‌های TCP مشاهده‌شده در PCAPdroid الزاماً معادل عملکرد انتهابه‌انتهای شبکه نیستند.
- بازتولید کامل تحلیل‌های تاریخی نیازمند دسترسی به داده‌ها و تنظیمات داشبوردهای مربوط است.

</div>

## Author

**Ali Esmaeili | علی اسماعیلی**

[GitHub Profile](https://github.com/AliEs85ir)
