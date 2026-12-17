# ThreatSense

**Intelligent User Behaviour Analytics and Insider Threat Detection System**

ThreatSense is a Java 17 and Spring Boot 3 application that monitors employee logins and file activity, compares each event with the employee's learned behaviour profile, detects unusual events using rules and an Isolation Forest machine-learning model, and creates incidents with automated security responses.

## Technology stack

- Java 17
- Spring Boot 3.3
- Spring MVC REST APIs
- Spring Data JPA / Hibernate
- MySQL 8 or H2 (in-memory)
- Spring Security Crypto / BCrypt
- Smile 3.0 Isolation Forest
- HTML, CSS and JavaScript
- Chart.js
- Maven

## How the application works

### 1. Authentication

1. The browser submits a username and password to `POST /api/auth/login`.
2. The server obtains the client IP and browser/device information.
3. Spring BCrypt verifies the password.
4. Every analysed login or file event is sent to `ThreatAnalysisService`.
5. On a successful login, a server-side HTTP session is created. The old session is invalidated first to prevent session fixation.

The login page provides demo IP and device fields. These overrides are accepted only when `threatsense.demo-mode=true`.

### 2. Event monitoring

The system monitors:

- Successful and failed logins
- Login IP address and device
- File views
- File downloads
- File uploads
- File deletions
- Operations performed within the previous ten minutes

Employee file operations pass through `POST /api/portal/files/{id}/{action}` before being accepted. A blocked operation is returned with HTTP `403` and the employee session is terminated.

### 3. Detection pipeline

Every login or file event follows the same detection pipeline:

```text
Browser request
      |
      v
AuthController or PortalController
      |
      v
AuthService or PortalController
      |
      v
ThreatAnalysisService
      |
      +--> Build EventContext
      |    (event type, time, IP, device, sensitive file, recent operations)
      |
      +--> BehaviourProfileService
      |    (trusted IPs, devices, login hour, download average)
      |
      +--> FeatureVector
      |    (convert event and profile into 8 numeric features)
      |
      +--> RuleEngine
      |    (known suspicious patterns and rule points)
      |
      +--> AnomalyDetectionService
      |    (Isolation Forest anomaly score and ML points)
      |
      +--> RiskScoringService
      |    (combined score from 0 to 100)
      |
      +--> IncidentService + ResponseService
           (create alert and apply security response)
```

The event is stored after analysis with its risk score and feature vector. The profile builder excludes events at or above the trusted-risk threshold, so an attacker cannot simply make dangerous behaviour normal.

### 4. User behaviour learning

`BehaviourProfileService` builds a rolling 30-day profile for each employee using trusted events:

- Known IP addresses
- Known devices
- Average login hour
- Spread of login hours
- Average downloads per active day
- Number of trusted logins and file activities

This profile is used for new-IP/new-device checks and for comparing the current event with normal user behaviour.

### 5. Rule-based detection

`RuleEngine` assigns points for patterns such as:

- Repeated failed login attempts
- Successful login after repeated failures
- Login or activity outside usual hours
- Access between 22:00 and 06:00
- A previously unseen IP or device
- Mass downloads
- Downloads above the user's personal baseline
- Sensitive-file bursts
- Cross-department sensitive-file access
- Large data volumes
- Bulk operations
- File deletion, particularly deletion of sensitive files

Rule points are combined with the machine-learning contribution.

### 6. Isolation Forest detection

`AnomalyDetectionService` uses a Smile Isolation Forest:

- At least 50 trusted events are required before training.
- Training uses stored events with a risk score below 30.
- The model starts at application startup and retrains every six hours.
- Administrators can retrain it manually from **Simulation & ML**.
- Training data is calibrated using the 97th percentile of normal training scores.
- New events receive 0 to 30 additional risk points based on the model score.

The admin dashboard displays the model state, number of training events, baseline score and feature names.

### 7. Risk and response

The final score is:

```text
Risk score = minimum(100, sum of rule points + Isolation Forest points)
```

| Risk score | Severity | Automated response |
|---|---|---|
| 0-29 | LOW | Logged only |
| 30-59 | MEDIUM | Alert and admin notification |
| 60-79 | HIGH | Notify, invalidate session and temporarily lock the account |
| 80-100 | CRITICAL | Notify and automatically ban the account |

Default thresholds and lock duration are configurable in `application.properties`. Administrator accounts are never locked or banned automatically; they receive notifications instead.

## Application interfaces

### Employee login and portal

- Employee login
- Demo IP and device overrides
- File list
- File view, download, upload and delete operations
- Personal activity history
- Ban appeal submission

Demo accounts:

| Username | Password | Role |
|---|---|---|
| `admin` | `Admin@123` | Administrator |
| `alice` | `Pass@123` | Finance employee |
| `bob` | `Pass@123` | Engineering employee |
| `carol` | `Pass@123` | HR employee |
| `dave` | `Pass@123` | Sales employee |

### Administrator dashboard

- KPI and security overview
- Alerts by severity
- Alerts over the last seven days
- Logins by hour
- File activity charts
- Highest-risk users
- Live login and file activity monitor
- Incident status and notes
- User behaviour profiles
- Temporary unlock and permanent ban controls
- Ban appeal approval/rejection
- Attack simulations
- Isolation Forest model information and retraining
- CSV incident report and printable summary

## Attack simulations

The **Simulation & ML** tab sends synthetic events through the real detection pipeline. Available scenarios include:

- Normal behaviour
- Brute-force login attempts
- Night-time login
- Insider data theft
- Compromised-account behaviour

Simulations allow the rule engine, anomaly detector and automated response to be demonstrated without real attack traffic.

## Main project structure

```text
src/main/java/com/threatsense
├── ThreatSenseApplication.java
├── config/
│   ├── AuthInterceptor.java
│   ├── SchemaMigration.java
│   └── ApiExceptionHandler.java
├── controller/
│   ├── AuthController.java
│   ├── PortalController.java
│   ├── AdminController.java
│   └── DashboardController.java
├── detection/
│   ├── BehaviourProfileService.java
│   ├── RuleEngine.java
│   ├── AnomalyDetectionService.java
│   ├── FeatureVector.java
│   └── RiskScoringService.java
├── model/
├── repository/
└── service/
    ├── ThreatAnalysisService.java
    ├── AuthService.java
    ├── IncidentService.java
    ├── ResponseService.java
    ├── DataSeeder.java
    └── StatsService.java

src/main/resources/static/
├── index.html
├── portal.html
├── admin.html
├── css/
└── js/
```

## Running the application

### Requirements

- JDK 17 or newer
- Maven 3.8 or newer
- MySQL 8, if not using H2

### Option 1: H2 in-memory database

The quickest way to run ThreatSense:

```bash
mvn spring-boot:run -Dspring-boot.run.profiles=h2
```

H2 data is stored only in memory and is lost when the application stops.

### Option 2: MySQL

Set the database credentials through environment variables. On Windows PowerShell:

```powershell
$env:DB_USER="root"
$env:DB_PASSWORD="your_password"
mvn spring-boot:run
```

The database and JPA tables are created automatically if the MySQL account has sufficient privileges. The default database URL is:

```text
jdbc:mysql://localhost:3306/threatsense
```

### Open the application

Start the application and open:

```text
http://localhost:8080
```

On the first seed, the application creates the demo accounts and 30 days of normal login and file activity history, creates sample incidents, and trains the Isolation Forest.

## Running tests

```bash
mvn test
```

The tests cover the rule engine and automatic account-banning behaviour.

## Security behaviour

- Passwords are stored using BCrypt.
- Login, portal and admin endpoints use HttpOnly server sessions.
- A session is invalidated after a high-risk response or account ban.
- Admin endpoints require the `ADMIN` role.
- The `AuthInterceptor` validates ban and lock state on protected API calls.
- The login page escapes displayed server errors.
- CSV report values are neutralized against spreadsheet formula injection.

## Configuration

Important properties in `src/main/resources/application.properties`:

| Property | Purpose |
|---|---|
| `threatsense.seed.enabled` | Create demo users and history when the database is empty |
| `threatsense.demo-mode` | Allow demo IP/device overrides from the login page |
| `threatsense.risk.alert-threshold` | Minimum score that creates an incident |
| `threatsense.risk.medium` | Medium severity threshold |
| `threatsense.risk.high` | High severity threshold |
| `threatsense.risk.critical` | Critical severity threshold |
| `threatsense.risk.ml-max-points` | Maximum points contributed by Isolation Forest |
| `threatsense.response.lock-minutes` | Temporary lock duration |
| `threatsense.response.autoban-score` | Automatic ban threshold |
| `threatsense.model.retrain-interval-ms` | Model retraining interval |

For a non-demo deployment:

```properties
threatsense.seed.enabled=false
threatsense.demo-mode=false
```
