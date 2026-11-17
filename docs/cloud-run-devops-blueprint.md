# House of Hearts Network: Cloud Run & DevOps Architecture Blueprint

## Executive Overview
This document establishes the production infrastructure, automated CI/CD lifecycle, zero-credential authentication, automated dependency patching, serverless scheduling, and proactive alerting for the **House of Hearts Network** (`houseofheartsnetwork.org`) services:
1. **React Main Site** (Static frontend with Cloudflare Edge caching)
2. **Phish Bowl** (Express.js service syncing Google Workspace Alert Center)
3. **Bill Tracker** (Express.js service polling LegiScan API with Firestore)

```mermaid
flowchart TD
    subgraph GitHub ["GitHub CI/CD Ecosystem"]
        Dev[Git Push / PR Merge] --> GHA[GitHub Actions Runner]
        Dep[Dependabot / Renovate] --> PR[Patch/Minor PR]
        PR --> AutoMerge[Auto-Merge Action]
        AutoMerge --> GHA
    end

    subgraph Auth ["Zero-Credential Authentication"]
        GHA -.->|OIDC Token Exchange| WIF[GCP Workload Identity Federation]
        WIF -.->|Short-Lived Token| SA[Deployer Service Account]
    end

    subgraph GCP ["Google Cloud Platform (Serverless)"]
        GHA -->|Push Image| AR[Artifact Registry\n+ Retention Policy]
        GHA -->|Deploy Revision| CR[Cloud Run Services\nScale-to-Zero]
        AR --> CR
        
        CS[Cloud Scheduler\nCRON /api/cron/sync] -->|OIDC IAM Auth| CR
        SM[Google Secret Manager\nAPI Keys & SAML] -->|Mount as Env| CR
        CR <-->|Native Mode| FS[(Cloud Firestore)]
        
        CR --> CM[Cloud Monitoring\nUptime Checks & Error Reporting]
        Billing[GCP Billing Budgets] --> Alerts[ITsupport@houseofheartsnetwork.org]
        CM --> Alerts
    end

    subgraph Edge ["Edge & DNS"]
        User((End Users)) --> CF[Cloudflare Proxy\nDDoS, Edge WAF & SSL]
        CF --> CR
    end
```

---

## 1. Automated Container Builds & Deployments (GitHub Actions + WIF)

### 1.1 Zero-Credential Authentication via Workload Identity Federation (WIF)
Long-lived service account JSON keys pose severe credential leakage and rotation risks. With Workload Identity Federation:
- GitHub Actions presents an OpenID Connect (OIDC) token issued by GitHub.
- GCP Security Token Service (STS) validates the token against the GitHub repository identity.
- GitHub Actions assumes short-lived access credentials valid only for the duration of the deployment step.

#### GCP Setup Script Commands
```bash
# Set GCP Project variables
export PROJECT_ID="house-of-hearts-network"
export PROJECT_NUMBER=$(gcloud projects describe ${PROJECT_ID} --format="value(projectNumber)")
export POOL_NAME="github-actions-pool"
export PROVIDER_NAME="github-actions-provider"
export REPO="houseofhearts/main-site" # Repeat for phish-bowl and bill-tracker
export SA_NAME="cloud-run-deployer"

# 1. Enable Required APIs
gcloud services enable \
  iam.googleapis.com \
  iamcredentials.googleapis.com \
  run.googleapis.com \
  artifactregistry.googleapis.com \
  secretmanager.googleapis.com \
  cloudscheduler.googleapis.com \
  monitoring.googleapis.com

# 2. Create Service Account
gcloud iam service-accounts create ${SA_NAME} \
  --display-name="GitHub Actions Cloud Run Deployer"

# 3. Grant Service Account Cloud Run & Artifact Registry Permissions
gcloud projects add-iam-policy-binding ${PROJECT_ID} \
  --member="serviceAccount:${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.admin"

gcloud projects add-iam-policy-binding ${PROJECT_ID} \
  --member="serviceAccount:${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/artifactregistry.writer"

gcloud projects add-iam-policy-binding ${PROJECT_ID} \
  --member="serviceAccount:${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/iam.serviceAccountUser"

# 4. Create Workload Identity Pool
gcloud iam workload-identity-pools create ${POOL_NAME} \
  --project=${PROJECT_ID} \
  --location="global" \
  --display-name="GitHub Actions Pool"

# 5. Create Workload Identity Provider
gcloud iam workload-identity-pools providers create-oidc ${PROVIDER_NAME} \
  --project=${PROJECT_ID} \
  --location="global" \
  --workload-identity-pool=${POOL_NAME} \
  --display-name="GitHub Actions Provider" \
  --attribute-mapping="google.subject=assertion.sub,attribute.actor=assertion.actor,attribute.repository=assertion.repository" \
  --issuer-uri="https://token.actions.githubusercontent.com"

# 6. Allow GitHub Repo to Impersonate Service Account
gcloud iam service-accounts add-iam-policy-binding \
  "${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --project=${PROJECT_ID} \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_NAME}/attribute.repository/${REPO}"
```

### 1.2 Git-Push-to-Deploy Workflow (`.github/workflows/deploy.yml`)
Runs on merge to `main`:
```yaml
name: Continuous Deployment to Cloud Run

on:
  push:
    branches: [ main ]

permissions:
  contents: read
  id-token: write # Required for Workload Identity Federation

env:
  PROJECT_ID: house-of-hearts-network
  REGION: us-central1
  SERVICE_NAME: ${{ github.event.repository.name }}
  GAR_REPO: app-containers
  WIF_PROVIDER: projects/123456789012/locations/global/workloadIdentityPools/github-actions-pool/providers/github-actions-provider
  WIF_SERVICE_ACCOUNT: cloud-run-deployer@house-of-hearts-network.iam.gserviceaccount.com

jobs:
  build-and-deploy:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Source Code
        uses: actions/checkout@v4

      - name: Authenticate to Google Cloud via WIF
        id: auth
        uses: google-github-actions/auth@v2
        with:
          token_format: access_token
          workload_identity_provider: ${{ env.WIF_PROVIDER }}
          service_account: ${{ env.WIF_SERVICE_ACCOUNT }}

      - name: Docker Login to Artifact Registry
        uses: docker/login-action@v3
        with:
          registry: ${{ env.REGION }}-docker.pkg.dev
          username: oauth2accesstoken
          password: ${{ steps.auth.outputs.access_token }}

      - name: Build, Tag & Push Container
        run: |
          IMAGE_URI="${{ env.REGION }}-docker.pkg.dev/${{ env.PROJECT_ID }}/${{ env.GAR_REPO }}/${{ env.SERVICE_NAME }}:${{ github.sha }}"
          LATEST_URI="${{ env.REGION }}-docker.pkg.dev/${{ env.PROJECT_ID }}/${{ env.GAR_REPO }}/${{ env.SERVICE_NAME }}:latest"
          docker build -t "$IMAGE_URI" -t "$LATEST_URI" .
          docker push "$IMAGE_URI"
          docker push "$LATEST_URI"
          echo "IMAGE_DEPLOY_URI=$IMAGE_URI" >> $GITHUB_ENV

      - name: Deploy to Cloud Run
        uses: google-github-actions/deploy-cloudrun@v2
        with:
          service: ${{ env.SERVICE_NAME }}
          region: ${{ env.REGION }}
          image: ${{ env.IMAGE_DEPLOY_URI }}
          flags: |
            --min-instances=0
            --max-instances=10
            --allow-unauthenticated
```

---

## 2. Automated Dependency & Base Image Patching

### 2.1 Dependabot Configuration (`.github/dependabot.yml`)
Maintains automated daily scans for npm packages, Dockerfile base images (`node:20-alpine`, `nginx:alpine`), and GitHub Actions:
```yaml
version: 2
updates:
  # 1. npm package updates
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "daily"
    open-pull-requests-limit: 10
    labels:
      - "dependencies"
      - "automated-patch"

  # 2. Dockerfile Base Image updates
  - package-ecosystem: "docker"
    directory: "/"
    schedule:
      interval: "daily"
    open-pull-requests-limit: 5
    labels:
      - "docker-base-patch"

  # 3. GitHub Actions version updates
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
    labels:
      - "actions-patch"
```

### 2.2 Hands-Free Auto-Merge for Minor & Patch Updates
`.github/workflows/dependabot-auto-merge.yml`:
```yaml
name: Dependabot Auto-Merge

on:
  pull_request:
    types: [ opened, synchronize, reopened ]

permissions:
  pull-requests: write
  contents: write

jobs:
  auto-merge:
    runs-on: ubuntu-latest
    if: github.actor == 'dependabot[bot]'
    steps:
      - name: Dependabot metadata inspection
        id: metadata
        uses: dependabot/fetch-metadata@v2
        with:
          github-token: "${{ secrets.GITHUB_TOKEN }}"

      - name: Auto-merge non-major dependency updates
        if: steps.metadata.outputs.update-type != 'version-update:semver-major'
        run: |
          gh pr review --approve "$PR_URL"
          gh pr merge --auto --squash "$PR_URL"
        env:
          PR_URL: ${{ github.event.pull_request.html_url }}
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

### 2.3 Artifact Registry Cleanup Retention Policies
Prevent image bloat beyond Google Cloud's Always Free tier (0.5 GB/month free storage):
```bash
# Create Artifact Registry repository
gcloud artifacts repositories create app-containers \
  --repository-format=docker \
  --location=us-central1 \
  --description="Production containers for House of Hearts Network"

# Apply retention policy: keep only the last 5 tagged images and delete untagged images older than 7 days
cat << 'EOF' > /tmp/ar-cleanup-policy.json
[
  {
    "name": "delete-untagged",
    "action": {"type": "Delete"},
    "condition": {
      "tagState": "UNTAGGED",
      "olderThan": "7d"
    }
  },
  {
    "name": "keep-recent-revisions",
    "action": {"type": "Keep"},
    "mostRecentVersions": {
      "keepCount": 5
    }
  }
]
EOF

gcloud artifacts repositories set-cleanup-policies app-containers \
  --location=us-central1 \
  --policy=/tmp/ar-cleanup-policy.json
```

---

## 3. Cloud Run Native Infrastructure & Cloudflare Edge

### 3.1 Zero-Maintenance Architecture
- **Scale-to-Zero (`--min-instances=0`):** Idle containers consume 0 CPU, 0 RAM, and $0 cost. On incoming HTTP traffic, containers cold-start in $< 1.5$ seconds.
- **Startup & Health Probes:** Detect crashed or hung instances and automatically evict unhealthy containers:
  ```bash
  gcloud run services update SERVICE_NAME \
    --region=us-central1 \
    --min-instances=0 \
    --max-instances=10 \
    --cpu=1 \
    --memory=512Mi \
    --startup-probe="httpGet.path=/healthz,initialDelaySeconds=2,periodSeconds=5,failureThreshold=3" \
    --liveness-probe="httpGet.path=/healthz,periodSeconds=15,failureThreshold=3"
  ```

### 3.2 Cloudflare Proxy (`houseofheartsnetwork.org`)
- **Main Site (React):** Configure Cloudflare Page Rule `Cache Everything` with Edge Cache TTL of 7 days and Browser Cache TTL of 4 hours. Cloud Run will only be hit when cache is purged.
- **DDoS & Web Application Firewall:** Set Cloudflare Bot Fight Mode and Managed WAF Rules on root and subdomains.
- **Subdomain Routing:**
  - `houseofheartsnetwork.org` -> Main Site Cloud Run CNAME (or Custom Domain mapping)
  - `phishbowl.houseofheartsnetwork.org` -> Phish Bowl Cloud Run CNAME
  - `billtracker.houseofheartsnetwork.org` -> Bill Tracker Cloud Run CNAME

---

## 4. Serverless Scheduled Tasks (Cloud Scheduler + IAM OIDC)

Never run 24/7 containers with `node-cron` or background loops.

```mermaid
sequenceDiagram
    participant CS as Google Cloud Scheduler
    participant IAM as Cloud IAM / OIDC
    participant CR as Cloud Run (Scale-to-Zero)
    participant API as External API (LegiScan / Workspace)
    participant DB as Cloud Firestore

    CS->>IAM: Mint OIDC Identity Token
    CS->>CR: POST /api/cron/sync (with Bearer OIDC Token)
    Note over CR: Cloud Run cold-starts instance
    CR->>CR: Verify OIDC Issuer & Audience
    CR->>API: Fetch pending alerts / bills
    API-->>CR: Return updated records
    CR->>DB: Upsert into Firestore
    CR-->>CS: HTTP 200 OK (Sync Completed)
    Note over CR: Instance scales back to 0
```

### 4.1 Express OIDC Verification Middleware (`middleware/verifyCronAuth.js`)
```javascript
const { OAuth2Client } = require('google-auth-library');
const authClient = new OAuth2Client();

async function verifyCronAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing Cloud Scheduler OIDC bearer token' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const ticket = await authClient.verifyIdToken({
      idToken: token,
      audience: process.env.CRON_EXPECTED_AUDIENCE // e.g. "https://phishbowl.houseofheartsnetwork.org/api/cron/sync"
    });
    const payload = ticket.getPayload();
    if (payload.email !== process.env.CRON_CALLER_SERVICE_ACCOUNT) {
      return res.status(403).json({ error: 'Caller service account unauthorized' });
    }
    next();
  } catch (err) {
    console.error('OIDC token verification failed:', err);
    return res.status(403).json({ error: 'Invalid OIDC token' });
  }
}

module.exports = verifyCronAuth;
```

### 4.2 Cloud Scheduler Setup Command
```bash
# Service account for scheduler invocation
gcloud iam service-accounts create cloud-scheduler-caller \
  --display-name="Cloud Scheduler OIDC Caller"

# Grant Invoker role to target Cloud Run service
gcloud run services add-iam-policy-binding phish-bowl \
  --region=us-central1 \
  --member="serviceAccount:cloud-scheduler-caller@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker"

# Create Cloud Scheduler job running every 30 minutes
gcloud scheduler jobs create http phishbowl-sync-job \
  --schedule="*/30 * * * *" \
  --uri="https://phishbowl.houseofheartsnetwork.org/api/cron/sync" \
  --http-method=POST \
  --oidc-service-account-email="cloud-scheduler-caller@${PROJECT_ID}.iam.gserviceaccount.com" \
  --oidc-token-audience="https://phishbowl.houseofheartsnetwork.org/api/cron/sync" \
  --time-zone="America/New_York"
```

---

## 5. Centralized Configuration & Secrets Management

### 5.1 Google Secret Manager Integration
Eliminate `.env` secrets across machines. Secrets are versioned, access-logged, and encrypted:
- `LEGISCAN_API_KEY`
- `SAML_IDP_CERTIFICATE`
- `SESSION_SECRET`
- `GOOGLE_WORKSPACE_SERVICE_KEY`

```bash
# Store secrets in Secret Manager
echo -n "your_legiscan_api_key_here" | gcloud secrets create LEGISCAN_API_KEY \
  --replication-policy="automatic" \
  --data-file=-

# Grant Cloud Run default compute service account access
export PROJECT_NUMBER=$(gcloud projects describe ${PROJECT_ID} --format="value(projectNumber)")
gcloud secrets add-iam-policy-binding LEGISCAN_API_KEY \
  --member="serviceAccount:${PROJECT_NUMBER}-compute@developer.gserviceaccount.com" \
  --role="roles/secretmanager.secretAccessor"

# Bind Secret to Cloud Run service as an environment variable
gcloud run services update bill-tracker \
  --region=us-central1 \
  --set-secrets="LEGISCAN_API_KEY=LEGISCAN_API_KEY:latest"
```

### 5.2 Firestore Native Mode
- **Zero Maintenance:** Serverless NoSQL with zero patch windows, automatic sharding, and built-in HA.
- **Security Rules:** Enforce schema validation and user role authorization natively.

---

## 6. Proactive Alerting ("Silence Means Healthy")

Adhere to the principle: **"If nothing is broken, you receive 0 emails."**

### 6.1 Cloud Monitoring HTTP Uptime Checks
Monitor `houseofheartsnetwork.org`, `phishbowl.houseofheartsnetwork.org`, and `billtracker.houseofheartsnetwork.org`:
```bash
# 1. Create Notification Channel for IT Support
cat << 'EOF' > /tmp/email-channel.json
{
  "type": "email",
  "displayName": "IT Support Email",
  "description": "Alert notification channel for House of Hearts Network",
  "labels": {
    "email_address": "ITsupport@houseofheartsnetwork.org"
  }
}
EOF

CHANNEL_ID=$(gcloud monitoring channels create --channel-content-from-file="/tmp/email-channel.json" --format="value(name)")

# 2. Create Uptime Check for Main Site
gcloud monitoring uptime-checks create main-site-uptime \
  --display-name="Main Site Uptime Check" \
  --uri="https://houseofheartsnetwork.org/healthz" \
  --check-interval=5m \
  --timeout=10s

# 3. Create Uptime Check for Phish Bowl
gcloud monitoring uptime-checks create phish-bowl-uptime \
  --display-name="Phish Bowl Uptime Check" \
  --uri="https://phishbowl.houseofheartsnetwork.org/healthz" \
  --check-interval=5m \
  --timeout=10s
```

### 6.2 Cloud Logging Error Reporting
Error Reporting automatically aggregates uncaught JavaScript / Node.js exceptions and crashes:
```bash
# Enable Error Reporting notifications to IT Support channel
gcloud alpha error-reporting notifications set-notification-channel \
  --channel=${CHANNEL_ID}
```

### 6.3 GCP Monthly Budget Alerts ($1 / $5 / $10)
Ensure unexpected traffic or rogue loops never cause unexpected charges:
```bash
# Create monthly budget with $10 threshold and notifications at 50%, 90%, and 100%
gcloud billing budgets create \
  --billing-account="YOUR_BILLING_ACCOUNT_ID" \
  --display-name="HoH-Monthly-Safety-Budget" \
  --budget-amount=10.00USD \
  --threshold-rule=percent=0.5,basis=CURRENT_SPEND \
  --threshold-rule=percent=0.9,basis=CURRENT_SPEND \
  --threshold-rule=percent=1.0,basis=CURRENT_SPEND \
  --all-updates-rule-monitoring-notification-channels="${CHANNEL_ID}"
```

---

## Summary of Saved Files & Templates

| Path | Purpose |
| :--- | :--- |
| `docs/cloud-run-devops-blueprint.md` | Full architecture documentation, diagrams, and command guides |
| `docs/templates/github-actions-cloud-run.yml` | Ready-to-copy GitHub Actions WIF deployment workflow |
| `docs/templates/dependabot.yml` | Dependabot configuration for npm, Dockerfile, and GitHub Actions |
| `docs/templates/dependabot-auto-merge.yml` | GitHub Action workflow for auto-merging safe patch updates |
| `docs/templates/setup-gcp-infrastructure.sh` | Executable Bash script automating all GCP setup steps |
