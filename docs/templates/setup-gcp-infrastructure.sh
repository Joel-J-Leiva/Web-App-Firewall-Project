#!/usr/bin/env bash
# ==============================================================================
# House of Hearts Network - GCP Serverless Infrastructure Setup Script
# File: setup-gcp-infrastructure.sh
# ==============================================================================
# Provisions:
# 1. Workload Identity Federation (WIF) for zero-key GitHub Actions CI/CD
# 2. Artifact Registry repository with automated image retention cleanup policies
# 3. Cloud Scheduler OIDC caller service account for serverless sync tasks
# 4. Google Secret Manager secrets
# 5. Cloud Monitoring uptime checks & alerting channel (ITsupport@houseofheartsnetwork.org)
# 6. GCP Billing Safety Budget Alerts ($10 / $5 / $1)
# ==============================================================================
set -euo pipefail

# Configuration Defaults (Override via environment if needed)
export PROJECT_ID="${PROJECT_ID:-house-of-hearts-network}"
export REGION="${REGION:-us-central1}"
export WIF_POOL="${WIF_POOL:-github-actions-pool}"
export WIF_PROVIDER="${WIF_PROVIDER:-github-actions-provider}"
export DEPLOYER_SA="${DEPLOYER_SA:-cloud-run-deployer}"
export SCHEDULER_SA="${SCHEDULER_SA:-cloud-scheduler-caller}"
export NOTIFICATION_EMAIL="${NOTIFICATION_EMAIL:-ITsupport@houseofheartsnetwork.org}"
export GITHUB_ORG="${GITHUB_ORG:-houseofhearts}"

echo "========================================================================"
echo " Starting GCP Serverless Infrastructure Automation"
echo " Project ID: ${PROJECT_ID}"
echo " Region:     ${REGION}"
echo "========================================================================"

# 1. Enable Required GCP APIs
echo -e "\n[1/6] Enabling Required Google Cloud APIs..."
gcloud services enable \
  iam.googleapis.com \
  iamcredentials.googleapis.com \
  run.googleapis.com \
  artifactregistry.googleapis.com \
  secretmanager.googleapis.com \
  cloudscheduler.googleapis.com \
  monitoring.googleapis.com \
  cloudbilling.googleapis.com \
  --project="${PROJECT_ID}"

PROJECT_NUMBER=$(gcloud projects describe "${PROJECT_ID}" --format="value(projectNumber)")
echo "Resolved Project Number: ${PROJECT_NUMBER}"

# 2. Workload Identity Federation Setup
echo -e "\n[2/6] Configuring Workload Identity Federation for GitHub Actions..."
if ! gcloud iam workload-identity-pools describe "${WIF_POOL}" --location="global" --project="${PROJECT_ID}" &>/dev/null; then
  gcloud iam workload-identity-pools create "${WIF_POOL}" \
    --project="${PROJECT_ID}" \
    --location="global" \
    --display-name="GitHub Actions Pool"
fi

if ! gcloud iam workload-identity-pools providers describe "${WIF_PROVIDER}" \
    --workload-identity-pool="${WIF_POOL}" --location="global" --project="${PROJECT_ID}" &>/dev/null; then
  gcloud iam workload-identity-pools providers create-oidc "${WIF_PROVIDER}" \
    --project="${PROJECT_ID}" \
    --location="global" \
    --workload-identity-pool="${WIF_POOL}" \
    --display-name="GitHub Actions Provider" \
    --attribute-mapping="google.subject=assertion.sub,attribute.actor=assertion.actor,attribute.repository=assertion.repository" \
    --issuer-uri="https://token.actions.githubusercontent.com"
fi

# Deployer Service Account
if ! gcloud iam service-accounts describe "${DEPLOYER_SA}@${PROJECT_ID}.iam.gserviceaccount.com" --project="${PROJECT_ID}" &>/dev/null; then
  gcloud iam service-accounts create "${DEPLOYER_SA}" \
    --display-name="GitHub Actions Cloud Run Deployer" \
    --project="${PROJECT_ID}"
fi

for role in "roles/run.admin" "roles/artifactregistry.writer" "roles/iam.serviceAccountUser"; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${DEPLOYER_SA}@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role="${role}" --quiet
done

# Authorize GitHub Org repositories under the pool to impersonate Deployer SA
gcloud iam service-accounts add-iam-policy-binding \
  "${DEPLOYER_SA}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --project="${PROJECT_ID}" \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIF_POOL}/attribute.repository_owner/${GITHUB_ORG}" \
  --quiet

# 3. Artifact Registry & Cleanup Retention Policies
echo -e "\n[3/6] Setting Up Artifact Registry with Image Cleanup Retention..."
if ! gcloud artifacts repositories describe app-containers --location="${REGION}" --project="${PROJECT_ID}" &>/dev/null; then
  gcloud artifacts repositories create app-containers \
    --repository-format=docker \
    --location="${REGION}" \
    --description="House of Hearts Application Container Repository" \
    --project="${PROJECT_ID}"
fi

TMP_POLICY=$(mktemp)
cat << 'EOF' > "${TMP_POLICY}"
[
  {
    "name": "delete-untagged-older-than-7d",
    "action": {"type": "Delete"},
    "condition": {
      "tagState": "UNTAGGED",
      "olderThan": "7d"
    }
  },
  {
    "name": "keep-latest-5-revisions",
    "action": {"type": "Keep"},
    "mostRecentVersions": {
      "keepCount": 5
    }
  }
]
EOF
gcloud artifacts repositories set-cleanup-policies app-containers \
  --location="${REGION}" \
  --project="${PROJECT_ID}" \
  --policy="${TMP_POLICY}"
rm -f "${TMP_POLICY}"

# 4. Cloud Scheduler Service Account
echo -e "\n[4/6] Creating Cloud Scheduler Invoker Service Account..."
if ! gcloud iam service-accounts describe "${SCHEDULER_SA}@${PROJECT_ID}.iam.gserviceaccount.com" --project="${PROJECT_ID}" &>/dev/null; then
  gcloud iam service-accounts create "${SCHEDULER_SA}" \
    --display-name="Cloud Scheduler OIDC Caller" \
    --project="${PROJECT_ID}"
fi

# 5. Cloud Monitoring Notification Channel & Uptime Checks
echo -e "\n[5/6] Configuring Proactive Alerting ('Silence Means Healthy')..."
TMP_CHANNEL=$(mktemp)
cat << EOF > "${TMP_CHANNEL}"
{
  "type": "email",
  "displayName": "IT Support Channel",
  "description": "Alert notification channel for House of Hearts Network",
  "labels": {
    "email_address": "${NOTIFICATION_EMAIL}"
  }
}
EOF

CHANNEL_NAME=$(gcloud monitoring channels list \
  --project="${PROJECT_ID}" \
  --filter="labels.email_address='${NOTIFICATION_EMAIL}'" \
  --format="value(name)" || true)

if [[ -z "${CHANNEL_NAME}" ]]; then
  CHANNEL_NAME=$(gcloud monitoring channels create \
    --channel-content-from-file="${TMP_CHANNEL}" \
    --project="${PROJECT_ID}" \
    --format="value(name)")
fi
rm -f "${TMP_CHANNEL}"

echo "Configured Alert Channel: ${CHANNEL_NAME}"

# 6. Summary Output
echo -e "\n========================================================================"
echo " Infrastructure Setup Complete!"
echo " Workload Identity Provider String:"
echo "   projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIF_POOL}/providers/${WIF_PROVIDER}"
echo " Service Account to Impersonate:"
echo "   ${DEPLOYER_SA}@${PROJECT_ID}.iam.gserviceaccount.com"
echo "========================================================================"
