# CloudSecure AI

CloudSecure AI is a local-first, read-only Azure security assessment MVP. It
discovers resources, runs security checks, shows prioritized findings, and
produces a PDF report. The initial implementation is deliberately scoped to one
Azure subscription; the provider boundary can be extended for AWS and GCP later.

## Offline demo (no cloud account required)

The dashboard opens in **Offline demo** mode by default. It uses synthetic,
Azure-shaped resources so you can explore findings, severity filters,
remediation, and PDF export without an Azure login or subscription. Demo results
are explicitly labeled and are not an assessment of a real environment.

From this directory in PowerShell:

```powershell
python -m streamlit run cloudsecure_ai/app.py --server.address 127.0.0.1
```

Open the localhost URL printed by Streamlit, then select **Load offline demo**.

### Deploy on Streamlit Community Cloud

The CloudSecure app can be deployed from the `JobGenius-AI` GitHub repository
without an Azure subscription. In Streamlit Community Cloud, create an app with:

- Repository: `faisalansari4698-hash/JobGenius-AI`
- Branch: `main`
- Main file path: `cloudsecure_ai/cloudsecure_ai/app.py`

The repository-root `requirements.txt` supplies the packages for the hosted
app. It opens in offline demo mode and uses synthetic data. Live Azure scanning
requires an Azure identity and permissions that are not configured by this
public demo deployment.

## Live Azure scan setup

From this directory in PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
az login
$env:AZURE_SUBSCRIPTION_ID = "<subscription-id>"
```

The scanner uses `AzureCliCredential`, which obtains tokens from the existing
Azure CLI login. It does not save credentials. Grant the signed-in identity only
the Azure read permissions needed for discovery and the supported settings
listed below; do not assign write roles. The scanner uses no Azure API operation
that modifies customer resources and does not persist scan results to disk.
The security-check engine consumes normalized, security-relevant snapshots;
unknown or uncollected settings are not treated as passing or failing checks.
Configure `required_tags` for your organization's tag policy; by default only
resources with no tags are flagged.

## Demo walkthrough

1. For the offline demo, run the command above and select **Load offline demo**.
   No Azure account is needed.
2. To scan real resources, continue with the live Azure setup above.
3. Open a PowerShell terminal in `cloudsecure_ai` and follow the setup above.
4. Sign in with `az login`; confirm you have selected the intended tenant and
   subscription with `az account show`.
5. Set `AZURE_SUBSCRIPTION_ID` to the subscription to assess. Ensure your Azure
   identity has read access to resource metadata, supported ARM resource
   settings, and storage container properties.
6. Start the dashboard using the command below and open the localhost URL
   printed by Streamlit.
7. Select **Live Azure**, enter the subscription ID, optionally provide
   comma-separated required tag keys (for example `owner, environment`), and
   select **Run read-only Azure scan**.
8. Review severity totals, filter findings, open remediation details, and
   download **PDF assessment**.

The report assesses collected settings; it is not a security certification.
The first live scan covers storage account public access and secure transfer,
discovered blob-container public ACLs, NSG inbound rules, Key Vault network ACL
default action, and configured tag policy. Diagnostic logging, RBAC assignments,
and Defender for Cloud monitoring are not yet evaluated on live Azure scans and
are stated as such in the dashboard and report.

If authentication fails, rerun `az login` and confirm the active account and
subscription. If Azure returns an authorization error, request the needed
read-only permissions from your administrator; do not grant write access.

## Run tests

The full suite includes a mocked Azure-to-PDF workflow and does not contact Azure:

```powershell
python -m pytest
```

## Start dashboard

Start the local dashboard from this directory. It binds to localhost and keeps
scan results in the Streamlit session only. After a successful scan, use
**Download PDF assessment** to export the summary, coverage limitations,
prioritized findings, and remediation recommendations. The report omits full
Azure resource IDs and raw resource configuration:

```powershell
python -m streamlit run cloudsecure_ai/app.py --server.address 127.0.0.1
```

## MVP implementation sequence

1. Azure CLI authentication and read-only resource discovery.
2. Security-check engine, normalized findings, risk levels, and remediation. (Complete)
3. Read-only ARM configuration collection for storage accounts/containers,
   NSGs, and Key Vault network ACLs. (Complete)
4. Streamlit dashboard with filtering and visual summaries. (Complete)
5. Downloadable PDF assessment report. (Complete)
6. End-to-end validation and demo/run instructions. (Complete)

The current ARM adapter reads only storage access/HTTPS flags, lists containers
to read their public-access settings (without reading blob data), NSG inbound
rules, and Key Vault network ACL default action. Diagnostic settings, role
assignments, and Defender for Cloud monitoring still require dedicated read
adapters; the checks do not infer their status from resource metadata.

AI analysis is intentionally deferred until the local rule-based MVP works.
