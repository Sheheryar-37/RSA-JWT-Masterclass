# Postman-GitHub Integration Guide

Integrating your Postman collections with GitHub ensures your API tests are version-controlled, backed up, and easily shared with your team. This guide covers how to sync the `SecurityMasterProject.postman_collection.json` file.

---

## 1. Generate a GitHub Personal Access Token (PAT)

Postman needs a token to authenticate with your GitHub account.

1. Go to your [GitHub Settings](https://github.com/settings/tokens).
2. Click **Developer settings** > **Personal access tokens** > **Tokens (classic)**.
3. Click **Generate new token** (classic).
4. **Note**: Give it a name (e.g., "Postman Sync").
5. **Scopes**: Select `repo` (Full control of private repositories).
6. Click **Generate token** and **COPY it immediately**. You won't see it again.

---

## 2. Configure the Integration in Postman

1. Open the Postman Desktop app or Web Dashboard.
2. Select your **Workspace**.
3. Go to **Integrations** (left sidebar).
4. Search for **GitHub**.
5. Select **Backup a collection**.
6. Click **Add Integration**.
7. Paste your **GitHub Personal Access Token** and click **Authenticate and Proceed**.

---

## 3. Link Your Collection

1. **Nickname**: Give it a name like `SecurityMasterProject-Sync`.
2. **Workspace**: Select the workspace where your collection resides.
3. **Collection**: Select `SecurityMasterProject`.
4. **Repository**: Select your GitHub repository (e.g., `your-username/SecurityMasterProject`).
5. **Directory (Optional)**: If you want to keep it in a specific folder, enter it here (e.g., `Postman/`).
6. **Filename**: Enter `SecurityMasterProject.postman_collection.json`.
7. **Branch**: Select your target branch (e.g., `main`).
8. Click **Add Integration**.

---

## 4. How it Works

- **Auto-Sync**: Every time you **Save** changes in Postman, a commit will be automatically pushed to your GitHub repository.
- **Manual Export**: You can still manually export the collection via **... (Three dots) > Export** and commit it via Git CLI if preferred.

---

## 5. Automated Testing (Optional)

If you want to run these tests in your GitHub CI/CD pipeline, consider using **Newman**:

```yaml
# Example GitHub Actions Workflow snippet
- name: Run Postman Tests
  run: |
    npm install -g newman
    newman run SecurityMasterProject.postman_collection.json
```

> [!TIP]
> Always keep your Personal Access Token secure. Never commit it to your repository or share it publicly.
