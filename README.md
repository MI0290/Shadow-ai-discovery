# Shadow AI Audit

Read-only audit of AI applications holding OAuth consent in a Microsoft Entra ID tenant.

Answers one question: **which AI apps can currently reach our company data, who let them in, and what can they read?**

## Why this exists

Search "shadow AI discovery tools" and every result on page one is a vendor blog
ranking its own product. None of them will tell you how far you can get with the
licenses you already own. This does that, for free, in about five minutes.

## Read-only, on purpose

The script requests only `*.Read.All` scopes and never writes, revokes, or
modifies anything. That is a deliberate design constraint: an audit you can run
against production on a Tuesday afternoon without a change ticket is an audit
that actually gets run. Everything it finds is remediated by a human in the
portal.

## Requirements

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser
```

Consent needed (all read-only):

| Scope | For |
|---|---|
| `Application.Read.All` | enterprise apps / service principals |
| `Directory.Read.All` | OAuth2 permission grants |
| `Policy.Read.All` | tenant user-consent policy |
| `User.ReadBasic.All` | resolve consenting users to UPNs |

## Usage

```powershell
# Standard audit against known signatures
.\Invoke-ShadowAIAudit.ps1

# Find AI apps the signature file doesn't know about yet
.\Invoke-ShadowAIAudit.ps1 -Discover

# Specific tenant, custom output location
.\Invoke-ShadowAIAudit.ps1 -TenantId contoso.onmicrosoft.com -OutputPath C:\audit
```

**Run `-Discover` before concluding you're clean.** Signature mode only finds
apps it has been taught.

## What it reports

- Which AI apps hold consent, and how they were identified
- **Tenant-wide vs per-user consent** — an admin granting for all users is a
  different problem from one employee clicking Accept
- Who consented, by UPN
- Risky scopes held, tiered critical / high
- `offline_access` flagged separately — that app holds a refresh token and keeps
  its access when the user isn't present. A password change does not revoke it.
- Whether your tenant lets users consent at all, which determines whether the
  findings are a snapshot or a ceiling

## What it does NOT catch

The script prints this at the end of every run, because a tool that hides its own
blind spots is worse than no tool:

- **Personal accounts.** Someone pasting a customer list into chatgpt.com on
  personal Gmail leaves no trace in your tenant. Probably the most common form of
  shadow AI, and invisible here.
- **Desktop and CLI clients.** ChatGPT Desktop, Claude Desktop, Ollama — no Entra
  grant required.
- **IDE assistants and MCP servers.** These run with the developer's own
  permissions and never appear as an enterprise app.
- **AI embedded in already-approved SaaS.** The grant predates the AI feature.
- **Prompt content.** This shows what apps *can* read, never what anyone sent.
- **Browser extensions.** No tenant consent required.

A clean result means your Entra consent surface is clean. It does not mean your
organisation isn't using shadow AI.

## The signature file

`ai-app-signatures.json` ships with `appIds` arrays **deliberately empty**.

An app's client ID is the same GUID in every tenant on earth, so a confirmed GUID
is a reliable detection everywhere — but a *wrong* GUID produces a silent false
negative and tells an admin they're clean when they aren't. Publishing unverified
GUIDs would be worse than publishing none.

So the file bootstraps on domain and display-name heuristics, and gets accurate
through contributions: run `-Discover`, confirm the GUIDs in your own tenant,
send a PR. Matching is `appId` → `domain` → `namePattern`, and every finding
reports which one hit and at what confidence.

## Roadmap

- v2: Intune and Jamf queries for installed desktop AI clients — closes the
  biggest blind spot above
- v2: MCP server inventory on developer endpoints
- v3: Google Workspace OAuth equivalent

## License

MIT. Built by [CyberICT](https://cyberict.com).
