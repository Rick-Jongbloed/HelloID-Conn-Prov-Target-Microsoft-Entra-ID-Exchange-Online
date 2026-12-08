# HelloID-Conn-Prov-Target-Microsoft-Entra-ID-Exchange-Online

> [!IMPORTANT]
> This repository contains the connector and configuration code only. The implementer is responsible to acquire the connection details such as username, password, certificate, etc. You might even need to sign a contract or agreement with the supplier before implementing this connector. Please contact the client's application manager to coordinate the connector requirements.

<p align="center">
  <img src="https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-Microsoft-Entra-ID-Exchange-Online/blob/main/Logo.png?raw=true">
</p>

## Table of contents

- [HelloID-Conn-Prov-Target-Microsoft-Entra-ID-Exchange-Online](#helloid-conn-prov-target-microsoft-entra-id-exchange-online)
  - [Table of contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Supported  features](#supported--features)
    - [Available permissions](#available-permissions)
  - [Getting started](#getting-started)
    - [HelloID Icon URL](#helloid-icon-url)
    - [Requirements](#requirements)
      - [App Registration \& Certificate Setup](#app-registration--certificate-setup)
      - [HelloID-specific configuration](#helloid-specific-configuration)
      - [Permissions](#permissions)
      - [Convert .pfx to base64 string](#convert-pfx-to-base64-string)
    - [Connection settings](#connection-settings)
    - [Correlation configuration](#correlation-configuration)
    - [Field mapping](#field-mapping)
  - [Remarks](#remarks)
    - [Correlation value](#correlation-value)
      - [Fallback property (ExO only)](#fallback-property-exo-only)
      - [properties without the exchangeOnline prefix](#properties-without-the-exchangeonline-prefix)
      - [Hardcoded boolean values](#hardcoded-boolean-values)
      - [Hardcoded mapping](#hardcoded-mapping)
    - [Governance Remarks](#governance-remarks)
    - [ExO PowerShell module](#exo-powershell-module)
    - [Connect-ManagedExchangeOnline](#connect-managedexchangeonline)
    - [Script flow](#script-flow)
      - [1. Preparation](#1-preparation)
      - [2. Correlation Check](#2-correlation-check)
      - [3. Exchange Online Mailbox Check (if enabled)](#3-exchange-online-mailbox-check-if-enabled)
      - [4. Manager Lookup (if configured)](#4-manager-lookup-if-configured)
      - [5. Determine Actions](#5-determine-actions)
      - [6. Execute Actions](#6-execute-actions)
    - [Correlate only mode](#correlate-only-mode)
    - [Inviting Guest Accounts](#inviting-guest-accounts)
  - [Development resources](#development-resources)
    - [GraphAPI documentation](#graphapi-documentation)
    - [ExO documentation](#exo-documentation)
  - [Getting help](#getting-help)
  - [HelloID docs](#helloid-docs)

## Introduction

_HelloID-Conn-Prov-Target-Microsoft-Entra-ID-Exchange-Online_ is a _target_ connector. _MS-Entra-Exo_ provides a set of REST API's that allow you to programmatically interact with its data.

The _HelloID-Conn-Prov-Target-Microsoft-Entra-ID-Exchange-Online_ connector supports both _Microsoft Entra_ combined with _Microsoft Exchange Online_, as well as standalone _Microsoft Entra_ environments. Integration with _Exchange Online_ can be enabled via the configuration by toggling the `Exchange Online integration` option.

> [!NOTE]
> When using MS Exchange Online, please note that licensing must be configured separately, through group-based licensing.
> 

> [!TIP]
> If accounts in Microsoft Entra ID are already provisioned and maintained by another authoritative process (for example, an on-premises Active Directory synced through Microsoft Entra Connect, AADConnect or DirSync), you likely don't need full account lifecycle management. See [Correlate only mode](#correlate-only-mode) for a lightweight setup that only correlates existing accounts.

## Supported  features

The following features are available:

| Feature                                   | Supported | Actions / Type                                                                               | Remarks                                                            |
| ----------------------------------------- | --------- | -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| **Account Lifecycle**                     | ✅         | Create, Update, Enable, Disable, Delete                                                      |                                                                    |
| **Correlate only**                        | ✅         | Correlate                                                                                    | Alternative setup, see [Correlate only mode](#correlate-only-mode) |
| **Permissions**                           | ✅         | Groups (static and sub permissions), Phone, Email authentication and perUserMfaState methods, Teams channels, educational groups, Exchange Online: shared mailboxes, Exchange groups, calendar folder permissions, out of office, regional configuration | See [Permissions](#permissions)                                     |
| **Resources**                             | ✅         | Groups, Teams, Exchange distribution groups, Exchange shared mailboxes                       |                                                                    |
| **Uniqueness**                            | ✅         | -                                                                                            |                                                                    |
| **Entitlement Import: Accounts**          | ✅         | -                                                                                            |                                                                    |
| **Entitlement Import: Permissions**       | ✅         | Groups, Teams channels, educational groups, shared mailboxes, Exchange groups                | See [Permissions](#permissions)                                     |
| **Governance Reconciliation Resolutions** | ✅         | Reconciliation  [Governance Remarks](#governance-remarks)                                    |                                                                    |

### Available permissions

| Permission                                                                     | Description                                                                 | Grant | Revoke | Import | Sub permissions |
| ------------------------------------------------------------------------------ | --------------------------------------------------------------------------- | ----- | ------ | ------ | --------------- |
| [Groups](./permissions/groups/README.md)                                       | Membership of Microsoft 365 groups and cloud security groups                | ✅     | ✅      | ✅      | ✅               |
| [Educational groups](./permissions/educationalGroups/README.md)                | Members and owners of educational class teams                               | ✅     | ✅      | ✅      | ✅               |
| [Teams channels](./permissions/teamChannels/README.md)                         | Membership of private and shared Teams channels                             | ✅     | ✅      | ✅      | ❌               |
| [Phone authentication methods](./permissions/phoneAuthenticationMethods/README.md) | Mobile, alternate mobile and office phone as authentication method      | ✅     | ✅¹     | ❌      | ❌               |
| [Email authentication method](./permissions/emailAuthenticationMethods/README.md) | Email address as authentication method (SSPR)                            | ✅     | ✅¹     | ❌      | ❌               |
| [Per-user MFA state](./permissions/perUserMfaState/README.md)                  | Enable or disable per-user MFA (Graph beta)                                 | ✅     | ✅      | ❌      | ❌               |
| [Shared mailboxes](./permissions/sharedMailboxes/README.md)                    | Full Access, Send As and Send on Behalf on shared mailboxes                 | ✅     | ✅      | ✅      | ✅               |
| [Exchange groups](./permissions/exchangeGroups/README.md)                      | Membership of distribution groups and mail-enabled security groups          | ✅     | ✅      | ✅      | ✅               |
| [Calendar folder permission](./permissions/folderPermission/README.md)         | Access right of `Default` on the calendar of the account's mailbox          | ✅     | ❌      | ❌      | ❌               |
| [Out of office](./permissions/outOfOffice/README.md)                           | Grant turns the out of office reply off, revoke turns it on                 | ✅     | ✅      | ❌      | ❌               |
| [Regional configuration](./permissions/regionalConfiguration/README.md)        | Language, date/time format and time zone of the account's mailbox           | ✅     | ❌      | ❌      | ❌               |

¹ Removing the method on revoke is off by default (`$removeWhenRevokingEntitlement`).

The permissions on shared mailboxes, Exchange groups, calendar folders, out of office and regional configuration use the Exchange Online Admin API (REST) and do not need the ExchangeOnlineManagement module. The API permissions each permission needs are listed in its README, see [Permissions](#permissions).

> [!WARNING]
> **Beta endpoints of the Exchange Online Admin API**
> These permission scripts and the Exchange resource scripts call the Exchange Online Admin API directly and mainly use its `beta` endpoint (`InvokeCommand`), which is only available for Exchange Online (cloud). This endpoint is not part of the [documented and generally available Exchange Online Admin API](https://learn.microsoft.com/en-us/exchange/reference/admin-api-overview); Microsoft can change or remove it at any time without notice.
>
> **We recommend the [HelloID Exchange Online connector](https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-ExchangeOnline)** for managing Exchange Online permissions. It uses the supported [ExchangeOnlineManagement PowerShell module](https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell).
>
> If you use these scripts, take into account that a change by Microsoft can make them stop working, and that they may then need to be adjusted.

## Getting started

### HelloID Icon URL
URL of the icon used for the HelloID Provisioning target system.
```
https://raw.githubusercontent.com/Tools4everBV/HelloID-Conn-Prov-Target-Microsoft-Entra-ID-Exchange-Online/refs/heads/main/Icon.png
```

### Requirements

#### App Registration & Certificate Setup

Before implementing this connector, make sure to configure a Microsoft Entra ID, an App Registration. During the setup process, you’ll create a new App Registration in the Entra portal, assign the necessary API permissions, and generate and assign a certificate.

Follow the official Microsoft documentation for creating an App Registration and setting up certificate-based authentication:
- [App-only authentication with certificate (Exchange Online)](https://learn.microsoft.com/en-us/powershell/exchange/app-only-auth-powershell-v2?view=exchange-ps#set-up-app-only-authentication)

#### HelloID-specific configuration

Once you have completed the Microsoft setup and followed their best practices, configure the following HelloID-specific requirements.

The permissions below are needed for the account scripts (`create.ps1`, `update.ps1`, `enable.ps1`, `disable.ps1`, `delete.ps1`, `import.ps1` and `uniquenessCheck.ps1`). Every permission and resource folder has its own README with the extra permissions it needs, see [Permissions](#permissions). Only add the permissions of the folders you use.

- **API Permissions** (Microsoft Graph, application permissions):
  - `User.ReadWrite.All`: create, read and update accounts and the manager
  - `User.EnableDisableAccount.All`: enable and disable accounts
  - `User-PasswordProfile.ReadWrite.All`: set the password on create
  - `User-Phone.ReadWrite.All`: update `mobilePhone` and `businessPhones`
- **Exchange Online** (only when `Exchange Online integration` is enabled):
  - API permission `Exchange.AdminAPI.ManageAsApp` (Office 365 Exchange Online, application; formerly `Exchange.ManageAsApp` / `Exchange.ManageAsAppV2`)
  - Add it via **API permissions** > **Add a permission** > **APIs my organization uses** > **Office 365 Exchange Online** > **Application permissions**, then grant admin consent (it is not listed under Microsoft Graph)
  - Entra ID role **Exchange Recipient Administrator** assigned to the App Registration
- **Certificate:**
  - Upload the public key file (.cer) in Entra ID
  - Provide the certificate as a Base64 string in HelloID.

#### Permissions

| Folder                                                                                | Permission                                                    | Extra permissions                                   |
| ------------------------------------------------------------------------------------- | ------------------------------------------------------------- | --------------------------------------------------- |
| [permissions/groups](./permissions/groups/README.md)                                  | Membership of Microsoft 365 groups and security groups        | Graph                                               |
| [permissions/educationalGroups](./permissions/educationalGroups/README.md)            | Members and owners of educational class teams                 | Graph                                               |
| [permissions/teamChannels](./permissions/teamChannels/README.md)                      | Membership of private and shared Teams channels               | Graph                                               |
| [permissions/phoneAuthenticationMethods](./permissions/phoneAuthenticationMethods/README.md) | Phone authentication methods                           | Graph                                               |
| [permissions/emailAuthenticationMethods](./permissions/emailAuthenticationMethods/README.md) | Email authentication method                            | Graph                                               |
| [permissions/perUserMfaState](./permissions/perUserMfaState/README.md)                | Per-user MFA state (beta)                                     | Graph                                               |
| [permissions/sharedMailboxes](./permissions/sharedMailboxes/README.md)                | Full Access, Send As and Send on Behalf on shared mailboxes   | Exchange Online                                     |
| [permissions/exchangeGroups](./permissions/exchangeGroups/README.md)                  | Membership of distribution groups and mail-enabled security groups | Exchange Online                                |
| [permissions/folderPermission](./permissions/folderPermission/README.md)              | Access right on the calendar of the account's mailbox         | Exchange Online                                     |
| [permissions/outOfOffice](./permissions/outOfOffice/README.md)                        | Out of office reply                                           | Exchange Online, extra configuration field          |
| [permissions/regionalConfiguration](./permissions/regionalConfiguration/README.md)    | Language, date/time format and time zone of the mailbox       | Exchange Online                                     |
| [resources/groups](./resources/groups/README.md)                                      | Resources: create groups                                      | Graph                                               |
| [resources/teams](./resources/teams/README.md)                                        | Resources: create teams                                       | Graph                                               |
| [resources/educationalGroups](./resources/educationalGroups/README.md)                | Resources: create educational teams (Teams for education)     | Graph                                               |
| [resources/exchangeGroups](./resources/exchangeGroups/README.md)                      | Resources: create distribution groups                         | Exchange Online                                     |
| [resources/sharedMailboxes](./resources/sharedMailboxes/README.md)                    | Resources: create shared mailboxes                            | Exchange Online                                     |
| [temporaryAccessPass](./temporaryAccessPass/README.md)                                | Temporary Access Pass                                         | Graph                                               |
| [guestInvite](#inviting-guest-accounts)                                               | Invite guest accounts                                         | Graph (`User.Invite.All`)                           |

The Exchange Online permission scripts use the Exchange Online Admin API (REST), not the ExchangeOnlineManagement module. They need `Exchange.AdminAPI.ManageAsApp` (formerly `Exchange.ManageAsApp` / `Exchange.ManageAsAppV2`) and the **Exchange Recipient Administrator** role, also when `Exchange Online integration` is disabled for the accounts.

> [!IMPORTANT]
> **Set Concurrent sessions to 1 when you use the Exchange Online Admin API**
>
> **Concurrent sessions** must be set to **1** for the connector to work correctly with the Exchange Online Admin API. This applies when `Exchange Online integration` is enabled for the accounts, and also when you use the Exchange Online permission scripts (shared mailboxes, Exchange groups, calendar folder permission, out of office and regional configuration) or the Exchange resource scripts. If you use a higher value, you will get many unnecessary errors.

> [!NOTE]
> Revoking sign-in sessions on disable (`revokeSignInSessionsOnDisable`) is covered by `User.ReadWrite.All`. If you want to use least privileged permissions, `User.RevokeSessions.All` is sufficient for this action.

> [!NOTE]
> **App registration permissions** depend on the functionality you use. For example, if you do not create teams using a resource script, `Team.Create` is not required.

#### Convert .pfx to base64 string
HelloID requires a base64 string to import the certificate. With the example below, it is possible to create a base64 string

```Powershell
$filePath = 'C:\Cert'
$pfxCertName = 'Cert.pfx'
$pfxPath = "$filePath\$pfxCertName"

$fileContentBytes = [System.IO.File]::ReadAllBytes("$pfxPath")
[System.Convert]::ToBase64String($fileContentBytes) | Set-Content "$filePath\HelloID_Cert_Base64.txt"
```
### Connection settings

The following settings are required to connect to the API.

| Setting                    | Description                                                                                                                                               | Mandatory |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| Organization               | Make sure to use the organization's primary `.onmicrosoft.com` domain, as using alternative domains may result in unexpected behavior or inconsistencies. | Yes       |
| TenantID                   | The unique identifier (ID) of the tenant in Microsoft Entra ID.                                                                                           | Yes       |
| AppID                      | The unique identifier (ID) of the App Registration in Microsoft Entra ID                                                                                  | Yes       |
| AppCertificateBase64String | The Base64-encoded string representation of the app certificate                                                                                           | Yes       |
| AppCertificatePassword     | The password associated with the app certificate.                                                                                                         | Yes       |
| exchangeOnlineIntegration  | Indicates whether the Exchange Online integration should be used.                                                                                         | No        |
| deleteAccount              | Delete the account upon revoking the entitlement.                                                                                                         | No        |
| setManagerOnCreate         | Assign a manager when an account is created.                                                                                                              | No        |
| updateManagerOnUpdate      | Update the manager when the account update operation is performed.                                                                                        | No        |
| revokeSignInSessionsOnDisable | Revoke all active sign-in sessions of the user when the account is disabled. See [Revoke sign-in sessions on disable](#revoke-sign-in-sessions-on-disable).    | No        |

### Correlation configuration

The correlation configuration is used to specify which properties will be used to match an existing account within _MS-Entra-Exo_ to a person in _HelloID_.

| Setting                   | Value                             |
| ------------------------- | --------------------------------- |
| Enable correlation        | `True`                            |
| Person correlation field  | `PersonContext.Person.ExternalId` |
| Account correlation field | `EmployeeId`                      |

> [!TIP]
> _For more information on correlation, please refer to our correlation [documentation](https://docs.helloid.com/en/provisioning/target-systems/powershell-v2-target-systems/correlation.html) pages_.

> [!IMPORTANT]
> **Manual configuration required in uniquenessCheck.ps1**
> 
> If you choose a different correlation field than `EmployeeId`, you **must** also update the `uniquenessCheck.ps1` script manually. The `$actionContext.CorrelationConfiguration` object is not available in the uniqueness check lifecycle action, so the correlation settings are hardcoded in the script.
> 
> Update the following variables at the top of `uniquenessCheck.ps1`:
> ```powershell
> $correlationField = 'employeeId'  # Change this to match your Account correlation field
> $correlationValue = $personContext.Person.ExternalId  # Change this to match your Person correlation field
> ```
> 
> Similarly, if you use a different fallback property, update:
> ```powershell
> $entraMailboxFallbackLookupProperty = 'givenName'  # Change if using a different fallback
> $entraMailboxFallbackLookupPropertyValue = $personContext.Person.ExternalId  # Change if using a different value
> ```

### Field mapping

The field mapping can be imported by using the _fieldMapping.json_ file.

## Remarks

### Correlation value

Initial correlation is based on the `EmployeeId` with a fall back to `GivenName` and `FirstName`. See also: [Fall back property.](#fallback-property-exo-only)

> [!IMPORTANT]
> When changing the correlation field from the default `EmployeeId`, remember to also update the hardcoded values in `uniquenessCheck.ps1`. See [Correlation configuration](#correlation-configuration) for details.

#### Fallback property (ExO only)

A fallback is necessary because when creating an account using `New-Mailbox`, it’s not possible to immediately set the correlation value.
Therefore, when the account is created, the correlation value (employeeId) is temporarily placed in the `GivenName`/`FirstName` field.
Afterward, a separate action is performed to correctly set the correlation value and restore the `FirstName` to the correct value.

A create of an EXO account consists of 4 or 5 actions:
- `CreateAccountExo`
- `UpdateAccountEntraCorrelationValueAfterCreateMailbox`
- `UpdateAccountExo`
- `UpdateAccountEntra`
- `SetManager` (optional)

`UpdateAccountExo` has a retry mechanism with 5 attempts, because it can happen that the account is not immediately found after it’s created. (This problem does not occur within MS Entra).

If one of these individual action fails, the entire create operation fails. During a retry, a normal correlation attempt is first made. If no match is found, the script tries to find the account based on the `FirstName`, where the correlation value was temporarily stored earlier. If an account is found using this fallback method, the script treats it as a create operation rather than a correlate. It then performs the same actions as a regular create, except for executing `New-Mailbox`.

Fall back must be configured within the _create_ lifecycle action.

```powershell
# Script Configuration, only Required for ExchangeOnlineIntegration.
# Note that the property name should be the same! The givenName in Entra corresponds to FirstName in EXO.
$entraMailboxFallbackLookupProperty = 'givenName'
$exchangeMailboxFallbackLookupProperty = 'FirstName'
```

> [!IMPORTANT]
> If you change the fallback property, you must also update the same configuration in `uniquenessCheck.ps1`. See [Correlation configuration](#correlation-configuration) for details.

#### properties without the exchangeOnline prefix

Mapped properties without the `exchangeOnline` prefix are updated through _GraphAPI_.

#### Hardcoded boolean values

In the field mapping, we use one example property: `HiddenFromAddressListsEnabled`. This property is a boolean, and its value is hardcoded in the code for conversion.
**Note:** `Set-Mailbox` does **not** accept a string like "true" as a valid boolean value.

When adding an Exchange property to the field mapping, you will need to update the code to convert the string to a boolean. (It might be possible to make this conversion dynamic in the future.)

#### Hardcoded mapping

To create an EXO account, a hardcoded mapping is used in the code. This ensures consistency in the field mapping by following the field names of the Graph API. Without this, you would encounter duplicate mappings with identical values.

The code example below demonstrates this mapping:

```powershell
$createExoAccountSplatParams = @{
    Alias                     = $actionContext.Data.mailNickName
    Name                      = $actionContext.Data.displayName
    PrimarySmtpAddress        = ($actionContext.Data.exchangeOnline.emailAddresses | Where-Object { $_ -cmatch '^SMTP:' } | Select-Object -First 1) -replace 'SMTP:', ''
    MicrosoftOnlineServicesID = $actionContext.Data.userPrincipalName
    ResetPasswordOnNextLogon  = [bool]($actionContext.Data.passwordProfile.forceChangePasswordNextSignIn)
    Password                  = ConvertTo-SecureString -String $actionContext.Data.passwordProfile.password -AsPlainText -Force
}
```

### Governance Remarks
The import and reconciliation features of HelloID can be fully utilized with the Microsoft Entra EXO connector. However, there is a small difference in how the Disable and Delete actions are handled. Actions triggered by reconciliation use hardcoded fields instead of the configured field mapping, because there is no person context available during reconciliation. This limitation applies only to reconciliation, not to enforcement.

The properties updated during Delete and Disable actions triggered by reconciliation are shown below. If these defaults do not meet customer requirements, they can be easily adjusted in the script. A switch determines how the request body is created based on the origin, either `enforcement` or `reconciliation`. The enforcement option is dynamic and uses the field mapping, while the reconciliation option is hardcoded.

- `accountEnabled = $false`
- `HiddenFromAddressListsEnabled = $true`  *EXO only

### Revoke sign-in sessions on disable

When `revokeSignInSessionsOnDisable` is enabled, the disable script adds the `RevokeSignInSessions` action as the last action, after `DisableAccountEntra` and `DisableAccountEXO`. A failing revoke therefore never blocks the disable actions. This action calls the Graph API endpoint [`revokeSignInSessions`](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0&tabs=http), which invalidates all refresh tokens and session cookies of the user. The user is forced to sign in again on all devices and applications, which fails because the account is disabled.

- The action is only executed when the MS-Entra account is found.
- The `correlateOnly` disable script also supports this option, see [correlateOnly/README.md](./correlateOnly/README.md#revoke-sign-in-sessions-on-disable).

> [!NOTE]
> Revoking sessions can take a few minutes to take effect. Access tokens that were already issued remain valid until they expire (by default about one hour).

### ExO PowerShell module

Within HelloID, version _3.5.1_ of the Exchange Online module is being used. https://www.powershellgallery.com/packages/ExchangeOnlineManagement/3.5.1

> [!NOTE]
> This module is provided via the HelloID cloud agent with a limited set of available cmdlets.

### Connect-ManagedExchangeOnline

`Connect-ManagedExchangeOnline` is a custom cmdlet used to establish the connection to Exchange Online. This cmdlet is only available within the HelloID cloud agent environment.

### Script flow

#### 1. Preparation

- Enables TLS 1.2 for secure HTTPS communication.
- Defines fallback properties for mailbox correlation between Entra and Exchange Online.

#### 2. Correlation Check

- Attempts to find an existing Entra account using a configured correlation field and value.
- If not found, attempts to locate the account using a fallback property (e.g., `givenName`).
- If multiple accounts are found in either step, the process fails.

#### 3. Exchange Online Mailbox Check (if enabled)

- If an Entra account is found, the script attempts to locate the associated Exchange Online mailbox using the `ExternalDirectoryObjectId`.
- If the mailbox is not found, and Exchange Online integration is required, an exception is thrown.

> [!NOTE]
> The update, disable and delete script skips actions if the mailbox is not found. This is to prevent errors when de license is already withdrawn.

#### 4. Manager Lookup (if configured)

- If `setManagerOnCreate` is enabled and a `ManagerAccount` reference is provided, it attempts to validate the manager's existence.
- If the manager account is not found (404), an exception is thrown.

#### 5. Determine Actions

- Based on account presence in Entra and ExO, determines the required actions:
  - **Entra only**: Create or correlate Entra account.
  - **Entra + ExO**: Create Exchange mailbox, update correlation value in Entra, update both Entra and ExO accounts.
  - **SetManager**: If required and configured.

#### 6. Execute Actions

Actions are executed in order:
- `CreateAccountEntra`: Creates the MS Entra account.
- `CreateAccountExo`: Creates an Exchange Online mailbox and sets the fallback property for Entra.
- `UpdateAccountEntraCorrelationValueAfterCreateMailbox`: Updates the Entra account with the correlation value after mailbox creation.
- `UpdateAccountEntra`: Updates user properties in the Entra account (excluding ExchangeOnline and passwordProfile).
- `UpdateAccountExo`: Updates mailbox properties in Exchange Online, with special handling to skip no-op updates.
- `CorrelateAccount`: Correlates both the MS Entra and Exchange Online account(s).
- `SetManager`: Placeholder for setting manager relationship, not implemented.

### Correlate only mode

If accounts in Microsoft Entra ID are already created and maintained by another authoritative process (for example, an on-premises Active Directory that is synced to Entra ID through Microsoft Entra Connect, AADConnect or DirSync), this connector does not need to create, update, enable, disable or delete accounts. In that scenario, use the **correlate only** setup in the [`correlateOnly/`](./correlateOnly/) folder, which only correlates existing Entra ID accounts to persons in HelloID and imports them, so permissions can still be managed.

See [correlateOnly/README.md](./correlateOnly/README.md) for the setup instructions and limitations compared to the full CRUD connector.

### Inviting Guest Accounts

- "Invite as Guest" is supported by using a separate target connector.
- Use the create-script and the field mapping from the `guestInvite` folder. The original config and other event scripts can be used from the original connector.
- Manager can be set of an invited guest but is not based on a manager reference. The manager is searched by the corresponding `employeeId`, cause mostly the manager reference is not available as a `GuestInvited` account.
- User credentials and e-mailaddress are based on an external e-mailaddress of the employee
- Additional application permissions are required: `User.Invite.All`: Invite guest users to the organization.
- The external collaboration settings of the tenant must allow guest invitations. See [guestInvite/README.md](./guestInvite/README.md) for the settings and troubleshooting.

## Development resources

### GraphAPI documentation

The following endpoints are used by the connector

| Endpoint                   | Description                       |
| -------------------------- | --------------------------------- |
| /users                     | Handle user information           |
| /users/{id}                | Get or update specific user       |
| /users/{id}/manager        | Get, set or remove user's manager |
| /users/{id}/revokeSignInSessions | Revoke all sign-in sessions of a user |

The endpoints of the permission scripts are described in the README of each folder, see [Permissions](#permissions).

### ExO documentation

The following cmdlets are used by the connector

| Cmdlet                        | Description                |
| ----------------------------- | -------------------------- |
| Connect-ManagedExchangeOnline | Connect to exchange online |
| Get-EXOMailbox                | Retrieve mailbox           |
| New-Mailbox                   | Create mailbox             |
| Set-Mailbox                   | Update mailbox             |

## Getting help

> [!TIP]
> _For more information on how to configure a HelloID PowerShell connector, please refer to our [documentation](https://docs.helloid.com/en/provisioning/target-systems/powershell-v2-target-systems.html) pages_.

## HelloID docs

The official HelloID documentation can be found at: https://docs.helloid.com/
