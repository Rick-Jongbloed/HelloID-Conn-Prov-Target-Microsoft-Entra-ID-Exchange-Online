# Calendar folder permissions

Sets the access right of a user (by default `Default`, meaning everyone in the organization) on the calendar of the account's own mailbox. This determines how much others see of the account's calendar.

> [!WARNING]
> **Beta endpoints of the Exchange Online Admin API**
> The scripts in this folder call the Exchange Online Admin API directly and mainly use its `beta` endpoint (`InvokeCommand`), which is only available for Exchange Online (cloud). This endpoint is not part of the [documented and generally available Exchange Online Admin API](https://learn.microsoft.com/en-us/exchange/reference/admin-api-overview); Microsoft can change or remove it at any time without notice.
>
> **We recommend the [HelloID Exchange Online connector](https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-ExchangeOnline)** for managing Exchange Online permissions. It uses the supported [ExchangeOnlineManagement PowerShell module](https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell).
>
> If you use these scripts, take into account that a change by Microsoft can make them stop working, and that they may then need to be adjusted.

> [!IMPORTANT]
> **Concurrent sessions** must be set to **1** for the connector to work correctly with the Exchange Online Admin API. If you use a higher value, you will get many unnecessary errors.

- **Permissions:** one per access right: `AvailabilityOnly`, `LimitedDetails`, `Reviewer` and `Editor` (see [Set-MailboxFolderPermission](https://learn.microsoft.com/en-us/powershell/module/exchange/set-mailboxfolderpermission)). Adjust `permissions.ps1` to offer other users or access rights.
- **Grant:** looks up the calendar folder (its name depends on the mailbox language, e.g. `Calendar` or `Agenda`) and sets the access right.
- There is **no revoke script**: the access right stays as it is when the entitlement is revoked. Grant a different access right to change it.

| Script                | Action                                                                  |
| --------------------- | ----------------------------------------------------------------------- |
| `permissions.ps1`     | Lists the access rights as permissions                                  |
| `grantPermission.ps1` | Sets the access right on the calendar (`Get-MailboxFolderStatistics`, `Set-MailboxFolderPermission`) |

## Required permissions

These scripts use the [Exchange Online Admin API](https://learn.microsoft.com/en-us/exchange/reference/admin-api-overview) (REST). The ExchangeOnlineManagement module is not used and no Microsoft Graph permissions are needed.

| Type                                                   | Permission                                                    |
| ------------------------------------------------------ | ------------------------------------------------------------- |
| API permission (Office 365 Exchange Online, application) | `Exchange.AdminAPI.ManageAsApp` (formerly `Exchange.ManageAsApp` / `Exchange.ManageAsAppV2`) |
| Entra ID role assigned to the app registration         | **Exchange Recipient Administrator**                          |
> **Note:** this permission is not in the Microsoft Graph list. In the App Registration go to **API permissions** > **Add a permission** > **APIs my organization uses**, search for **Office 365 Exchange Online**, choose **Application permissions** and grant admin consent.
